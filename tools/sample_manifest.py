#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Normal-HEVC sample manifest generator / verifier (host-only, offline).

Writes/verifies samples/MANIFEST.json from actual bytes of samples/*.h265|*.hevc:
  - SHA-256, byte size
  - framing detection (Annex-B start codes vs 4-byte length prefix)
  - NAL unit type histogram (H.265 Table 7-1 names)
  - access-unit (picture) count derived from first_slice_segment_in_pic_flag
    (fallback: VCL NAL count)
  - a short origin note

Does NOT access any device, network, audio API, or firmware. Only normal HEVC
streams belong in samples/ (no firmware files).
"""
import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[1]

NAL_TYPE_NAMES = {
    0: "TRAIL_N", 1: "TRAIL_R", 2: "TSA_N", 3: "TSA_R", 4: "STSA_N", 5: "STSA_R",
    6: "RADL_N", 7: "RADL_R", 8: "RASL_N", 9: "RASL_R",
    16: "BLA_W_LP", 17: "BLA_W_RADL", 18: "BLA_N_LP",
    19: "IDR_W_RADL", 20: "IDR_N_LP", 21: "CRA_NUT",
    32: "VPS", 33: "SPS", 34: "PPS", 35: "AUD", 36: "EOS", 37: "EOB", 38: "FD",
    39: "PREFIX_SEI", 40: "SUFFIX_SEI",
}

P1_2_KNOWN = {
    "sample_main_128x96_6f.h265",
    "sample_main10_160x120_6f.h265",
    "sample_main_128x96_6f_len4.h265",
}

NOTES = {
    "sample_main_128x96_6f.h265": (
        "Compliant HEVC Main 8-bit 4:2:0, 128x96, 6 frames (Annex B). Bundled for parser "
        "and DPB regression tests and as a small bit-exact comparison sample."
    ),
    "sample_main10_160x120_6f.h265": (
        "Compliant HEVC Main 10, 160x120, 6 frames. Used for parser and capability-boundary "
        "checks; the CineMonitor renderer path is 8-bit 4:2:0."
    ),
    "sample_main_128x96_6f_len4.h265": (
        "Same 128x96 stream as sample_main_128x96_6f.h265, re-framed with 4-byte length "
        "prefixes. Used to check the length-prefixed parser path."
    ),
    "vt_hevc_1080p30_30f.h265": (
        "1920x1080@30, 30 frames, synthetic test pattern encoded with the macOS VideoToolbox "
        "HEVC encoder via tools/vt_hevc_gen.m. Annex B, video only."
    ),
    "vt_hevc_1080p60_60f.h265": (
        "1920x1080@60, 60 frames, synthetic test pattern encoded with the macOS VideoToolbox "
        "HEVC encoder via tools/vt_hevc_gen.m. Annex B, video only."
    ),
}


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def split_annexb(data):
    """Split Annex-B byte stream into NAL units (start codes removed, trailing zeros trimmed)."""
    n = len(data)
    starts = []
    i = 0
    while i + 3 <= n:
        if data[i] == 0 and data[i + 1] == 0 and data[i + 2] == 1:
            sc = i - 1 if (i > 0 and data[i - 1] == 0) else i
            starts.append((sc, i + 3))
            i += 3
        else:
            i += 1
    nals = []
    for k, (_sc, ns) in enumerate(starts):
        end = starts[k + 1][0] if k + 1 < len(starts) else n
        nal = data[ns:end]
        while nal and nal[-1] == 0:
            nal = nal[:-1]
        if nal:
            nals.append(nal)
    return nals


def split_len4(data):
    nals = []
    i = 0
    n = len(data)
    while i + 4 <= n:
        ln = int.from_bytes(data[i:i + 4], "big")
        i += 4
        if ln == 0 or i + ln > n:
            return None
        nals.append(data[i:i + ln])
        i += ln
    if i != n or not nals:
        return None
    return nals


def detect_and_split(data):
    if data[:4] == b"\x00\x00\x00\x01" or data[:3] == b"\x00\x00\x01":
        return "annexb", split_annexb(data)
    nals = split_len4(data)
    if nals:
        return "length_prefix_4", nals
    return "unknown", []


def rbsp_first_bytes(nal, count=2):
    """Return first `count` RBSP bytes after the 2-byte NAL header, removing emulation prevention."""
    out = bytearray()
    zeros = 0
    for b in nal[2:]:
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
        if len(out) >= count:
            break
    return bytes(out)


def first_slice_flag(nal):
    if len(nal) < 3:
        return None
    rb = rbsp_first_bytes(nal, 1)
    if not rb:
        return None
    return (rb[0] >> 7) & 1


def analyze_stream(path: Path):
    data = path.read_bytes()
    framing, nals = detect_and_split(data)
    types = Counter()
    vcl_count = 0
    au_starts = 0
    flags_ok = True
    for nal in nals:
        t = (nal[0] >> 1) & 0x3F
        types[t] += 1
        if 0 <= t <= 31:
            vcl_count += 1
            fs = first_slice_flag(nal)
            if fs is None:
                flags_ok = False
            elif fs == 1:
                au_starts += 1
    au_count = au_starts if (flags_ok and au_starts > 0) else vcl_count
    named = {}
    for t in sorted(types):
        named[NAL_TYPE_NAMES.get(t, "NAL_%d" % t)] = types[t]
    return {
        "bytes": len(data),
        "sha256": sha256_bytes(data),
        "framing": framing,
        "nal_count": len(nals),
        "vcl_nal_count": vcl_count,
        "au_count": au_count,
        "nal_types": named,
    }


def build_entry(path: Path, samples_dir: Path):
    info = analyze_stream(path)
    name = path.name
    entry = {
        "name": name,
        "path": "samples/" + name,
        "bytes": info["bytes"],
        "sha256": info["sha256"],
        "framing": info["framing"],
        "nal_count": info["nal_count"],
        "vcl_nal_count": info["vcl_nal_count"],
        "au_count": info["au_count"],
        "nal_types": info["nal_types"],
    }
    if name in P1_2_KNOWN:
        entry["origin"] = "bundled_normal_hevc_sample"
    elif name.startswith("vt_hevc_"):
        entry["origin"] = "generated_by_tools/vt_hevc_gen.m_host_macos_videotoolbox"
    else:
        entry["origin"] = "unknown_sample"
    entry["notes"] = NOTES.get(name, "Normal HEVC sample bundled in samples/.")
    return entry


def list_sample_files(samples_dir: Path):
    return sorted([p for p in samples_dir.iterdir() if p.is_file() and p.suffix in (".h265", ".hevc")])


def check_no_firmware(samples_dir: Path):
    bad = []
    for p in samples_dir.iterdir():
        if p.is_file():
            low = p.name.lower()
            if p.suffix.lower() in (".bin", ".img", ".fw", ".14", ".10") or "deva" in low or "firmware" in low:
                bad.append(p.name)
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples-dir", default=str(P2_ROOT / "samples"))
    ap.add_argument("--out", default=None, help="output MANIFEST.json path (default: <samples-dir>/MANIFEST.json)")
    ap.add_argument("--check", action="store_true", help="verify existing MANIFEST.json against actual files")
    args = ap.parse_args()
    samples_dir = Path(args.samples_dir)
    out_path = Path(args.out) if args.out else samples_dir / "MANIFEST.json"
    if not samples_dir.is_dir():
        print("ERROR: samples dir not found: %s" % samples_dir)
        return 1

    bad = check_no_firmware(samples_dir)
    if bad:
        print("ERROR: forbidden firmware-like files in samples/: %r" % bad)
        return 1

    files = list_sample_files(samples_dir)
    entries = [build_entry(p, samples_dir) for p in files]
    manifest = {
        "schema": "p2-samples-manifest/v1",
        "note": (
            "Normal HEVC sample baseline. Only compliant HEVC streams (no malformed or "
            "exploit streams, no firmware bytes). uint8 NAL type names follow H.265 "
            "Table 7-1; VCL types are 0..31."
        ),
        "samples": entries,
    }

    if args.check:
        if not out_path.is_file():
            print("FAIL: manifest missing: %s" % out_path)
            return 1
        try:
            existing = json.loads(out_path.read_text(encoding="utf-8"))
        except Exception as e:
            print("FAIL: manifest unreadable: %s" % e)
            return 1
        failures = []
        if existing.get("schema") != manifest["schema"]:
            failures.append("schema mismatch")
        old_names = [e.get("name") for e in existing.get("samples", [])]
        new_names = [e["name"] for e in entries]
        if old_names != new_names:
            failures.append("sample set mismatch: manifest=%r actual=%r" % (old_names, new_names))
            print("MANIFEST CHECK: FAIL")
            for x in failures:
                print(" -", x)
            return 1
        for exp, act in zip(existing.get("samples", []), entries):
            if exp != act:
                failures.append("entry mismatch for %s" % act["name"])
                for k in sorted(set(exp) | set(act)):
                    if exp.get(k) != act.get(k):
                        print("   field %s: manifest=%r actual=%r" % (k, exp.get(k), act.get(k)))
            else:
                print("[PASS] %s sha256=%s bytes=%d nal=%d au=%d framing=%s" % (
                    act["name"], act["sha256"][:16] + "…", act["bytes"], act["nal_count"],
                    act["au_count"], act["framing"]))
        if failures:
            print("MANIFEST CHECK: FAIL (%d)" % len(failures))
            return 1
        print("MANIFEST CHECK: PASS (%d samples, 0 failures)" % len(entries))
        return 0

    out_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("wrote %s (%d samples)" % (out_path, len(entries)))
    for e in entries:
        print("  %-34s %7d B  sha256=%s  nal=%d au=%d framing=%s" % (
            e["name"], e["bytes"], e["sha256"][:16] + "…", e["nal_count"], e["au_count"], e["framing"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
