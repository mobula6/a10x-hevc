#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""P2 host VideoToolbox repeatability-baseline record builder / verifier (offline, host-only).

Consumes raw JSON produced by tools/vt_hevc_gen.m `decode` (host macOS
VideoToolbox, pure video, no audio) and writes/verifies
tests/integration/reference_frames.json.

This is a SAME-HOST VideoToolbox repeatability baseline ONLY:
  - NOT an independent software reference (same vendor encoder+decoder stack;
    systematic codec bias cannot be detected);
  - NOT the M3 bit-exact baseline (the independent FFmpeg native HEVC software
    reference is tests/integration/independent_ffmpeg_reference.json);
  - NOT A10X/iOS 10.3.3 / AppleD5500 hardware decode evidence.
"""
import argparse
import hashlib
import json
import platform
import sys
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[1]

RAW_RUNS = [
    # (raw json basename, sample relative path, name, fps, frames_requested, origin)
    ("vt_1080p30.json", "samples/vt_hevc_1080p30_30f.h265", "vt_hevc_1080p30_30f", 30, 30,
     "generated_host_videotoolbox"),
    ("vt_1080p60.json", "samples/vt_hevc_1080p60_60f.h265", "vt_hevc_1080p60_60f", 60, 60,
     "generated_host_videotoolbox"),
    ("sample_128x96.json", "samples/sample_main_128x96_6f.h265", "sample_main_128x96_6f", None, 6,
     "copied_p1.2_normal_sample"),
]

HEX64 = set("0123456789abcdef")


def sha256_file(path: Path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_hex64(s):
    return isinstance(s, str) and len(s) == 64 and all(c in HEX64 for c in s)


def build(p2_root: Path, raw_dir: Path, out_path: Path):
    runs = []
    for raw_name, rel_file, name, fps, frames_req, origin in RAW_RUNS:
        raw_path = raw_dir / raw_name
        if not raw_path.is_file():
            print("FAIL: missing raw decode json: %s" % raw_path)
            return 1
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        sample_path = p2_root / rel_file
        if not sample_path.is_file():
            print("FAIL: missing sample: %s" % sample_path)
            return 1
        actual_sha = sha256_file(sample_path)
        if raw.get("sha256") != actual_sha or raw.get("bytes") != sample_path.stat().st_size:
            print("FAIL: raw decode json does not match sample %s (sha/bytes mismatch)" % rel_file)
            return 1
        frames = raw.get("frames", [])
        if len(frames) != frames_req or raw.get("frames_decoded") != frames_req:
            print("FAIL: %s expected %d decoded frames, got raw frames=%d frames_decoded=%r" % (
                name, frames_req, len(frames), raw.get("frames_decoded")))
            return 1
        if raw.get("decode_error_count", 1) != 0:
            print("FAIL: %s raw decode had errors: %r" % (name, raw.get("decode_errors")))
            return 1
        run = {
            "name": name,
            "role": "host_vt_repeatability_only",
            "file": rel_file,
            "origin": origin,
            "bytes": raw["bytes"],
            "sha256": raw["sha256"],
            "width": frames[0]["width"],
            "height": frames[0]["height"],
            "fps": fps,
            "frames_requested": frames_req,
            "annexb_nal_count": raw.get("annexb_nal_count"),
            "param_set_count": raw.get("param_set_count"),
            "au_count": raw.get("au_count"),
            "frames_decoded": raw.get("frames_decoded"),
            "decode_error_count": raw.get("decode_error_count"),
            "decoder": raw.get("decoder"),
            "pixel_format": raw.get("pixel_format"),
            "hash_scope": raw.get("hash_scope"),
            "frames": frames,
        }
        runs.append(run)
    doc = {
        "schema": "p2-vt-repeatability-baseline/v1",
        "license": "MIT",
        "title": "Host macOS VideoToolbox repeatability baseline — NOT an independent software "
                 "reference; NOT a bit-exact (M3) baseline; NOT hardware evidence",
        "baseline_kind": "HOST_VT_REPEATABILITY_ONLY",
        "is_independent_software_reference": False,
        "is_bit_exact_m3_reference": False,
        "deprecated_name_note": "Filename tests/integration/reference_frames.json is kept only for "
                                "historical links; content is a same-host VideoToolbox repeatability "
                                "baseline. Independent software baseline: "
                                "tests/integration/independent_ffmpeg_reference.json.",
        "tool": "tools/vt_hevc_gen.m (decode mode) + tools/sample_reference.py",
        "host": {
            "arch": platform.machine(),
            "os": "%s %s" % (platform.system(), platform.release()),
            "note": "Host macOS VideoToolbox VTDecompressionSession (Apple M1 host). "
                    "NOT iOS 10.3.3, NOT A10X, NOT AppleD5500 hardware.",
        },
        "generated_on": "2026-12-16",
        "frame_order_note": "VT frames are sorted by callback PTS where input PTS=AU index (coded order) "
                            "for Annex-B AUs; for streams with B-frames (sample_main_128x96_6f) this is NOT "
                            "presentation order. Independent FFmpeg native decoder output matches pixel "
                            "content exactly as a multiset (see independent_ffmpeg_reference.json "
                            "vt_repeatability_cross_check).",
        "pixel_format": "420v (kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange), NV12 2-plane",
        "hash_scope": "SHA-256 over active pixel rows only (Y rows then UV rows for sha256_nv12); "
                      "stride padding excluded; row-major top-down",
        "runs": runs,
    }
    out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("wrote %s (%d runs, %d frames total)" % (
        out_path, len(runs), sum(len(r["frames"]) for r in runs)))
    for r in runs:
        print("  %-24s %dx%d fps=%s frames=%d sha256=%s…" % (
            r["name"], r["width"], r["height"], r["fps"], r["frames_decoded"], r["sha256"][:16]))
    return 0


def check(p2_root: Path, ref_path: Path):
    failures = []
    if not ref_path.is_file():
        print("VT REPEATABILITY BASELINE CHECK: NOT RUN (missing %s)" % ref_path)
        return 2
    try:
        doc = json.loads(ref_path.read_text(encoding="utf-8"))
    except Exception as e:
        print("VT REPEATABILITY BASELINE CHECK: FAIL (unreadable: %s)" % e)
        return 1
    if doc.get("schema") != "p2-vt-repeatability-baseline/v1":
        failures.append("schema mismatch (expected p2-vt-repeatability-baseline/v1): %r" % doc.get("schema"))
    if doc.get("baseline_kind") != "HOST_VT_REPEATABILITY_ONLY":
        failures.append("baseline_kind mismatch: %r" % doc.get("baseline_kind"))
    if doc.get("is_independent_software_reference") is not False:
        failures.append("is_independent_software_reference must be false (same-host VT repeatability only)")
    if doc.get("is_bit_exact_m3_reference") is not False:
        failures.append("is_bit_exact_m3_reference must be false (M3 uses independent_ffmpeg_reference.json)")
    if doc.get("license") != "MIT":
        failures.append("license != MIT")
    runs = doc.get("runs", [])
    if len(runs) != len(RAW_RUNS):
        failures.append("expected %d runs, found %d" % (len(RAW_RUNS), len(runs)))
    by_name = {r.get("name"): r for r in runs}
    for _raw, rel_file, name, fps, frames_req, origin in RAW_RUNS:
        r = by_name.get(name)
        if not r:
            failures.append("missing run %s" % name)
            continue
        sample = p2_root / rel_file
        if not sample.is_file():
            failures.append("missing sample file %s" % rel_file)
            continue
        sha = sha256_file(sample)
        if r.get("sha256") != sha:
            failures.append("%s sha256 mismatch: ref=%r actual=%r" % (name, r.get("sha256"), sha))
        if r.get("bytes") != sample.stat().st_size:
            failures.append("%s bytes mismatch: ref=%r actual=%d" % (name, r.get("bytes"), sample.stat().st_size))
        frames = r.get("frames", [])
        if r.get("frames_decoded") != frames_req or len(frames) != frames_req:
            failures.append("%s expected %d frames, ref frames_decoded=%r len=%d" % (
                name, frames_req, r.get("frames_decoded"), len(frames)))
        if r.get("decode_error_count") != 0:
            failures.append("%s decode_error_count != 0" % name)
        if r.get("fps") != fps:
            failures.append("%s fps mismatch" % name)
        w, h = r.get("width"), r.get("height")
        for i, fr in enumerate(frames):
            if fr.get("index") != i:
                failures.append("%s frame %d index mismatch" % (name, i))
                break
            if fr.get("width") != w or fr.get("height") != h:
                failures.append("%s frame %d dims mismatch" % (name, i))
                break
            for k in ("sha256_y", "sha256_uv", "sha256_nv12"):
                if not is_hex64(fr.get(k)):
                    failures.append("%s frame %d bad %s" % (name, i, k))
                    break
            # distinct frames sanity: at least first two NV12 hashes differ for multi-frame runs
            if i > 0 and fr.get("sha256_nv12") == frames[0].get("sha256_nv12"):
                failures.append("%s frame %d identical to frame 0 (unexpected for moving pattern)" % (name, i))
                break
        if failures:
            continue
        print("[PASS] VT repeatability run %-24s %dx%d fps=%s frames=%d sha256=%s…" % (
            name, w, h, fps, len(frames), sha[:16]))
    if failures:
        print("VT REPEATABILITY BASELINE CHECK: FAIL (%d)" % len(failures))
        for x in failures:
            print(" -", x)
        return 1
    print("VT REPEATABILITY BASELINE CHECK: PASS (%d runs, 0 failures)" % len(runs))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "check"])
    ap.add_argument("--p2-root", default=str(P2_ROOT))
    ap.add_argument("--raw-dir", default="/tmp/cine_hevc_p2/ref_raw")
    ap.add_argument("--reference", default=None)
    args = ap.parse_args()
    p2_root = Path(args.p2_root)
    ref_path = Path(args.reference) if args.reference else p2_root / "tests/integration/reference_frames.json"
    if args.cmd == "build":
        return build(p2_root, Path(args.raw_dir), ref_path)
    return check(p2_root, ref_path)


if __name__ == "__main__":
    sys.exit(main())
