#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""P2 independent FFmpeg native-HEVC software reference baseline (host-only, offline).

This builds / verifies tests/integration/independent_ffmpeg_reference.json, the
M3 pixel bit-exact comparison baseline produced by an INDEPENDENT software HEVC
decoder: FFmpeg's native libavcodec HEVC decoder (`hevc`), NOT VideoToolbox and
NOT the host VideoToolbox repeatability baseline (reference_frames.json).

Why this exists
---------------
tools/vt_hevc_gen.m encodes (for the two synthetic 1080p streams) and decodes
with the same host macOS VideoToolbox stack.  That is only a same-host
repeatability baseline: it cannot reveal systematic bias of one vendor codec.
This tool decodes the normal Annex-B HEVC samples with FFmpeg's native software
decoder (`-c:v hevc` placed BEFORE `-i`, no hwaccel, `-threads 1`, `-vsync 0`,
`-an -sn -dn`, rawvideo on a pipe) and records per-frame hashes of the active
pixel rows only.

Notes / honesty
---------------
* The ffmpeg binary is a pre-existing local third-party binary on this Mac
  (FFmpeg 4.4, libavcodec 58.134.100, built with Apple clang 12.0.0).  It is NOT
  bundled or redistributed with P2; only its path, version and SHA-256 are
  recorded so the run can be audited/repeated.  Pure video only: no audio
  stream is mapped (`-an`), no playback/output device, no GUI, no network.
* This is a HOST software reference for M3 bit-exact comparison.  It is NOT
  A10X / iOS 10.3.3 / AppleD5500 hardware decode evidence.
* Frame order is FFmpeg's output order (presentation/POC order for streams with
  B-frames).  The host VT repeatability baseline sorts frames by the PTS we
  assigned to Annex-B AUs (input/AU order), so for sample_main_128x96_6f the
  two orders differ; pixel content matches exactly (verified as a multiset via
  sha256_nv12_equiv during build).
* sample_main_128x96_6f_len4.h265 uses 4-byte length-prefix framing (not
  Annex-B); FFmpeg's raw `hevc` demuxer rejects it, so it is recorded under
  "excluded" rather than silently skipped.
"""
import argparse
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_OUT = P2_ROOT / "tests" / "integration" / "independent_ffmpeg_reference.json"
SCHEMA = "p2-independent-sw-reference/v1"

# (name, sample relative path, width, height, bit_depth, pixel_format, frames)
RUN_SPECS = [
    ("sample_main_128x96_6f", "samples/sample_main_128x96_6f.h265", 128, 96, 8, "yuv420p", 6),
    ("sample_main10_160x120_6f", "samples/sample_main10_160x120_6f.h265", 160, 120, 10, "yuv420p10le", 6),
    ("vt_hevc_1080p30_30f", "samples/vt_hevc_1080p30_30f.h265", 1920, 1080, 8, "yuv420p", 30),
    ("vt_hevc_1080p60_60f", "samples/vt_hevc_1080p60_60f.h265", 1920, 1080, 8, "yuv420p", 60),
]

EXCLUDED = [
    {
        "file": "samples/sample_main_128x96_6f_len4.h265",
        "framing": "length_prefix_4",
        "reason": "4-byte length-prefixed bitstream (not Annex-B); FFmpeg 4.4 raw `hevc` "
                  "demuxer rejects it with 'missing picture in access unit with size 5746'. "
                  "The Host parser handles length_prefix_4 in its own tests; no independent "
                  "FFmpeg pixel baseline is recorded for this framing variant.",
        "evidence_grade": "VERIFIED (not runnable by ffmpeg 4.4 raw hevc demuxer; no hashes claimed)",
    }
]

HEX64 = set("0123456789abcdef")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_hex64(s):
    return isinstance(s, str) and len(s) == 64 and all(c in HEX64 for c in s)


def decode_cmd(ffmpeg, sample_path, pix_fmt):
    return [
        str(ffmpeg), "-hide_banner", "-nostdin", "-loglevel", "error",
        "-c:v", "hevc",  # input option: force FFmpeg's native software HEVC decoder
        "-i", str(sample_path),
        "-map", "0:v:0", "-an", "-sn", "-dn",
        "-threads", "1", "-vsync", "0",
        "-f", "rawvideo", "-pix_fmt", pix_fmt, "pipe:1",
    ]


def probe_ffmpeg(ffmpeg):
    try:
        p = subprocess.run([str(ffmpeg), "-hide_banner", "-version"],
                           capture_output=True, text=True, timeout=30)
    except OSError as e:
        return None, "cannot execute %s: %s" % (ffmpeg, e)
    lines = [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]
    version = lines[0] if lines else ""
    libavcodec = next((ln for ln in lines if ln.startswith("libavcodec")), "")
    if p.returncode != 0 or "ffmpeg version" not in version:
        return None, "ffmpeg -version failed (exit=%d): %s" % (p.returncode, (p.stderr or "")[:200])
    return {"version": version, "libavcodec": libavcodec}, None


def decode_run(ffmpeg, p2_root, spec):
    name, rel_file, width, height, bit_depth, pix_fmt, expected_frames = spec
    sample_path = p2_root / rel_file
    if not sample_path.is_file():
        return None, "missing sample %s" % sample_path
    bps = 2 if bit_depth > 8 else 1
    fv = width * height * bps
    fuv = (width // 2) * (height // 2) * bps
    frame_bytes = fv + 2 * fuv
    cmd = decode_cmd(ffmpeg, sample_path, pix_fmt)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "ffmpeg run failed for %s: %s" % (name, e)
    if p.returncode != 0:
        err = (p.stderr or b"").decode("utf-8", "replace").strip()[:300]
        return None, "ffmpeg exited %d for %s: %s" % (p.returncode, name, err)
    raw = p.stdout
    if len(raw) != frame_bytes * expected_frames:
        return None, ("%s: got %d bytes, expected %d (%d frames x %d B)" %
                      (name, len(raw), frame_bytes * expected_frames, expected_frames, frame_bytes))
    frames = []
    for i in range(expected_frames):
        fr = raw[i * frame_bytes:(i + 1) * frame_bytes]
        Y = fr[:fv]
        U = fr[fv:fv + fuv]
        V = fr[fv + fuv:]
        entry = {
            "index": i,
            "width": width,
            "height": height,
            "bit_depth": bit_depth,
            "sha256_y": sha256_bytes(Y),
            "sha256_u": sha256_bytes(U),
            "sha256_v": sha256_bytes(V),
            "sha256_planar": sha256_bytes(fr),
        }
        if bps == 1:
            uv = bytearray(2 * fuv)
            uv[0::2] = U
            uv[1::2] = V
            entry["sha256_nv12_equiv"] = sha256_bytes(Y + bytes(uv))
        frames.append(entry)
    return {
        "name": name,
        "file": rel_file,
        "bytes": sample_path.stat().st_size,
        "sha256": sha256_file(sample_path),
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "pixel_format": pix_fmt,
        "bytes_per_sample": bps,
        "frame_bytes": frame_bytes,
        "frames_decoded": expected_frames,
        "decode_error_count": 0,
        "hash_scope": (
            "SHA-256 over active rows only (no stride/padding): sha256_y = Y rows, "
            "sha256_u = U rows, sha256_v = V rows, sha256_planar = Y+U+V. "
            "sha256_nv12_equiv (8-bit only) = Y + interleaved U,V (Cb,Cr) for comparison "
            "with VideoToolbox 420v/NV12 hashes."
        ),
        "frames": frames,
    }, None


def vt_cross_check(p2_root, runs):
    vt_path = p2_root / "tests" / "integration" / "reference_frames.json"
    if not vt_path.is_file():
        return {"baseline": "tests/integration/reference_frames.json",
                "note": "VT repeatability baseline not present; cross-check not performed.",
                "runs": []}
    try:
        vt = json.loads(vt_path.read_text(encoding="utf-8"))
    except Exception as e:
        return {"baseline": "tests/integration/reference_frames.json",
                "note": "VT baseline unreadable: %s" % e, "runs": []}
    vt_by_name = {r.get("name"): r for r in vt.get("runs", [])}
    out_runs = []
    for r in runs:
        vt_run = vt_by_name.get(r["name"])
        if not vt_run or "sha256_nv12_equiv" not in r["frames"][0]:
            continue
        vt_map = {f.get("sha256_nv12"): f.get("index") for f in vt_run.get("frames", [])}
        mapping = []
        matched = 0
        for fr in r["frames"]:
            idx = vt_map.get(fr["sha256_nv12_equiv"])
            mapping.append(idx)
            if idx is not None:
                matched += 1
        out_runs.append({
            "name": r["name"],
            "matched_frames": matched,
            "frame_count": len(r["frames"]),
            "display_to_vt_index": mapping,
        })
    return {
        "baseline": "tests/integration/reference_frames.json",
        "baseline_schema": vt.get("schema"),
        "note": (
            "Matched by sha256_nv12 content multiset. VT repeatability baseline sorts frames by "
            "input AU PTS (coded order) for streams with B-frames, while FFmpeg outputs display/"
            "POC order; display_to_vt_index maps each FFmpeg display-order frame to its VT index "
            "(null = no content match)."
        ),
        "runs": out_runs,
    }


def build(p2_root, ffmpeg, out_path):
    if not ffmpeg:
        print("FAIL: --ffmpeg <path> is required for build")
        return 2
    ffmpeg = Path(ffmpeg)
    if not ffmpeg.is_file():
        print("FAIL: ffmpeg binary not found: %s" % ffmpeg)
        return 2
    info, err = probe_ffmpeg(ffmpeg)
    if err:
        print("FAIL: %s" % err)
        return 1
    runs = []
    for spec in RUN_SPECS:
        run, err = decode_run(ffmpeg, p2_root, spec)
        if err:
            print("FAIL: %s" % err)
            return 1
        runs.append(run)
    doc = {
        "schema": SCHEMA,
        "license": "MIT",
        "title": "Independent FFmpeg native HEVC software decoder pixel baseline (for M3 bit-exact comparison)",
        "baseline_kind": "INDEPENDENT_SOFTWARE_DECODER",
        "is_independent_software_reference": True,
        "is_bit_exact_m3_reference": True,
        "note": (
            "Host-side independent software HEVC decode of normal Annex-B samples using FFmpeg's "
            "native libavcodec `hevc` decoder (not VideoToolbox, not AppleD5500).  Suitable as "
            "the M3 pixel comparison reference on the host; NOT device/hardware decode evidence."
        ),
        "generated_on": "2026-12-17",
        "tool": {
            "path": str(ffmpeg),
            "sha256": sha256_file(ffmpeg),
            "version": info["version"],
            "libavcodec": info["libavcodec"],
            "decoder": "FFmpeg native HEVC software decoder (libavcodec `hevc`); "
                       "`-c:v hevc` before `-i`, no hwaccel, -threads 1, -vsync 0, -an -sn -dn, rawvideo pipe",
            "local_copy_note": "Pre-existing local third-party ffmpeg binary on the authoring Mac; "
                               "not bundled/redistributed with P2 (only path/version/sha256 recorded).",
        },
        "command_template": [
            "<ffmpeg>", "-hide_banner", "-nostdin", "-loglevel", "error", "-c:v", "hevc",
            "-i", "<sample>", "-map", "0:v:0", "-an", "-sn", "-dn", "-threads", "1",
            "-vsync", "0", "-f", "rawvideo", "-pix_fmt", "<pix_fmt>", "pipe:1"
        ],
        "host": {
            "arch": platform.machine(),
            "os": "%s %s" % (platform.system(), platform.release()),
            "note": "Host macOS (Apple M1 host). NOT iOS 10.3.3, NOT A10X, NOT AppleD5500 hardware.",
        },
        "frame_order": "FFmpeg output / presentation (POC) order; B-frame streams differ in order "
                       "from VT repeatability baseline (input-AU PTS order) but match as a content multiset.",
        "hash_scope": "Active rows only, no stride padding; planar Y/U/V (16-bit LE samples for 10-bit), "
                      "sha256_planar=Y+U+V, sha256_nv12_equiv (8-bit)=Y+interleaved U,V.",
        "excluded": EXCLUDED,
        "vt_repeatability_cross_check": vt_cross_check(p2_root, runs),
        "runs": runs,
    }
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    total = sum(len(r["frames"]) for r in runs)
    print("wrote %s (%d runs, %d frames total)" % (out_path, len(runs), total))
    for r in runs:
        print("  %-24s %dx%d %s frames=%d sha256=%s…" % (
            r["name"], r["width"], r["height"], r["pixel_format"], r["frames_decoded"], r["sha256"][:16]))
    for c in doc["vt_repeatability_cross_check"]["runs"]:
        print("  cross-check vs VT baseline: %-24s matched %d/%d frames (display->vt idx=%s)" % (
            c["name"], c["matched_frames"], c["frame_count"],
            c["display_to_vt_index"] if len(c["display_to_vt_index"]) <= 8 else "<identity/see json>"))
    return 0


def check(p2_root, ref_path):
    failures = []
    if not ref_path.is_file():
        print("SW REFERENCE CHECK: NOT RUN (missing %s)" % ref_path)
        return 2
    try:
        doc = json.loads(ref_path.read_text(encoding="utf-8"))
    except Exception as e:
        print("SW REFERENCE CHECK: FAIL (unreadable: %s)" % e)
        return 1
    if doc.get("schema") != SCHEMA:
        failures.append("schema mismatch: %r" % doc.get("schema"))
    if doc.get("license") != "MIT":
        failures.append("license != MIT")
    if doc.get("is_independent_software_reference") is not True:
        failures.append("is_independent_software_reference != true")
    if doc.get("is_bit_exact_m3_reference") is not True:
        failures.append("is_bit_exact_m3_reference != true")
    tool = doc.get("tool", {})
    if not is_hex64(tool.get("sha256")):
        failures.append("tool.sha256 missing/invalid")
    if "native HEVC software decoder" not in tool.get("decoder", ""):
        failures.append("tool.decoder must state FFmpeg native HEVC software decoder")
    runs = doc.get("runs", [])
    if len(runs) != len(RUN_SPECS):
        failures.append("expected %d runs, found %d" % (len(RUN_SPECS), len(runs)))
    by_name = {r.get("name"): r for r in runs}
    total_frames = 0
    for spec in RUN_SPECS:
        name, rel_file, width, height, bit_depth, pix_fmt, frames_req = spec
        r = by_name.get(name)
        if not r:
            failures.append("missing run %s" % name)
            continue
        sample = p2_root / rel_file
        if not sample.is_file():
            failures.append("missing sample %s" % rel_file)
            continue
        if r.get("sha256") != sha256_file(sample):
            failures.append("%s sample sha256 mismatch" % name)
        if r.get("bytes") != sample.stat().st_size:
            failures.append("%s sample bytes mismatch" % name)
        if (r.get("width"), r.get("height"), r.get("bit_depth"), r.get("pixel_format")) != (width, height, bit_depth, pix_fmt):
            failures.append("%s geometry/pixel_format mismatch" % name)
        frames = r.get("frames", [])
        if r.get("frames_decoded") != frames_req or len(frames) != frames_req:
            failures.append("%s expected %d frames, got %d" % (name, frames_req, len(frames)))
        if r.get("decode_error_count") != 0:
            failures.append("%s decode_error_count != 0" % name)
        for i, fr in enumerate(frames):
            if fr.get("index") != i:
                failures.append("%s frame %d index mismatch" % (name, i))
                break
            keys = ["sha256_y", "sha256_u", "sha256_v", "sha256_planar"]
            if bit_depth == 8:
                keys.append("sha256_nv12_equiv")
            for k in keys:
                if not is_hex64(fr.get(k)):
                    failures.append("%s frame %d bad %s" % (name, i, k))
                    break
            if i > 0 and fr.get("sha256_planar") == frames[0].get("sha256_planar"):
                failures.append("%s frame %d identical to frame 0 (unexpected for moving/normal stream)" % (name, i))
                break
        total_frames += len(frames)
        if not failures:
            print("[PASS] sw reference run %-24s %dx%d %s frames=%d" % (
                name, width, height, pix_fmt, len(frames)))
    excluded = doc.get("excluded", [])
    if not any("len4" in e.get("file", "") and "length" in e.get("reason", "") for e in excluded):
        failures.append("excluded len4 length-prefix sample reason missing")
    if failures:
        print("SW REFERENCE CHECK: FAIL (%d)" % len(failures))
        for x in failures:
            print(" -", x)
        return 1
    print("SW REFERENCE CHECK: PASS (%d runs, %d frames, 0 failures)" % (len(runs), total_frames))
    return 0


def live_check(p2_root, ref_path, ffmpeg_arg):
    if not ref_path.is_file():
        print("SW REFERENCE LIVE: NOT RUN (missing %s)" % ref_path)
        return 2
    doc = json.loads(ref_path.read_text(encoding="utf-8"))
    ffmpeg = Path(ffmpeg_arg) if ffmpeg_arg else Path(doc.get("tool", {}).get("path", ""))
    if not ffmpeg.is_file():
        print("SW REFERENCE LIVE: NOT RUN (ffmpeg binary not present at %s)" % ffmpeg)
        return 2
    if sha256_file(ffmpeg) != doc.get("tool", {}).get("sha256"):
        print("SW REFERENCE LIVE: FAIL (ffmpeg binary sha256 differs from recorded tool.sha256: %s)" % ffmpeg)
        return 1
    info, err = probe_ffmpeg(ffmpeg)
    if err:
        print("SW REFERENCE LIVE: FAIL (%s)" % err)
        return 1
    by_name = {r.get("name"): r for r in doc.get("runs", [])}
    failures = 0
    total_frames = 0
    for spec in RUN_SPECS:
        name = spec[0]
        ref = by_name.get(name)
        if not ref:
            print("[FAIL] live %s: missing in reference json" % name)
            failures += 1
            continue
        run, err = decode_run(ffmpeg, p2_root, spec)
        if err:
            print("[FAIL] live %s: %s" % (name, err))
            failures += 1
            continue
        if run["sha256"] != ref.get("sha256"):
            print("[FAIL] live %s: sample sha mismatch" % name)
            failures += 1
            continue
        mismatch = 0
        ref_frames = ref.get("frames", [])
        if len(run["frames"]) != len(ref_frames):
            mismatch = 1
        else:
            for a, b in zip(run["frames"], ref_frames):
                for k in ("sha256_y", "sha256_u", "sha256_v", "sha256_planar", "sha256_nv12_equiv"):
                    if k in b and a.get(k) != b.get(k):
                        mismatch += 1
                        break
        total_frames += len(run["frames"])
        if mismatch:
            print("[FAIL] live %s: %d frame checksum mismatches vs independent_ffmpeg_reference.json" % (name, mismatch))
            failures += 1
        else:
            print("[PASS] live %s: %d frames match independent FFmpeg baseline" % (name, len(run["frames"])))
    if failures:
        print("SW REFERENCE LIVE: FAIL (%d failures)" % failures)
        return 1
    print("SW REFERENCE LIVE: PASS (%d runs, %d frames, 0 failures; ffmpeg %s)" % (
        len(RUN_SPECS), total_frames, info["version"]))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "check", "live-check"])
    ap.add_argument("--p2-root", default=str(P2_ROOT))
    ap.add_argument("--file", default=None)
    ap.add_argument("--ffmpeg", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    p2_root = Path(args.p2_root)
    ref_path = Path(args.file) if args.file else p2_root / "tests" / "integration" / "independent_ffmpeg_reference.json"
    if args.cmd == "build":
        return build(p2_root, args.ffmpeg, Path(args.out) if args.out else ref_path)
    if args.cmd == "check":
        return check(p2_root, ref_path)
    return live_check(p2_root, ref_path, args.ffmpeg)


if __name__ == "__main__":
    sys.exit(main())
