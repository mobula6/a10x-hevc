#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# -*- coding: utf-8 -*-
"""Host test runner for the P2 independent HEVC Host prototype.

Builds every C source file under src/cinehevc, src/cli and tests/host with

    clang -std=c11 -Wall -Wextra -Werror

and, when the host toolchain supports it, repeats the build with
`-fsanitize=address,undefined`.  Then it runs:

  * tests/host unit test binary (parameter sets, slices, AU boundaries,
    RPS/DPB, session state machine against the MOCK test fixture backend,
    null/disabled backend HW_UNAVAILABLE path)
  * CLI tests on the three normal HEVC samples (Annex B Main, Annex B Main10,
    4-byte length-prefixed Main) in offline / none / mock backend modes,
    comparing CLI JSON against the independent P1.3 hevc_ps_analyzer.py
    reference output and ffmpeg-derived expected values.

No network, no device, no audio, no bundled proprietary firmware.
Expected values come from ITU-T H.265 semantics, the normal samples and the
independent reference tools under P1.3 evidence (read-only).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
P2 = os.path.dirname(os.path.dirname(HERE))
SAMPLES_DIR = os.path.join(P2, "samples")
MANIFEST_PATH = os.path.join(SAMPLES_DIR, "MANIFEST.json")
MAIN = os.path.join(SAMPLES_DIR, "sample_main_128x96_6f.h265")
LEN4 = os.path.join(SAMPLES_DIR, "sample_main_128x96_6f_len4.h265")
MAIN10 = os.path.join(SAMPLES_DIR, "sample_main10_160x120_6f.h265")
VT30 = os.path.join(SAMPLES_DIR, "vt_hevc_1080p30_30f.h265")
VT60 = os.path.join(SAMPLES_DIR, "vt_hevc_1080p60_60f.h265")
ANALYZER = os.path.join(P2, "tools", "reference", "hevc_ps_analyzer.py")

CHECKS = 0
FAILURES = []


def check(cond, name, detail=""):
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append("%s %s" % (name, ("- " + detail) if detail else ""))
        print("FAIL %s %s" % (name, detail))
    return bool(cond)


def run(cmd, env=None, timeout=180):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, env=env)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, "timeout after %ss" % timeout


def split_annexb(data):
    """Independent Annex B NAL splitter (reference helper for hvcC build)."""
    starts = []
    i = 0
    n = len(data)
    while i + 2 < n:
        if data[i] == 0 and data[i + 1] == 0:
            if data[i + 2] == 1:
                starts.append((i, 3))
                i += 3
                continue
            if i + 3 < n and data[i + 2] == 0 and data[i + 3] == 1:
                starts.append((i, 4))
                i += 4
                continue
        i += 1
    nals = []
    for idx, (pos, sl) in enumerate(starts):
        b = pos + sl
        e = starts[idx + 1][0] if idx + 1 < len(starts) else n
        while idx + 1 < len(starts) and e > b and data[e - 1] == 0:
            e -= 1
        if e > b:
            nals.append(data[b:e])
    return nals


class _PyBits:
    """Tiny independent MSB-first bit reader for building hvcC test records."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def u(self, n):
        v = 0
        for _ in range(n):
            byte = self.data[self.pos >> 3]
            v = (v << 1) | ((byte >> (7 - (self.pos & 7))) & 1)
            self.pos += 1
        return v

    def ue(self):
        zeros = 0
        while self.u(1) == 0:
            zeros += 1
        if zeros == 0:
            return 0
        return (1 << zeros) - 1 + self.u(zeros)


def _py_rbsp_unescape(data):
    out = bytearray()
    zeros = 0
    for b in data:
        if zeros >= 2 and b == 0x03:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def _parse_sps_record_fields(sps_nal):
    """Independently derive hvcC header fields from an SPS NAL (H.265 7.3.2.2.1)."""
    rb = _py_rbsp_unescape(sps_nal[2:])
    br = _PyBits(rb)
    br.u(4)                      # sps_video_parameter_set_id
    max_sub = br.u(3)            # sps_max_sub_layers_minus1
    br.u(1)                      # sps_temporal_id_nesting_flag
    profile_space = br.u(2)
    tier = br.u(1)
    profile_idc = br.u(5)
    compat = br.u(32)
    cons = 0
    for _ in range(6):           # 48-bit constraint indicator: 4 flags + 44 bits
        cons = (cons << 8) | br.u(8)
    level = br.u(8)
    if max_sub > 0:
        pp = [br.u(1) for _ in range(max_sub)]
        lp = [br.u(1) for _ in range(max_sub)]
        for _ in range(max_sub, 8):
            br.u(2)
        for i in range(max_sub):
            if pp[i]:
                br.u(2 + 1 + 5 + 32 + 4 + 44)
            if lp[i]:
                br.u(8)
    br.ue()                      # sps_seq_parameter_set_id
    chroma = br.ue()
    if chroma == 3:
        br.u(1)                  # separate_colour_plane_flag
    br.ue()                      # pic_width_in_luma_samples
    br.ue()                      # pic_height_in_luma_samples
    if br.u(1):                  # conformance_window_flag
        for _ in range(4):
            br.ue()
    bd_luma = br.ue()
    bd_chroma = br.ue()
    return {
        "profile_space": profile_space, "tier": tier, "profile_idc": profile_idc,
        "compat": compat, "cons": cons, "level": level, "chroma": chroma,
        "bd_luma": bd_luma, "bd_chroma": bd_chroma,
    }


def build_hvcc(sample_path, out_path, include_sei=False):
    """Build a standard HEVCDecoderConfigurationRecord from the sample's
    VPS/SPS/PPS NAL units, deriving header fields independently from the SPS
    RBSP (configurationVersion=1, lengthSizeMinusOne=3).  When include_sei is
    true a fourth array holding the first prefix SEI NAL is appended (non-PS
    arrays must be counted but not retained by the parser import)."""
    with open(sample_path, "rb") as fh:
        data = fh.read()
    nals = split_annexb(data)
    ps = {}
    sei = None
    for nal in nals:
        if len(nal) >= 2:
            ntype = (nal[0] >> 1) & 0x3F
            if ntype in (32, 33, 34) and ntype not in ps:
                ps[ntype] = nal
            if ntype == 39 and sei is None:
                sei = nal
    assert 32 in ps and 33 in ps and 34 in ps, "sample is missing VPS/SPS/PPS"
    f = _parse_sps_record_fields(ps[33])
    rec = bytearray()
    rec.append(1)  # configurationVersion
    rec.append(((f["profile_space"] & 3) << 6) | ((f["tier"] & 1) << 5) | (f["profile_idc"] & 0x1F))
    rec += f["compat"].to_bytes(4, "big")
    rec += f["cons"].to_bytes(6, "big")
    rec.append(f["level"])
    rec += bytes([0xF0, 0x00])  # reserved '1111' + min_spatial_segmentation_idc=0
    rec.append(0xFC)            # reserved '111111' + parallelismType=0
    rec.append(0xFC | (f["chroma"] & 3))
    rec.append(0xF8 | (f["bd_luma"] & 7))
    rec.append(0xF8 | (f["bd_chroma"] & 7))
    rec += (0).to_bytes(2, "big")  # avgFrameRate
    rec.append(0x0F)            # constantFrameRate=0, numTemporalLayers=1,
                                # temporalIdNested=1, lengthSizeMinusOne=3
    arrays = [(32, ps[32]), (33, ps[33]), (34, ps[34])]
    if include_sei and sei is not None:
        arrays.append((39, sei))
    rec.append(len(arrays))
    for ntype, nal in arrays:
        rec.append(0x80 | ntype)
        rec += (1).to_bytes(2, "big")
        rec += len(nal).to_bytes(2, "big")
        rec += nal
    with open(out_path, "wb") as fh:
        fh.write(rec)
    return f


def cli_json(cli, args):
    code, out = run([cli] + args)
    try:
        doc = json.loads(out)
    except Exception as exc:  # noqa: BLE001
        doc = None
        check(False, "cli_json[%s]" % " ".join(args), "not JSON: %s; output=%r" % (exc, out[:300]))
    return code, doc, out


def analyzer_reference(sample, nal_len=None):
    cmd = [sys.executable, "-I", ANALYZER, "parse", "--input", sample, "--json"]
    if nal_len is not None:
        cmd += ["--nal-length", str(nal_len)]
    code, out = run(cmd)
    if code != 0:
        return None
    try:
        return json.loads(out)
    except Exception:  # noqa: BLE001
        return None


def compare_cli_with_reference(doc, ref, tag):
    check(ref is not None, "analyzer_ref[%s]" % tag)
    if ref is None:
        return
    check(doc.get("stream", {}).get("nal_count") == ref["nal_count"], "ref_nal_count[%s]" % tag)
    check(doc.get("stream", {}).get("au_count") == ref["picture_count"], "ref_au_count[%s]" % tag)
    check(doc.get("nal_type_counts", {}) == ref["nal_type_counts"], "ref_type_counts[%s]" % tag,
          "%r vs %r" % (doc.get("nal_type_counts"), ref["nal_type_counts"]))
    cs = doc.get("sps", [{}])[0] if doc.get("sps") else {}
    rs = ref["sps"][0]
    pairs = [
        ("sps_id", "sps_id"), ("profile_idc", "profile_idc"), ("level_idc", "level_idc"),
        ("width", "pic_width_in_luma_samples"), ("height", "pic_height_in_luma_samples"),
        ("coded_width", "coded_width"), ("coded_height", "coded_height"),
        ("chroma_format_idc", "chroma_format_idc"),
        ("bit_depth_luma", "bit_depth_luma"), ("bit_depth_chroma", "bit_depth_chroma"),
        ("log2_ctb_size", "log2_ctb_size"), ("ctb_width", "ctb_grid"),
        ("dpb_size", "dpb_size"), ("sps_max_num_reorder_pics", "sps_max_num_reorder_pics"),
        ("num_short_term_ref_pic_sets", "num_short_term_ref_pic_sets"),
        ("log2_max_pic_order_cnt_lsb", "log2_max_pic_order_cnt_lsb"),
    ]
    for ck, rk in pairs:
        expected = rs[rk]
        actual = cs.get(ck)
        if rk == "ctb_grid":
            expected = rs[rk][0]
        check(actual == expected, "ref_sps.%s[%s]" % (ck, tag), "%r vs %r" % (actual, expected))
    check(cs.get("ctb_height") == rs["ctb_grid"][1], "ref_sps.ctb_height[%s]" % tag)
    # PPS fields from reference JSON (keys are ffmpeg-style names in analyzer output)
    cpps = doc.get("pps", [{}])[0] if doc.get("pps") else {}
    rpps = ref["pps"]["0"]
    pps_pairs = [
        ("dependent_slice_segments_enabled", "dependent_slice_segments_enabled_flag"),
        ("output_flag_present", "output_flag_present_flag"),
        ("num_extra_slice_header_bits", "num_extra_slice_header_bits"),
        ("entropy_coding_sync_enabled", "entropy_coding_sync_enabled_flag"),
        ("tiles_enabled", "tiles_enabled_flag"),
        ("weighted_pred", "weighted_pred_flag"),
        ("weighted_bipred", "weighted_bipred_flag"),
        ("init_qp_minus26", "init_qp_minus26"),
        ("loop_filter_across_slices_enabled", "pps_loop_filter_across_slices_enabled_flag"),
    ]
    for ck, rk in pps_pairs:
        check(cpps.get(ck) == rpps.get(rk), "ref_pps.%s[%s]" % (ck, tag),
              "%r vs %r" % (cpps.get(ck), rpps.get(rk)))
    # Access units vs reference pictures
    c_aus = doc.get("access_units", [])
    r_pics = ref["pictures"]
    check(len(c_aus) == len(r_pics), "ref_au_len[%s]" % tag)
    for c_au, r_pic in zip(c_aus, r_pics):
        check(c_au["first_nal_type"] == r_pic["first_nal_type"], "ref_au.type[%s]" % tag)
        check(c_au["slice_type"] == r_pic["first_slice_type"], "ref_au.slice_type[%s]" % tag)
        check(bool(c_au["is_idr"]) == bool(r_pic["is_idr"]), "ref_au.is_idr[%s]" % tag)
        check(c_au["slices"] == r_pic["slices"], "ref_au.slices[%s]" % tag)
        r_lsb = r_pic["slice_pic_order_cnt_lsb"]
        if r_lsb is not None:
            check(c_au["poc_lsb"] == r_lsb, "ref_au.poc_lsb[%s]" % tag,
                  "%r vs %r" % (c_au["poc_lsb"], r_lsb))
        else:
            check(c_au["is_idr"] is True and c_au["poc_lsb"] == 0, "ref_au.idr_lsb[%s]" % tag)
    check(ref.get("apple_limits_all_pass") is True, "ref_limits_pass[%s]" % tag)


def main():
    print("== cinehevc Host test runner ==")
    for p in (MAIN, LEN4, MAIN10, VT30, VT60, ANALYZER, MANIFEST_PATH):
        if not os.path.exists(p):
            print("missing input: %s" % p)
            return 2
    clang = shutil.which("clang")
    if not clang:
        print("clang not found")
        return 2

    tmp = tempfile.mkdtemp(prefix="cinehevc_host_tests_")
    hvcc_path = os.path.join(tmp, "sample_main.hvcc")
    build_hvcc(MAIN, hvcc_path, include_sei=False)
    print("built hvcC record (main): %s (%d bytes)" % (hvcc_path, os.path.getsize(hvcc_path)))
    hvcc_vt30 = os.path.join(tmp, "vt30_1080p30.hvcc")
    f_vt = build_hvcc(VT30, hvcc_vt30, include_sei=True)
    print("built hvcC record (vt30, incl. SEI array): %s (%d bytes; profile=%d level=%d "
          "compat=0x%08x constraints=0x%012x)" % (
              hvcc_vt30, os.path.getsize(hvcc_vt30), f_vt["profile_idc"], f_vt["level"],
              f_vt["compat"], f_vt["cons"]))
    # independent 4-byte length-prefixed re-framing of the 1080p30 sample
    with open(VT30, "rb") as fh:
        vt30_raw = fh.read()
    vt30_nals = split_annexb(vt30_raw)
    vt30_len4_path = os.path.join(tmp, "vt30_1080p30_len4.h265")
    with open(vt30_len4_path, "wb") as fh:
        for n in vt30_nals:
            fh.write(len(n).to_bytes(4, "big"))
            fh.write(n)
    print("built len4 variant of vt30: %s (%d bytes, %d NALs)" % (
        vt30_len4_path, os.path.getsize(vt30_len4_path), len(vt30_nals)))
    unit_args = [MAIN, LEN4, MAIN10, hvcc_path, VT30, VT60, hvcc_vt30, vt30_len4_path]

    inc_flags = ["-I", os.path.join(P2, "include"), "-I", os.path.join(P2, "src", "cinehevc"),
                 "-I", os.path.join(P2, "tests", "host")]
    lib_srcs = sorted(
        os.path.join(P2, "src", "cinehevc", f)
        for f in os.listdir(os.path.join(P2, "src", "cinehevc")) if f.endswith(".c"))
    cli_srcs = sorted(
        os.path.join(P2, "src", "cli", f)
        for f in os.listdir(os.path.join(P2, "src", "cli")) if f.endswith(".c"))
    test_srcs = [
        os.path.join(P2, "tests", "host", f)
        for f in ("test_main.c", "test_host_core.c", "test_dpb.c", "test_session.c",
                  "chevc_test_backend.c")
    ]
    if len(lib_srcs) < 3:
        check(False, "host_sources", "expected >=3 .c under src/cinehevc, got %d" % len(lib_srcs))

    variants = []
    san_flags = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-g"]
    variants.append(("sanitize", san_flags))
    variants.append(("strict", []))

    test_bin = None
    cli_bin = None
    active_variant = None
    for name, extra in variants:
        tbin = os.path.join(tmp, "test_host_" + name)
        cbin = os.path.join(tmp, "cinehevc_cli_" + name)
        base = [clang, "-std=c11", "-Wall", "-Wextra", "-Werror"] + extra + inc_flags
        cmd_t = base + lib_srcs + test_srcs + ["-o", tbin]
        cmd_c = base + lib_srcs + cli_srcs + [os.path.join(P2, "tests", "host", "chevc_test_backend.c"),
                                              "-o", cbin]
        rc_t, out_t = run(cmd_t)
        rc_c, out_c = (0, "") if rc_t != 0 else run(cmd_c)
        if rc_t != 0 or rc_c != 0:
            print("build variant '%s' not used (rc=%d/%d)" % (name, rc_t, rc_c))
            if out_t.strip():
                print(out_t.strip()[:2000])
            if out_c.strip():
                print(out_c.strip()[:2000])
            continue
        # quick smoke for sanitizer variant: try running the binary
        rc_s, out_s = run([tbin] + unit_args)
        if name == "sanitize" and rc_s != 0 and ("Sanitizer" in out_s or "runtime error" in out_s):
            print("sanitizer variant failed at runtime; see output below, keeping it as failure")
            print(out_s[:4000])
        if name == "sanitize" and rc_s in (124, 127):
            print("sanitizer runtime unavailable (rc=%d), falling back to strict build" % rc_s)
            continue
        test_bin, cli_bin, active_variant = tbin, cbin, name
        check(True, "build_%s" % name, "compiled %d lib + %d test + %d cli sources" %
              (len(lib_srcs), len(test_srcs), len(cli_srcs)))
        break
    else:
        check(False, "build", "no variant built")
        print("RESULT: FAIL (%d checks, %d failures)" % (CHECKS, len(FAILURES)))
        return 1

    # ------------------------------------------------------------------
    # Unit tests
    # ------------------------------------------------------------------
    env = dict(os.environ)
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0")
    env.setdefault("UBSAN_OPTIONS", "halt_on_error=0:print_stacktrace=1")
    rc, out = run([test_bin] + unit_args, env=env)
    print("---- unit test output (%s build) ----" % active_variant)
    print(out)
    check(rc == 0, "unit_tests_exit", "rc=%d" % rc)
    check("HOST_TESTS:" in out and ", 0 failed" in out, "unit_tests_summary")
    check("Sanitizer" not in out and "runtime error" not in out, "no_sanitizer_reports")

    # ------------------------------------------------------------------
    # CLI tests on every normal sample in samples/MANIFEST.json
    # ------------------------------------------------------------------
    print("---- CLI tests (manifest samples) ----")
    with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    check(manifest.get("schema") == "p2-samples-manifest/v1", "manifest_schema")
    msamples = manifest.get("samples", [])
    check(len(msamples) >= 5, "manifest_sample_count", str(len(msamples)))
    for entry in msamples:
        name = entry["name"]
        path = os.path.join(P2, entry["path"])
        check(os.path.exists(path), "manifest_exists[%s]" % name)
        if not os.path.exists(path):
            continue
        rawb = open(path, "rb").read()
        check(len(rawb) == entry["bytes"], "manifest_size[%s]" % name)
        check(hashlib.sha256(rawb).hexdigest() == entry["sha256"], "manifest_sha256[%s]" % name)

    for entry in msamples:
        name = entry["name"]
        path = os.path.join(P2, entry["path"])
        if not os.path.exists(path):
            continue
        tag = name.replace(".h265", "")
        fmt = "len4" if entry["framing"] == "length_prefix_4" else "annexb"
        nal_len = 4 if fmt == "len4" else None
        t0 = time.monotonic()
        rc, doc, _ = cli_json(cli_bin, ["--input", path, "--format", fmt,
                                        "--backend", "offline", "--json"])
        elapsed = time.monotonic() - t0
        check(rc == 0, "cli_offline_rc[%s]" % tag, "rc=%d" % rc)
        if doc is None:
            continue
        check(doc["status"] == "ok", "cli_offline_status[%s]" % tag, doc.get("status"))
        st = doc["stream"]
        check(st["nal_count"] == entry["nal_count"], "manifest_nal_count[%s]" % tag,
              "%r vs %r" % (st["nal_count"], entry["nal_count"]))
        check(st["au_count"] == entry["au_count"], "manifest_au_count[%s]" % tag)
        check(doc["nal_type_counts"] == entry["nal_types"], "manifest_nal_types[%s]" % tag)
        ref = analyzer_reference(path, nal_len)
        compare_cli_with_reference(doc, ref, tag)
        aus = doc.get("access_units", [])
        outs = [e for e in doc.get("dpb_events", []) if e["type"] == "output"]
        decode_pocs = [a["poc"] for a in aus]
        out_pocs = [e["poc"] for e in outs]
        check(len(out_pocs) == len(aus), "cli_dpb_out_count[%s]" % tag,
              "%d vs %d" % (len(out_pocs), len(aus)))
        check(out_pocs == sorted(decode_pocs), "cli_dpb_out_display_order[%s]" % tag,
              "%r vs %r" % (out_pocs[:8], sorted(decode_pocs)[:8]))
        check(all(out_pocs[i] < out_pocs[i + 1] for i in range(len(out_pocs) - 1)),
              "cli_dpb_out_strictly_increasing[%s]" % tag)
        begins = [e for e in doc.get("dpb_events", []) if e["type"] == "begin"]
        check(len(begins) == len(aus), "cli_dpb_begins[%s]" % tag)
        first = aus[0] if aus else {}
        check(first.get("au_index") == 0 and first.get("poc") == 0 and first.get("is_idr") is True
              and first.get("is_irap") is True and first.get("slice_type") == 2
              and first.get("rps") == {"source": "sps_or_idr", "neg": 0, "pos": 0, "delta_pocs": 0},
              "cli_first_au_poc_rps[%s]" % tag, json.dumps(first)[:200])
        if name.startswith("vt_hevc_1080p"):
            check(entry["au_count"] in (30, 60), "vt_au_count[%s]" % tag)
            check(len(aus) >= 5 and aus[1]["rps"]["neg"] == 1, "vt_au1_rps[%s]" % tag)
            check(len(aus) >= 5 and aus[4]["rps"]["neg"] == 4 and aus[-1]["rps"]["neg"] == 4,
                  "vt_au4_last_rps[%s]" % tag)
            check(all(a["slice_type"] == 1 and a["first_nal_type"] == 1 for a in aus[1:]),
                  "vt_p_slices[%s]" % tag)
            check(all(e["flags"] == 0 for e in outs), "vt_no_eos_flush[%s]" % tag)
            check(out_pocs == list(range(entry["au_count"])), "vt_output_order[%s]" % tag)
            print("  %s: %d NALs, %d AUs, first RPS 0/0, max RPS neg=%d, offline parse %.3fs"
                  % (tag, st["nal_count"], len(aus), max(a["rps"]["neg"] for a in aus), elapsed))
        else:
            check([e["poc"] for e in outs] == [0, 1, 2, 3, 4, 5], "cli_dpb_output_order[%s]" % tag,
                  str([e["poc"] for e in outs]))
            check(all(e["flags"] == 0 for e in outs[:4]) and all(e["flags"] == 1 for e in outs[4:]),
                  "cli_dpb_eos_flush[%s]" % tag)
        # --backend none: HW_UNAVAILABLE proof
        rc, doc_n, _ = cli_json(cli_bin, ["--input", path, "--format", fmt,
                                          "--backend", "none", "--json"])
        check(rc == 2, "cli_none_rc[%s]" % tag, "rc=%d" % rc)
        if doc_n is not None:
            check(doc_n["status"] == "hw_unavailable", "cli_none_status[%s]" % tag)
            check(doc_n["backend"]["name"] == "null", "cli_none_backend[%s]" % tag)
            check(doc_n["errors"] and doc_n["errors"][0]["status"] == "ERR_HW_UNAVAILABLE"
                  and doc_n["errors"][0]["code"] == -9, "cli_none_error[%s]" % tag)
            check(len(doc_n.get("frames", [])) == 0, "cli_none_no_frames[%s]" % tag)
        # --backend mock: all frames MOCK/placeholder in display order, never hardware
        rc, doc_m, _ = cli_json(cli_bin, ["--input", path, "--format", fmt,
                                          "--backend", "mock", "--json"])
        check(rc == 0, "cli_mock_rc[%s]" % tag, "rc=%d" % rc)
        if doc_m is not None:
            check(doc_m["status"] == "ok", "cli_mock_status[%s]" % tag, doc_m.get("status"))
            fr = doc_m.get("frames", [])
            exp_n = entry["au_count"]
            check([f["poc"] for f in fr] == list(range(exp_n)), "cli_mock_frame_pocs[%s]" % tag,
                  "%r" % ([f["poc"] for f in fr][:10],))
            check(all(f["origin"] == "MOCK" and f["synthetic"] and f["is_placeholder"]
                      for f in fr), "cli_mock_frames_are_mock[%s]" % tag)
            check(all(f["origin"] != "D5500_HARDWARE" for f in fr),
                  "cli_mock_no_hw_origin[%s]" % tag)
            sess = doc_m["stats"].get("session", {})
            check(sess.get("tasks_completed") == exp_n and sess.get("frames_released") == exp_n,
                  "cli_mock_stats[%s]" % tag, json.dumps(sess)[:200])
            check(doc_m.get("errors") == [], "cli_mock_no_errors[%s]" % tag)
            exp_bd = ref["sps"][0]["bit_depth_luma"] if ref else 8
            # HOST-2: delivered frames use conformance-cropped visible dims
            # (analyzer coded_width/coded_height; VT 1080p -> 1920x1080, not 1088).
            exp_w = ref["sps"][0]["coded_width"] if ref else 0
            exp_h = ref["sps"][0]["coded_height"] if ref else 0
            check(all(f["bit_depth_luma"] == exp_bd for f in fr), "cli_mock_bitdepth[%s]" % tag)
            check(all(f["width"] == exp_w and f["height"] == exp_h for f in fr),
                  "cli_mock_dims[%s]" % tag, "%r vs %dx%d" % ([f.get("width") for f in fr[:2]], exp_w, exp_h))

    # hvcC import + 4-byte length-prefix equivalence on the 1080p30 sample
    rc_a, doc_a, _ = cli_json(cli_bin, ["--input", VT30, "--format", "annexb",
                                        "--backend", "offline", "--json"])
    rc_l, doc_l, _ = cli_json(cli_bin, ["--input", vt30_len4_path, "--format", "len4",
                                        "--backend", "offline", "--json"])
    check(rc_a == 0 and rc_l == 0 and doc_a is not None and doc_l is not None,
          "cli_vt30_len4_rc", "rc_a=%d rc_l=%d" % (rc_a, rc_l))
    if doc_a is not None and doc_l is not None:
        check(doc_a["stream"] == doc_l["stream"], "cli_vt30_len4_stream_equal")
        check(doc_a["sps"] == doc_l["sps"], "cli_vt30_len4_sps_equal")
        check(doc_a["pps"] == doc_l["pps"], "cli_vt30_len4_pps_equal")
        ka = [(a["poc"], a["poc_lsb"], a["first_nal_type"], a["slice_type"], a["byte_size"], a["rps"])
              for a in doc_a["access_units"]]
        kl = [(a["poc"], a["poc_lsb"], a["first_nal_type"], a["slice_type"], a["byte_size"], a["rps"])
              for a in doc_l["access_units"]]
        check(ka == kl, "cli_vt30_len4_aus_equal")
        check([e["poc"] for e in doc_a["dpb_events"] if e["type"] == "output"]
              == [e["poc"] for e in doc_l["dpb_events"] if e["type"] == "output"]
              == list(range(30)), "cli_vt30_len4_dpb_equal")

    # hvcC import through CLI
    rc, doc, _ = cli_json(cli_bin, ["--input", LEN4, "--format", "len4", "--hvcc", hvcc_path,
                                    "--backend", "mock", "--json"])
    check(rc == 0 and doc is not None and doc["status"] == "ok", "cli_hvcc_mock",
          "rc=%d" % rc)
    if doc is not None:
        check(len(doc.get("frames", [])) == 6, "cli_hvcc_frames")
    rc, doc, _ = cli_json(cli_bin, ["--input", vt30_len4_path, "--format", "len4",
                                    "--hvcc", hvcc_vt30, "--backend", "mock", "--json"])
    check(rc == 0 and doc is not None and doc["status"] == "ok", "cli_hvcc_vt30_len4_mock",
          "rc=%d" % rc)
    if doc is not None:
        fr = doc.get("frames", [])
        check(len(fr) == 30 and [f["poc"] for f in fr] == list(range(30)),
              "cli_hvcc_vt30_frames")
        sp = doc.get("sps", [{}])[0] if doc.get("sps") else {}
        check(sp.get("width") == 1920 and sp.get("height") == 1088
              and sp.get("coded_height") == 1080 and sp.get("conformance_window_flag") is True,
              "cli_hvcc_vt30_crop", json.dumps(sp)[:200])
        check(doc.get("pps", [{}])[0].get("entropy_coding_sync_enabled") is True,
              "cli_hvcc_vt30_pps")

    # HOST-3 continuous same-sps_id overwrite: concatenate main 128x96 8-bit +
    # main10 160x120 10-bit normal streams and decode in ONE CLI session/analysis
    # with no EOS/finish/recover in between.  Every AU must keep its first-slice
    # SPS/PPS/RPS snapshot (main last AU stays 128x96/8-bit, RPS neg2/pos2).
    concat_path = os.path.join(tmp, "concat_main_main10.h265")
    with open(MAIN, "rb") as fh1:
        raw_main_bytes = fh1.read()
    with open(MAIN10, "rb") as fh2:
        raw_main10_bytes = fh2.read()
    with open(concat_path, "wb") as fh:
        fh.write(raw_main_bytes + raw_main10_bytes)
    rc, doc_cm, _ = cli_json(cli_bin, ["--input", concat_path, "--format", "annexb",
                                       "--backend", "mock", "--json"])
    check(rc == 0 and doc_cm is not None and doc_cm.get("status") == "ok",
          "cli_continuous_sps_mock_rc", "rc=%d" % rc)
    if doc_cm is not None:
        fr = doc_cm.get("frames", [])
        check(len(fr) == 12, "cli_continuous_sps_frames", "n=%d" % len(fr))
        check([f["poc"] for f in fr] == [0, 1, 2, 3, 4, 5, 0, 1, 2, 3, 4, 5],
              "cli_continuous_sps_pocs", "%r" % ([f["poc"] for f in fr],))
        check(all((f["width"], f["height"], f["bit_depth_luma"], f["bit_depth_chroma"])
                  == (128, 96, 8, 8) for f in fr[:6]),
              "cli_continuous_sps_main_geom", "%r" % ([(f["width"], f["height"], f["bit_depth_luma"]) for f in fr[:6]],))
        check(all((f["width"], f["height"], f["bit_depth_luma"], f["bit_depth_chroma"])
                  == (160, 120, 10, 10) for f in fr[6:]),
              "cli_continuous_sps_main10_geom", "%r" % ([(f["width"], f["height"], f["bit_depth_luma"]) for f in fr[6:]],))
        check(all(f["origin"] == "MOCK" and f["is_placeholder"] for f in fr),
              "cli_continuous_sps_mock_origin")
        check(doc_cm.get("errors") == [], "cli_continuous_sps_no_errors")
    rc, doc_co, _ = cli_json(cli_bin, ["--input", concat_path, "--format", "annexb",
                                       "--backend", "offline", "--json"])
    check(rc == 0 and doc_co is not None and doc_co.get("status") == "ok",
          "cli_continuous_sps_offline_rc", "rc=%d" % rc)
    if doc_co is not None:
        aus = doc_co.get("access_units", [])
        check(len(aus) == 12, "cli_continuous_sps_offline_aus", "n=%d" % len(aus))
        rps5 = aus[5]["rps"] if len(aus) > 5 else {}
        check(rps5.get("neg") == 2 and rps5.get("pos") == 2 and rps5.get("delta_pocs") == 4,
              "cli_continuous_sps_au5_rps_snapshot", json.dumps(rps5))
        outs = [e["poc"] for e in doc_co.get("dpb_events", []) if e["type"] == "output"]
        check(outs == [0, 1, 2, 3, 4, 5, 0, 1, 2, 3, 4, 5],
              "cli_continuous_sps_offline_output_order", "%r" % (outs,))

    # trace option produces trace records with evidence labels
    rc, doc, _ = cli_json(cli_bin, ["--input", MAIN, "--format", "annexb", "--backend", "mock",
                                    "--trace", "--json"])
    check(rc == 0 and doc is not None, "cli_trace_rc")
    if doc is not None:
        tr = doc.get("trace", [])
        check(len(tr) > 0, "cli_trace_nonempty")
        check(any(t["cmd_code"] == 4 for t in tr) if tr else False, "cli_trace_dispatch")
        check(all(t["evidence"] == "VERIFIED" for t in tr if t["cmd_code"] < 0x100),
              "cli_trace_evidence_host")

    # text output smoke
    rc, out = run([cli_bin, "--input", MAIN, "--format", "annexb", "--backend", "offline"])
    check(rc == 0 and "status: ok" in out and "SPS[0]: 128x96" in out, "cli_text_offline")
    rc, out = run([cli_bin, "--input", MAIN, "--format", "annexb", "--backend", "none"])
    check(rc == 2 and "hw_unavailable" in out, "cli_text_none_hw_unavailable")

    # CLI negative: truncated input and zero-length NAL rejected with JSON error
    trunc_path = os.path.join(tmp, "truncated.h265")
    with open(MAIN, "rb") as fh:
        raw_main = fh.read()
    with open(trunc_path, "wb") as fh:
        fh.write(raw_main[:50])
    rc, doc, _ = cli_json(cli_bin, ["--input", trunc_path, "--format", "annexb",
                                    "--backend", "offline", "--json"])
    check(rc == 1 and doc is not None and doc["status"] == "ERR_INVALID_BITSTREAM"
          and len(doc.get("errors", [])) > 0, "cli_truncated_rejected", "rc=%d" % rc)
    zero_path = os.path.join(tmp, "zero_len.h265")
    with open(zero_path, "wb") as fh:
        fh.write(b"\x00\x00\x00\x00")
    rc, doc, _ = cli_json(cli_bin, ["--input", zero_path, "--format", "len4",
                                    "--backend", "offline", "--json"])
    check(rc == 1 and doc is not None and doc["status"] == "ERR_INVALID_BITSTREAM",
          "cli_zero_length_rejected", "rc=%d" % rc)
    rc, out = run([cli_bin])
    check(rc == 64, "cli_missing_args_rc", "rc=%d" % rc)

    shutil.rmtree(tmp, ignore_errors=True)
    print("---- summary ----")
    print("build variant: %s" % active_variant)
    print("checks: %d, failures: %d" % (CHECKS, len(FAILURES)))
    if FAILURES:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
