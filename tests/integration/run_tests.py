#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""P2 integration test runner (host-only, offline, no device/network/audio).

Runs:
  1. Adapter unit tests with LOCAL TEST DOUBLES for chevc_session_*.
  2. End-to-end Host + Mock + Adapter tests: compiles the REAL P2 Host
     implementation (src/cinehevc/*.c) + REAL simulated mock backend
     (src/mock/*.c) + src/integration/cine_monitor_adapter.c +
     tests/integration/test_e2e_host_mock.c and runs it on the normal HEVC
     samples under samples/.  Verifies:
       - HW capability probe is unavailable with explicit reason (null backend
         and mock under HW request both return CHEVC_ERR_HW_UNAVAILABLE);
       - hw_decoder_active stays false, output origin never D5500_HARDWARE;
       - software fallback callback/stats path (FFmpeg NEON fallback);
       - normal samples parsed by Host -> submit/complete/output/stats/close;
       - 1080p30/60 VideoToolbox-generated normal streams run through the
         offline TICK-mode pipeline when present (otherwise the test prints
         [NOT RUN] and still runs the 128x96 stream + 1080p surface/cadence
         model tests);
       - scripted mock fault -> Host ERROR -> adapter reset/recover -> replay
         and close cleanup.
     NOTE: the mock backend is a SIMULATION (synthetic placeholder frames);
     nothing here is real A10X/AppleD5500 hardware decoding.  Any Host/Mock
     implementation problem is reported as an honest FAIL (never worked around).
  3. samples/MANIFEST.json verification (tools/sample_manifest.py --check)
     plus an independent check of the 3 copied P1.2 normal samples and a
     no-firmware-files guard on samples/.
  4. Host VideoToolbox REPEATABILITY baseline verification
     (tests/integration/reference_frames.json, schema p2-vt-repeatability-baseline/v1):
     structural + sample-hash check via tools/sample_reference.py, and a live
     same-host VideoToolbox re-decode comparison when tools/vt_hevc_gen.m builds
     and runs.  This is same-host repeatability only (NOT an independent
     software reference, NOT bit-exact M3 baseline, never A10X/D5500 evidence).
  5. Independent FFmpeg native HEVC software reference baseline
     (tests/integration/independent_ffmpeg_reference.json,
     schema p2-independent-sw-reference/v1): structural check via
     tools/sample_sw_reference.py and live re-decode with the recorded local
     FFmpeg 4.4 native `hevc` software decoder (--ffmpeg path, -an, rawvideo
     pipe, no hwaccel) for 4 normal Annex-B samples (128x96 Main, 160x120
     Main10, 1080p30, 1080p60; 102 frames total).  This is the host M3
     pixel bit-exact comparison baseline, NOT device/hardware decode evidence.

Full output is saved to evidence/logs/integration_tests.log.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[2]
ADAPTER_C = P2_ROOT / "src" / "integration" / "cine_monitor_adapter.c"
ADAPTER_H = P2_ROOT / "src" / "integration" / "cine_monitor_adapter.h"
STUB_TEST_C = P2_ROOT / "tests" / "integration" / "test_adapter_stub.c"
E2E_TEST_C = P2_ROOT / "tests" / "integration" / "test_e2e_host_mock.c"
HOST_SRC_DIR = P2_ROOT / "src" / "cinehevc"
MOCK_SRC_DIR = P2_ROOT / "src" / "mock"
REFERENCE_JSON = P2_ROOT / "tests" / "integration" / "reference_frames.json"
SW_REFERENCE_JSON = P2_ROOT / "tests" / "integration" / "independent_ffmpeg_reference.json"
SW_REFERENCE_TOOL = P2_ROOT / "tools" / "sample_sw_reference.py"
VT_TOOL_M = P2_ROOT / "tools" / "vt_hevc_gen.m"
MANIFEST_TOOL = P2_ROOT / "tools" / "sample_manifest.py"
REFERENCE_TOOL = P2_ROOT / "tools" / "sample_reference.py"
LOG_PATH = P2_ROOT / "evidence" / "logs" / "integration_tests.log"

# Expected SHA-256 of the 3 byte-identical copies from P1.2 A3 evidence/samples.
P1_2_EXPECTED = {
    "sample_main_128x96_6f.h265":
        "27a65c307162dbc7469069ff7091d09e473daeb7f8cc0bca4a0496692d0e7253",
    "sample_main10_160x120_6f.h265":
        "af1281c6c1495535ed931b28880f8ba4aed929edbbff9986b665f3c5bb044e06",
    "sample_main_128x96_6f_len4.h265":
        "a74599e55529ccb18cfca75d8bf016fdd65e3d997dcc51d7f8ff3c1ea162f3ea",
}

LOG_LINES = []


def emit(line=""):
    print(line)
    LOG_LINES.append(line)


def run(cmd, timeout=240, cwd=None):
    try:
        p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                           timeout=timeout, cwd=str(cwd) if cwd else None)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT after %ds" % timeout
    except OSError as e:
        return 127, "", str(e)


def sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    results = []  # (name, state, detail)  state in PASS/FAIL/SKIP/NOT RUN

    def record(name, state, detail):
        results.append((name, state, detail))
        emit("[%s] %s — %s" % (state, name, detail))

    emit("=== CineMonitor P2 integration tests (host-only, offline) ===")
    emit("P2 root: %s" % P2_ROOT)
    emit("Python: %s" % sys.version.split()[0])
    emit("")

    cc = shutil.which("clang") or shutil.which("cc")
    emit("C compiler: %s" % (cc or "(not found)"))
    tmp = tempfile.mkdtemp(prefix="cine_hevc_p2_integration_")
    emit("temp dir: %s" % tmp)
    emit("")

    # ------------------------------------------------------------------
    # 1. Adapter unit tests with local test doubles
    # ------------------------------------------------------------------
    emit("--- [1] Integration adapter unit tests (local test doubles) ---")
    if not ADAPTER_C.is_file() or not ADAPTER_H.is_file() or not STUB_TEST_C.is_file():
        record("adapter stub tests", "FAIL", "missing adapter or stub test source")
    elif not cc:
        record("adapter stub tests", "FAIL", "no host C compiler")
    else:
        bin_path = os.path.join(tmp, "test_adapter_stub")
        cmd = [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
               "-I", str(P2_ROOT / "include"), "-I", str(P2_ROOT / "src" / "integration"),
               str(ADAPTER_C), str(STUB_TEST_C), "-o", bin_path]
        emit("compile: " + " ".join(cmd))
        rc, out, err = run(cmd)
        if out.strip():
            emit(out.rstrip())
        if err.strip():
            emit(err.rstrip())
        if rc != 0:
            record("adapter stub tests", "FAIL", "compile failed (exit %d)" % rc)
        else:
            emit("run: %s" % bin_path)
            rc2, out2, err2 = run([bin_path], timeout=60)
            if out2.strip():
                emit(out2.rstrip())
            if err2.strip():
                emit(err2.rstrip())
            ok = (rc2 == 0 and "0 failures -> PASS" in out2)
            m = re.search(r"integration adapter stub tests: (\d+) checks, (\d+) failures", out2)
            detail = ("exit=%d, %s checks, %s failures" % (rc2, m.group(1), m.group(2))
                      if m else "exit=%d" % rc2)
            record("adapter stub tests", "PASS" if ok else "FAIL", detail)
            try:
                logdir = P2_ROOT / "evidence" / "logs"
                logdir.mkdir(parents=True, exist_ok=True)
                (logdir / "integration_adapter_stub_tests.log").write_text(out2, encoding="utf-8")
            except OSError as e:
                emit("WARN: could not write adapter stub raw log: %s" % e)

            # Sanitized variant (ASan+UBSan) of the same adapter stub test.
            san_bin = os.path.join(tmp, "test_adapter_stub_san")
            san_cmd = [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                       "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-g",
                       "-I", str(P2_ROOT / "include"), "-I", str(P2_ROOT / "src" / "integration"),
                       str(ADAPTER_C), str(STUB_TEST_C), "-o", san_bin]
            emit("compile (ASan+UBSan): " + " ".join(san_cmd))
            rc_s, out_s, err_s = run(san_cmd)
            if out_s.strip():
                emit(out_s.rstrip())
            if err_s.strip():
                emit(err_s.rstrip())
            if rc_s != 0:
                record("adapter stub tests (ASan+UBSan)", "FAIL", "sanitizer compile failed (exit %d)" % rc_s)
            else:
                rc_s2, out_s2, err_s2 = run([san_bin], timeout=120)
                if out_s2.strip():
                    emit(out_s2.rstrip())
                if err_s2.strip():
                    emit(err_s2.rstrip())
                clean_s = ("Sanitizer" not in (out_s2 + err_s2) and "runtime error" not in (out_s2 + err_s2))
                ok_s = (rc_s2 == 0 and "0 failures -> PASS" in out_s2 and clean_s)
                m_s = re.search(r"integration adapter stub tests: (\d+) checks, (\d+) failures", out_s2)
                detail_s = ("exit=%d, %s checks, %s failures, sanitizer_clean=%s" % (
                    rc_s2, m_s.group(1), m_s.group(2), clean_s) if m_s else "exit=%d" % rc_s2)
                record("adapter stub tests (ASan+UBSan)", "PASS" if ok_s else "FAIL", detail_s)
                try:
                    (P2_ROOT / "evidence" / "logs" / "integration_adapter_stub_tests_san.log").write_text(
                        out_s2 + err_s2, encoding="utf-8")
                except OSError as e:
                    emit("WARN: could not write sanitized adapter stub log: %s" % e)
    emit("")

    # ------------------------------------------------------------------
    # 2. End-to-end Host + Mock + Adapter test
    # ------------------------------------------------------------------
    emit("--- [2] End-to-end Host + Mock + Adapter tests (real Host + simulated mock) ---")
    host_srcs = sorted(HOST_SRC_DIR.glob("*.c")) if HOST_SRC_DIR.is_dir() else []
    mock_srcs = sorted(MOCK_SRC_DIR.glob("*.c")) if MOCK_SRC_DIR.is_dir() else []
    emit("host sources: %d; mock sources: %d; adapter: %s; e2e test: %s" % (
        len(host_srcs), len(mock_srcs), ADAPTER_C.name, E2E_TEST_C.name))
    if not cc:
        record("e2e host+mock+adapter tests", "FAIL", "no host C compiler")
    elif not host_srcs or not mock_srcs:
        record("e2e host+mock+adapter tests", "FAIL",
               "missing peer sources (src/cinehevc=%d .c, src/mock=%d .c)" % (len(host_srcs), len(mock_srcs)))
    elif not E2E_TEST_C.is_file():
        record("e2e host+mock+adapter tests", "FAIL", "missing tests/integration/test_e2e_host_mock.c")
    else:
        e2e_bin = os.path.join(tmp, "test_e2e_host_mock")
        cmd = [cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
               "-I", str(P2_ROOT / "include"), "-I", str(P2_ROOT / "src" / "integration")]
        cmd += [str(p) for p in host_srcs] + [str(p) for p in mock_srcs]
        cmd += [str(ADAPTER_C), str(E2E_TEST_C), "-o", e2e_bin]
        emit("compile: " + " ".join(cmd))
        rc, out, err = run(cmd)
        if out.strip():
            emit(out.rstrip())
        if err.strip():
            emit(err.rstrip())
        if rc != 0:
            record("e2e host+mock+adapter tests", "FAIL", "compile failed (exit %d)" % rc)
        else:
            emit("run: %s %s" % (e2e_bin, P2_ROOT))
            rc2, out2, err2 = run([e2e_bin, str(P2_ROOT)], timeout=300)
            if out2.strip():
                emit(out2.rstrip())
            if err2.strip():
                emit(err2.rstrip())
            try:
                logdir = P2_ROOT / "evidence" / "logs"
                logdir.mkdir(parents=True, exist_ok=True)
                (logdir / "integration_e2e_host_mock.log").write_text(out2 + err2, encoding="utf-8")
            except OSError as e:
                emit("WARN: could not write e2e raw log: %s" % e)
            m = re.search(r"E2E SUMMARY: (\d+) checks, (\d+) failures, (\d+) skipped", out2)
            failed_lines = [ln.strip() for ln in out2.splitlines() if ln.strip().startswith("[FAIL]")]
            notrun_lines = [ln.strip() for ln in out2.splitlines() if "[NOT RUN]" in ln]
            ok = (rc2 == 0 and "-> PASS" in out2 and m is not None and m.group(2) == "0")
            if m:
                detail = "exit=%d, %s checks, %s failures, %s skipped" % (
                    rc2, m.group(1), m.group(2), m.group(3))
            else:
                detail = "exit=%d (no E2E SUMMARY line)" % rc2
            record("e2e host+mock+adapter tests", "PASS" if ok else "FAIL", detail)
            for ln in failed_lines:
                emit("    " + ln)
            for ln in notrun_lines:
                emit("    " + ln)

            # Sanitized variant (ASan+UBSan) of the same Host+Mock+Adapter E2E test.
            e2e_san = os.path.join(tmp, "test_e2e_host_mock_san")
            san_cmd = [cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                       "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-g",
                       "-I", str(P2_ROOT / "include"), "-I", str(P2_ROOT / "src" / "integration")]
            san_cmd += [str(p) for p in host_srcs] + [str(p) for p in mock_srcs]
            san_cmd += [str(ADAPTER_C), str(E2E_TEST_C), "-o", e2e_san]
            emit("compile (ASan+UBSan): " + " ".join(san_cmd))
            rc_s, out_s, err_s = run(san_cmd)
            if out_s.strip():
                emit(out_s.rstrip())
            if err_s.strip():
                emit(err_s.rstrip())
            if rc_s != 0:
                record("e2e host+mock+adapter tests (ASan+UBSan)", "FAIL", "sanitizer compile failed (exit %d)" % rc_s)
            else:
                emit("run (ASan+UBSan): %s %s" % (e2e_san, P2_ROOT))
                rc_s2, out_s2, err_s2 = run([e2e_san, str(P2_ROOT)], timeout=300)
                if out_s2.strip():
                    emit(out_s2.rstrip())
                if err_s2.strip():
                    emit(err_s2.rstrip())
                clean_s = ("Sanitizer" not in (out_s2 + err_s2) and "runtime error" not in (out_s2 + err_s2))
                m_s = re.search(r"E2E SUMMARY: (\d+) checks, (\d+) failures, (\d+) skipped", out_s2)
                ok_s = (rc_s2 == 0 and "-> PASS" in out_s2 and m_s is not None and m_s.group(2) == "0" and clean_s)
                detail_s = ("exit=%d, %s checks, %s failures, %s skipped, sanitizer_clean=%s" % (
                    rc_s2, m_s.group(1), m_s.group(2), m_s.group(3), clean_s) if m_s else "exit=%d" % rc_s2)
                record("e2e host+mock+adapter tests (ASan+UBSan)", "PASS" if ok_s else "FAIL", detail_s)
                try:
                    (P2_ROOT / "evidence" / "logs" / "integration_e2e_host_mock_san.log").write_text(
                        out_s2 + err_s2, encoding="utf-8")
                except OSError as e:
                    emit("WARN: could not write sanitized E2E log: %s" % e)

            # When E2E fails, run the minimal Host-only reproducer (no adapter)
            # so the raw failure evidence for the Host/Mock/Bridge owner is in the log.
            repro_src = P2_ROOT / "tests" / "integration" / "repro_host_error_path_leak.c"
            if rc2 != 0 and repro_src.is_file():
                repro_bin = os.path.join(tmp, "repro_host_error_path_leak")
                rcmd = [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(P2_ROOT / "include")]
                rcmd += [str(p) for p in host_srcs] + [str(p) for p in mock_srcs]
                rcmd += [str(repro_src), "-o", repro_bin]
                rrc, rout, rerr = run(rcmd)
                if rrc == 0:
                    rrc2, rout2, rerr2 = run([repro_bin, str(P2_ROOT)], timeout=60)
                    emit("--- Host-only error-path leak reproducer (no adapter; raw evidence) ---")
                    emit("compile: " + " ".join(rcmd))
                    if rout2.strip():
                        emit(rout2.rstrip())
                    if rerr2.strip():
                        emit(rerr2.rstrip())
                    emit("reproducer exit=%d (1 = leak reproduced)" % rrc2)
                    try:
                        logdir = P2_ROOT / "evidence" / "logs"
                        logdir.mkdir(parents=True, exist_ok=True)
                        (logdir / "host_error_path_leak_evidence.log").write_text(
                            "command: %s %s\n\n%s%s" % (repro_bin, P2_ROOT, rout2, rerr2),
                            encoding="utf-8")
                    except OSError as e:
                        emit("WARN: could not write host leak evidence log: %s" % e)
                else:
                    emit("[SKIP] host error-path leak reproducer build failed (exit %d): %s" % (
                        rrc, (rerr or rout).strip()[:200]))
    emit("")

    # ------------------------------------------------------------------
    # 3. Sample manifest verification
    # ------------------------------------------------------------------
    emit("--- [3] Normal HEVC sample manifest verification ---")
    samples_dir = P2_ROOT / "samples"
    if not MANIFEST_TOOL.is_file():
        record("sample manifest", "FAIL", "missing tools/sample_manifest.py")
    else:
        rc, out, err = run([sys.executable, "-I", str(MANIFEST_TOOL),
                            "--samples-dir", str(samples_dir), "--check"])
        if out.strip():
            emit(out.rstrip())
        if err.strip():
            emit(err.rstrip())
        ok = (rc == 0 and "MANIFEST CHECK: PASS" in out)
        m = re.search(r"\((\d+) samples, (\d+) failures\)", out)
        record("sample manifest", "PASS" if ok else "FAIL",
               "tools/sample_manifest.py --check exit=%d%s" % (
                   rc, (", %s samples, %s failures" % (m.group(1), m.group(2))) if m else ""))

    copied_ok = True
    for name, want in sorted(P1_2_EXPECTED.items()):
        p = samples_dir / name
        if not p.is_file():
            copied_ok = False
            emit("[FAIL] missing copied sample: %s" % name)
            continue
        got = sha256_file(p)
        if got != want:
            copied_ok = False
            emit("[FAIL] copied sample sha mismatch: %s got=%s want=%s" % (name, got, want))
        else:
            emit("[PASS] copied sample byte-identical: %s (%d B, sha256=%s…)" % (
                name, p.stat().st_size, got[:16]))
    record("3 copied P1.2 samples identical", "PASS" if copied_ok else "FAIL",
           "sha256 compared to P1.2 constants")

    bad_files = []
    allowed_ext = {".h265", ".hevc"}
    firmware_like = []
    for p in sorted(samples_dir.iterdir()):
        if p.is_dir():
            bad_files.append(p.name + "/")
            continue
        low = p.name.lower()
        if p.suffix.lower() not in allowed_ext and p.name != "MANIFEST.json":
            bad_files.append(p.name)
        if p.suffix.lower() in {".bin", ".img", ".fw", ".14", ".10"} or "deva" in low or "firmware" in low:
            bad_files.append(p.name)
        if p.is_file() and p.stat().st_size == 97944:
            firmware_like.append(p.name)
    record("samples/ no firmware-like or stray files", "PASS" if not bad_files else "FAIL",
           "unexpected: %r" % bad_files if bad_files else "only *.h265 + MANIFEST.json present")
    record("samples/ no 97,944 B .14 DEVA firmware copy", "PASS" if not firmware_like else "FAIL",
           "size-97944 files: %r" % firmware_like if firmware_like else "none")

    sample_files = sorted([p.name for p in samples_dir.iterdir()
                           if p.is_file() and p.suffix.lower() in allowed_ext])
    vt_samples = [n for n in sample_files if n.startswith("vt_hevc_")]
    emit("sample files present (%d): %s" % (len(sample_files), ", ".join(sample_files)))
    record("1920x1080@30 / @60 generated samples present",
           "PASS" if len(vt_samples) >= 2 else "NOT RUN",
           ", ".join(vt_samples) if vt_samples else "VideoToolbox generation not available/not run")
    emit("")

    # ------------------------------------------------------------------
    # 4. Host VideoToolbox repeatability baseline verification
    #    (same-host repeatability ONLY; independent reference is section 5)
    # ------------------------------------------------------------------
    emit("--- [4] Host VideoToolbox repeatability baseline verification (same-host only) ---")
    ref_doc = None
    if not REFERENCE_JSON.is_file():
        record("VT repeatability baseline structural check", "NOT RUN",
               "tests/integration/reference_frames.json not generated (VideoToolbox unavailable?)")
        record("VT repeatability live re-decode comparison", "NOT RUN", "no VT repeatability json")
    else:
        ref_doc = json.loads(REFERENCE_JSON.read_text(encoding="utf-8"))
        rc, out, err = run([sys.executable, "-I", str(REFERENCE_TOOL), "check",
                            "--p2-root", str(P2_ROOT)])
        if out.strip():
            emit(out.rstrip())
        if err.strip():
            emit(err.rstrip())
        ok = (rc == 0 and "VT REPEATABILITY BASELINE CHECK: PASS" in out)
        record("VT repeatability baseline structural check", "PASS" if ok else "FAIL",
               "tools/sample_reference.py check exit=%d" % rc)

        vt_bin = os.path.join(tmp, "vt_hevc_gen")
        vt_build_ok = False
        if not VT_TOOL_M.is_file():
            emit("[SKIP] tools/vt_hevc_gen.m not present")
        elif not cc:
            emit("[SKIP] no host C compiler for vt_hevc_gen.m")
        else:
            vcmd = [cc, "-fobjc-arc", "-O2", "-Wno-deprecated-declarations",
                    "-framework", "Foundation", "-framework", "VideoToolbox",
                    "-framework", "CoreMedia", "-framework", "CoreVideo",
                    str(VT_TOOL_M), "-o", vt_bin]
            emit("compile vt tool: " + " ".join(vcmd))
            rc, out, err = run(vcmd)
            if err.strip():
                emit(err.rstrip())
            vt_build_ok = (rc == 0 and os.path.isfile(vt_bin))
            if not vt_build_ok:
                emit("[SKIP] vt_hevc_gen.m build failed (exit %d)" % rc)

        if ref_doc and vt_build_ok:
            live_ok = True
            compared_runs = 0
            for run_entry in ref_doc.get("runs", []):
                rel = run_entry.get("file", "")
                sample_path = P2_ROOT / rel
                name = run_entry.get("name", rel)
                if not sample_path.is_file():
                    live_ok = False
                    emit("[FAIL] live re-decode: missing sample %s" % rel)
                    continue
                out_json = os.path.join(tmp, "live_%s.json" % name.replace("/", "_"))
                rc, out, err = run([vt_bin, "decode", "--in", str(sample_path),
                                    "--name", name, "--out-json", out_json], timeout=120)
                if err.strip():
                    emit(err.rstrip())
                if rc != 0 or not os.path.isfile(out_json):
                    emit("[SKIP] live re-decode of %s returned rc=%d (host VideoToolbox unavailable?)" % (name, rc))
                    continue
                live = json.loads(Path(out_json).read_text(encoding="utf-8"))
                ref_frames = run_entry.get("frames", [])
                live_frames = live.get("frames", [])
                if live.get("sha256") != run_entry.get("sha256"):
                    live_ok = False
                    emit("[FAIL] live re-decode %s: file sha mismatch" % name)
                    continue
                if len(live_frames) != len(ref_frames):
                    live_ok = False
                    emit("[FAIL] live re-decode %s: frames %d != ref %d" % (name, len(live_frames), len(ref_frames)))
                    continue
                mismatch = 0
                for a, b in zip(live_frames, ref_frames):
                    for key in ("sha256_y", "sha256_uv", "sha256_nv12"):
                        if a.get(key) != b.get(key):
                            mismatch += 1
                            break
                if mismatch:
                    live_ok = False
                    emit("[FAIL] live re-decode %s: %d frame checksum mismatches vs VT repeatability baseline" % (name, mismatch))
                else:
                    compared_runs += 1
                    emit("[PASS] live re-decode %s: %d frames NV12 checksums match VT repeatability baseline" % (
                        name, len(live_frames)))
            if compared_runs > 0:
                record("VT repeatability live re-decode comparison", "PASS" if live_ok else "FAIL",
                       "%d runs re-decoded via host VideoToolbox and matched (same-host repeatability)" % compared_runs)
            else:
                record("VT repeatability live re-decode comparison", "NOT RUN",
                       "host VideoToolbox re-decode produced no comparable runs")
        else:
            record("VT repeatability live re-decode comparison", "NOT RUN", "vt tool unavailable")
    emit("")

    # ------------------------------------------------------------------
    # 5. Independent FFmpeg native HEVC software reference baseline (M3)
    # ------------------------------------------------------------------
    emit("--- [5] Independent FFmpeg native HEVC software reference baseline (M3 bit-exact baseline) ---")
    if not SW_REFERENCE_JSON.is_file() or not SW_REFERENCE_TOOL.is_file():
        record("independent FFmpeg sw reference structural check", "NOT RUN",
               "tests/integration/independent_ffmpeg_reference.json or tools/sample_sw_reference.py missing")
        record("independent FFmpeg sw reference live re-decode", "NOT RUN", "baseline missing")
    else:
        rc, out, err = run([sys.executable, "-I", str(SW_REFERENCE_TOOL), "check",
                            "--p2-root", str(P2_ROOT)])
        if out.strip():
            emit(out.rstrip())
        if err.strip():
            emit(err.rstrip())
        ok = (rc == 0 and "SW REFERENCE CHECK: PASS" in out)
        record("independent FFmpeg sw reference structural check", "PASS" if ok else "FAIL",
               "tools/sample_sw_reference.py check exit=%d" % rc)
        sw_doc = None
        try:
            sw_doc = json.loads(SW_REFERENCE_JSON.read_text(encoding="utf-8"))
        except Exception as e:
            emit("[FAIL] cannot read independent baseline json: %s" % e)
        ffbin = os.environ.get("A10X_FFMPEG") or os.environ.get("P2_FFMPEG") or (sw_doc or {}).get("tool", {}).get("path", "")
        ff_sha = (sw_doc or {}).get("tool", {}).get("sha256", "")
        if not ffbin or not os.path.isfile(ffbin):
            record("independent FFmpeg sw reference live re-decode", "NOT RUN",
                   "recorded local ffmpeg binary not present at %s" % (ffbin or "(none)"))
        elif sha256_file(Path(ffbin)) != ff_sha:
            record("independent FFmpeg sw reference live re-decode", "FAIL",
                   "local ffmpeg binary sha256 differs from recorded tool.sha256")
        else:
            rc2, out2, err2 = run([sys.executable, "-I", str(SW_REFERENCE_TOOL), "live-check",
                                   "--p2-root", str(P2_ROOT), "--file", str(SW_REFERENCE_JSON),
                                   "--ffmpeg", ffbin], timeout=180)
            if out2.strip():
                emit(out2.rstrip())
            if err2.strip():
                emit(err2.rstrip())
            ok2 = (rc2 == 0 and "SW REFERENCE LIVE: PASS" in out2)
            record("independent FFmpeg sw reference live re-decode", "PASS" if ok2 else "FAIL",
                   "4 samples (128x96 Main, 160x120 Main10, 1080p30/60) re-decoded by FFmpeg native hevc, exit=%d" % rc2)
    emit("")

    # ------------------------------------------------------------------
    # summary + log file
    # ------------------------------------------------------------------
    fails = [r for r in results if r[1] == "FAIL"]
    passes = [r for r in results if r[1] == "PASS"]
    skips = [r for r in results if r[1] in ("SKIP", "NOT RUN")]
    emit("=== SUMMARY: %d PASS, %d FAIL, %d SKIP/NOT RUN ===" % (len(passes), len(fails), len(skips)))
    for name, state, detail in results:
        emit("  %-6s %-42s %s" % (state, name, detail))
    emit("=== INTEGRATION TESTS: %s ===" % ("PASS" if not fails else "FAIL"))

    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        LOG_PATH.write_text("\n".join(LOG_LINES) + "\n", encoding="utf-8")
        print("log saved: %s" % LOG_PATH)
    except OSError as e:
        print("WARN: could not save log: %s" % e)

    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
