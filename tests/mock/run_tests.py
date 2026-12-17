#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# -*- coding: utf-8 -*-
"""tests/mock/run_tests.py -- build and run the P2 mock/protocol test suite.

Offline only: no device, no network, no audio, no firmware.
What this script does:
  1. Compiles the clean-room C11 protocol model (src/mock/cine_d5500_protocol.c)
     and the simulated backend (src/mock/cine_mock_backend.c) together with the
     C tests (tests/mock/test_protocol.c, tests/mock/test_mock_backend.c) using
     clang with STRICT flags: -std=c11 -Wall -Wextra -Werror.
  2. Repeats the C builds/tests with AddressSanitizer + UndefinedBehaviorSanitizer
     (-fsanitize=address,undefined).  On macOS arm64 LeakSanitizer is not
     supported, so leak checks rely on the mock's own live-buffer/surface
     counters returning to zero plus ASan heap-use-after-free/overflow checks.
  3. Compiles the REAL Host library (src/cinehevc/*.c) with the mock backend
     and tests/mock/test_host_e2e.c, then runs the end-to-end driver against
     the normal HEVC samples under samples/ (Annex B Main, Annex B Main10,
     4-byte length-prefixed Main), both strict and ASan+UBSan:
       decoder/session open -> feed Annex B -> AU submit -> mock completion ->
       output frames (origin=MOCK placeholder) -> flush -> close; plus cancel,
       timeout, recover/reset stale-completion discard, parameter-set /
       resolution change via valid normal streams + recover, and hardware-only
       request rejection (HW_UNAVAILABLE).  Host source/headers are only read
       and compiled into /tmp; they are never modified.
  4. Runs the Python golden-vector cross-check
     (tools/d5500_protocol_offline.py) which loads the P1.3 protocol model
     READ-ONLY and compares its output verbatim with the C model, plus
     hard-coded literals from the P1.3 report artifact.

SCOPE / COUNT INTERPRETATION (do not misread these counts):
  * The golden-vector check count (e.g. 156/156) only means the C clean-room encoder
    reproduced the read-only P1.3 Python model wire bytes and hard-coded report
    literals for the listed inputs: cross-implementation consistency of the
    Host->MTX wire format.  NOT firmware acceptance, NOT hardware feasibility.
  * Protocol/mock/Host+Mock e2e check counts are offline model/simulation and
    internal-consistency checks.  The mock's accept rules are tuned to Host
    library conventions (e.g. it accepts matching 1920x1088 task/surface pairs);
    it does NOT validate HEVC conformance.
  * None of these counts is a real-device progress or acceptance metric;
    KG0-M0..KG5 remain NOT RUN/BLOCKED (see docs/bringup-plan.md).  New
    Host/Mock/Bridge features are frozen until KG0/M0 is closed.

Usage (any cwd):
    python3 -I tests/mock/run_tests.py
    python3 -I tests/mock/run_tests.py --log /tmp/cine_hevc_p2/mock_tests.log
    python3 -I tests/mock/run_tests.py --e2e-log /tmp/cine_hevc_p2/e2e.log
    python3 -I tests/mock/run_tests.py --skip-sanitizer
    python3 -I tests/mock/run_tests.py --skip-host-e2e
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

P2_ROOT = Path(__file__).resolve().parents[2]
TESTS_DIR = P2_ROOT / "tests" / "mock"
MOCK_SRC = P2_ROOT / "src" / "mock"
HOST_SRC = P2_ROOT / "src" / "cinehevc"
SAMPLES_DIR = P2_ROOT / "samples"
INCLUDE_DIR = P2_ROOT / "include"
INCLUDE_D5500 = INCLUDE_DIR / "cined5500"
INCLUDE_CINEHEVC = INCLUDE_DIR / "cinehevc"
OFFLINE_TOOL = P2_ROOT / "tools" / "d5500_protocol_offline.py"

STRICT_FLAGS = ["-std=c11", "-Wall", "-Wextra", "-Werror"]
SAN_FLAGS = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-g", "-O1"]

E2E_SAMPLES = [
    SAMPLES_DIR / "sample_main_128x96_6f.h265",
    SAMPLES_DIR / "sample_main10_160x120_6f.h265",
    SAMPLES_DIR / "sample_main_128x96_6f_len4.h265",
]


class Transcript:
    def __init__(self, log_path: Optional[Path]) -> None:
        self.lines: List[str] = []
        self.log_path = log_path

    def say(self, text: str = "") -> None:
        print(text)
        self.lines.append(text)

    def save(self) -> None:
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self.log_path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")


def run_cmd(cmd: List[str], timeout: int = 300, env: Optional[Dict[str, str]] = None
            ) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=timeout, env=env)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT after %d s" % timeout
    except OSError as exc:
        return 127, "", "OSError: %s" % exc


def write_text(path: Optional[Path], text: str) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", default=None, help="optional path for the raw transcript")
    ap.add_argument("--e2e-log", default=None,
                    help="optional path for the strict Host+Mock e2e driver output")
    ap.add_argument("--skip-sanitizer", action="store_true",
                    help="do not build/run the ASan+UBSan binaries")
    ap.add_argument("--skip-host-e2e", action="store_true",
                    help="skip compiling/running Host sources + mock e2e (NOT recommended)")
    ap.add_argument("--keep-build-dir", action="store_true",
                    help="keep the temporary build directory under /tmp/cine_hevc_p2")
    args = ap.parse_args(argv)

    tr = Transcript(Path(args.log) if args.log else None)
    results: List[Tuple[str, bool, str]] = []
    started = time.time()

    tr.say("=" * 78)
    tr.say("tests/mock/run_tests.py -- offline mock + protocol + Host+Mock e2e test suite")
    tr.say("(SIMULATED backend + clean-room protocol model; NOT hardware/firmware)")
    tr.say("P2 root: %s" % P2_ROOT)
    tr.say("=" * 78)

    clang = shutil.which("clang") or "/usr/bin/clang"
    rc, out, err = run_cmd([clang, "--version"], timeout=20)
    clang_version = (out.splitlines() or ["unknown"])[0] if rc == 0 else "unavailable: " + err.strip()
    tr.say("compiler: %s (%s)" % (clang, clang_version))
    tr.say("python  : %s" % sys.version.splitlines()[0])

    tmp_root = Path("/tmp/cine_hevc_p2")
    try:
        tmp_root.mkdir(parents=True, exist_ok=True)
        build_dir = Path(tempfile.mkdtemp(prefix="mock_tests_", dir=str(tmp_root)))
    except OSError:
        build_dir = Path(tempfile.mkdtemp(prefix="mock_tests_"))
    tr.say("build dir: %s" % build_dir)
    tr.say("")

    base_inc = ["-I", str(INCLUDE_DIR), "-I", str(INCLUDE_CINEHEVC), "-I", str(INCLUDE_D5500)]
    protocol_c = str(MOCK_SRC / "cine_d5500_protocol.c")
    backend_c = str(MOCK_SRC / "cine_mock_backend.c")
    test_proto_c = str(TESTS_DIR / "test_protocol.c")
    test_backend_c = str(TESTS_DIR / "test_mock_backend.c")
    cli_c = str(TESTS_DIR / "protocol_vector_cli.c")
    e2e_c = str(TESTS_DIR / "test_host_e2e.c")

    def compile_step(name: str, sources: List[str], out_name: str, extra: List[str]) -> Optional[Path]:
        out_path = build_dir / out_name
        cmd = [clang] + STRICT_FLAGS + extra + base_inc + sources + ["-o", str(out_path)]
        tr.say("$ " + " ".join(cmd))
        rc_, out_, err_ = run_cmd(cmd)
        if out_.strip():
            tr.say(out_.rstrip())
        if err_.strip():
            tr.say(err_.rstrip())
        ok = (rc_ == 0) and out_path.is_file()
        results.append((name, ok, "exit %d" % rc_))
        tr.say("[%s] %s (exit %d)" % ("PASS" if ok else "FAIL", name, rc_))
        tr.say("")
        return out_path if ok else None

    def run_binary_step(name: str, binary: Path, extra_args: Optional[List[str]] = None,
                        env: Optional[Dict[str, str]] = None,
                        log_capture: Optional[List[str]] = None) -> None:
        cmd = [str(binary)] + (extra_args or [])
        tr.say("$ " + " ".join(cmd))
        rc_, out_, err_ = run_cmd(cmd, timeout=300, env=env)
        if out_.strip():
            tr.say(out_.rstrip())
        if err_.strip():
            tr.say(err_.rstrip())
        if log_capture is not None:
            log_capture.append("$ " + " ".join(cmd) + "\n" + out_ + err_)
        ok = (rc_ == 0)
        results.append((name, ok, "exit %d" % rc_))
        tr.say("[%s] %s (exit %d)" % ("PASS" if ok else "FAIL", name, rc_))
        tr.say("")

    # ---- 1. strict proxy/model/cli builds -----------------------------------
    strict_proto = compile_step(
        "build strict test_protocol",
        [protocol_c, test_proto_c], "test_protocol", [])
    strict_backend = compile_step(
        "build strict test_mock_backend",
        [protocol_c, backend_c, test_backend_c], "test_mock_backend", [])
    strict_cli = compile_step(
        "build strict protocol_vector_cli",
        [protocol_c, cli_c], "protocol_vector_cli", [])

    # ---- 2. strict proxy/model test runs ------------------------------------
    if strict_proto is not None:
        run_binary_step("run strict test_protocol", strict_proto)
    else:
        results.append(("run strict test_protocol", False, "build failed"))
    if strict_backend is not None:
        run_binary_step("run strict test_mock_backend", strict_backend)
    else:
        results.append(("run strict test_mock_backend", False, "build failed"))

    # ---- 3. sanitizer proxy/model builds/runs -------------------------------
    if args.skip_sanitizer:
        results.append(("sanitizer ASan+UBSan proxy/model", True,
                        "SKIPPED by --skip-sanitizer"))
        tr.say("[SKIP] sanitizer ASan+UBSan proxy/model builds/tests skipped by --skip-sanitizer")
        tr.say("")
    else:
        san_proto = compile_step(
            "build ASan+UBSan test_protocol",
            [protocol_c, test_proto_c], "test_protocol_san", SAN_FLAGS)
        san_backend = compile_step(
            "build ASan+UBSan test_mock_backend",
            [protocol_c, backend_c, test_backend_c], "test_mock_backend_san", SAN_FLAGS)
        san_env = dict(os.environ)
        # NOTE: detect_leaks is intentionally not set: LeakSanitizer is not
        # supported on macOS arm64 (it aborts with "detect_leaks is not
        # supported on this platform").
        san_env["ASAN_OPTIONS"] = "abort_on_error=1"
        san_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        if san_proto is not None:
            run_binary_step("run ASan+UBSan test_protocol", san_proto, env=san_env)
        else:
            results.append(("run ASan+UBSan test_protocol", False, "build failed"))
        if san_backend is not None:
            run_binary_step("run ASan+UBSan test_mock_backend", san_backend, env=san_env)
        else:
            results.append(("run ASan+UBSan test_mock_backend", False, "build failed"))

    # ---- 4. REAL Host library + mock backend + e2e driver --------------------
    host_srcs = sorted(str(p) for p in HOST_SRC.glob("*.c")) if HOST_SRC.is_dir() else []
    missing_samples = [str(p) for p in E2E_SAMPLES if not p.is_file()]
    e2e_args = [str(p) for p in E2E_SAMPLES]
    tr.say("Host sources (read-only, compiled into %s): %d file(s) under %s" %
           (build_dir, len(host_srcs), HOST_SRC))
    if args.skip_host_e2e:
        results.append(("Host+Mock e2e", True, "SKIPPED by --skip-host-e2e"))
        tr.say("[SKIP] Host+Mock e2e skipped by --skip-host-e2e")
        tr.say("")
    elif len(host_srcs) < 3:
        results.append(("Host+Mock e2e", False,
                        "Host sources missing: expected >=3 .c under %s, found %d"
                        % (HOST_SRC, len(host_srcs))))
        tr.say("[FAIL] Host+Mock e2e: Host sources missing (%d .c under %s)" %
               (len(host_srcs), HOST_SRC))
        tr.say("")
    elif missing_samples:
        results.append(("Host+Mock e2e", False, "missing samples: %s" % ", ".join(missing_samples)))
        tr.say("[FAIL] Host+Mock e2e: missing normal samples: %s" % ", ".join(missing_samples))
        tr.say("")
    else:
        e2e_sources = host_srcs + [protocol_c, backend_c, e2e_c]
        e2e_strict = compile_step("build strict Host+Mock test_host_e2e", e2e_sources,
                                  "test_host_e2e", [])
        if e2e_strict is not None:
            e2e_capture: List[str] = []
            run_binary_step("run strict Host+Mock test_host_e2e", e2e_strict,
                            extra_args=e2e_args, log_capture=e2e_capture)
            if args.e2e_log:
                write_text(Path(args.e2e_log), "\n".join(e2e_capture))
        else:
            results.append(("run strict Host+Mock test_host_e2e", False, "build failed"))
        if args.skip_sanitizer:
            results.append(("Host+Mock e2e ASan+UBSan", True, "SKIPPED by --skip-sanitizer"))
            tr.say("[SKIP] Host+Mock e2e ASan+UBSan skipped by --skip-sanitizer")
            tr.say("")
        else:
            e2e_san = compile_step("build ASan+UBSan Host+Mock test_host_e2e", e2e_sources,
                                   "test_host_e2e_san", SAN_FLAGS)
            if e2e_san is not None:
                san_env2 = dict(os.environ)
                san_env2["ASAN_OPTIONS"] = "abort_on_error=1"
                san_env2["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
                run_binary_step("run ASan+UBSan Host+Mock test_host_e2e", e2e_san,
                                extra_args=e2e_args, env=san_env2)
            else:
                results.append(("run ASan+UBSan Host+Mock test_host_e2e", False, "build failed"))

    # ---- 5. Python golden-vector cross-check against the P1.3 model --------
    py_cmd = [sys.executable, "-I", str(OFFLINE_TOOL)]
    if strict_cli is not None:
        py_cmd += ["--c-cli", str(strict_cli)]
    tr.say("$ " + " ".join(py_cmd))
    rc_, out_, err_ = run_cmd(py_cmd, timeout=240)
    if out_.strip():
        tr.say(out_.rstrip())
    if err_.strip():
        tr.say(err_.rstrip())
    markers_ok = ("RESULT: PASS" in out_ and "MATCH" in out_ and
                  "unconfirmed (P1.3 [U]" in out_)
    ok_py = (rc_ == 0) and markers_ok
    results.append(("python d5500_protocol_offline.py golden vectors", ok_py,
                    "exit %d%s" % (rc_, "" if markers_ok else "; markers missing")))
    tr.say("[%s] python d5500_protocol_offline.py golden vectors (exit %d)" %
           ("PASS" if ok_py else "FAIL", rc_))
    tr.say("")

    # ---- 6. summary ---------------------------------------------------------
    failures = [r for r in results if not r[1]]
    tr.say("=" * 78)
    tr.say("tests/mock summary (%d steps, %d failed, %.1f s):" %
           (len(results), len(failures), time.time() - started))
    for name, ok, detail in results:
        tr.say("  [%s] %s (%s)" % ("PASS" if ok else "FAIL", name, detail))
    overall = not failures
    tr.say("OVERALL: %s" % ("PASS" if overall else "FAIL"))
    tr.say("Scope note: tests validate the OFFLINE SIMULATED mock backend, the "
           "P1.3 wire-format model and Host+Mock integration semantics only; they "
           "do not touch hardware/firmware and do not prove DEVA firmware acceptance "
           "or pixel correctness. All mock output frames are origin=MOCK synthetic "
           "placeholders.")
    tr.say("Count interpretation (review finding: counts are NOT hardware/firmware/progress evidence):")
    tr.say("  - Golden-vector checks (e.g. 156/156): only C clean-room encoder == read-only "
           "P1.3 Python model wire bytes + hard-coded report literals for the listed "
           "inputs (cross-implementation consistency of Host->MTX wire format).")
    tr.say("  - Protocol/mock/Host+Mock e2e check counts: offline model/simulation and "
           "internal-consistency checks. Mock accept rules mirror Host conventions "
           "(e.g. accepts matching 1920x1088 pairs) and do NOT validate HEVC conformance.")
    tr.say("  - None of these counts proves firmware acceptance, hardware feasibility, pixel "
           "correctness, or real-device progress. KG0-M0..KG5 remain NOT RUN/BLOCKED; "
           "new Host/Mock/Bridge features are frozen until KG0/M0 closes (docs/14).")
    tr.say("  - Parser/trace e2e expectations include hard-coded external P1.3 analyzer / "
           "ffmpeg-trace truth constants; reverse accept-rule tests inject wrong geometry/"
           "bit-depth/chroma and assert zero-side-effect rejection.")
    tr.say("=" * 78)

    if not args.keep_build_dir:
        shutil.rmtree(str(build_dir), ignore_errors=True)
    tr.save()
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
