#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-only build + test runner for the P2 cinebridge bridge prototype.

Compiles src/bridge/host_shim.c + src/bridge/cinebridge_host.c with
tests/bridge/test_bridge.c using clang -std=c11 -Wall -Wextra -Werror
(-pedantic), runs it, then repeats with ASan/UBSan.  Also runs the phase-1
contract selftest and C++17 header-only checks as regressions.

Strictly offline and device-free: no network, no audio, no iPad, no IOKit,
no kext/kernel build/writing outside this P2 directory and a temporary build
directory.  Raw tool outputs are written to <P2>/evidence/logs/.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

P2 = Path(__file__).resolve().parents[2]
INC = P2 / "include"
LOGS = P2 / "evidence" / "logs"
BRIDGE_SRCS = [P2 / "src" / "bridge" / "host_shim.c",
               P2 / "src" / "bridge" / "cinebridge_host.c"]
TEST_SRC = P2 / "tests" / "bridge" / "test_bridge.c"
SELFTEST_SRC = P2 / "tests" / "bridge" / "cinebridge_contract_selftest.c"


def run_cmd(cmd, cwd=None, env=None, input_text=None):
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def write_log(name, lines):
    LOGS.mkdir(parents=True, exist_ok=True)
    path = LOGS / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def main():
    failures = []
    summary = []

    if not TEST_SRC.is_file() or any(not p.is_file() for p in BRIDGE_SRCS):
        print("FAIL: missing bridge source or test file")
        return 1
    cc = shutil.which("clang") or shutil.which("cc")
    cxx = shutil.which("clang++") or shutil.which("c++")
    if not cc:
        print("FAIL: no host C compiler found")
        return 1

    print(f"P2 root: {P2}")
    print(f"CC: {cc}")
    print(f"CXX: {cxx or '(not found)'}")
    print(f"LOGS: {LOGS}")

    base_flags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                  "-I", str(INC)]
    srcs = [str(p) for p in BRIDGE_SRCS] + [str(TEST_SRC)]

    with tempfile.TemporaryDirectory(prefix="cinebridge_bridge_test_") as tmp:
        # 1) normal build ---------------------------------------------------
        bin_norm = os.path.join(tmp, "test_bridge")
        cmd = [cc] + base_flags + srcs + ["-o", bin_norm]
        rc, out, err = run_cmd(cmd)
        write_log("bridge_build.log", [
            "step: normal build (clang -std=c11 -Wall -Wextra -Werror -pedantic)",
            "command: " + " ".join(cmd),
            f"exit_code: {rc}",
            "--- stdout ---", out.rstrip(),
            "--- stderr ---", err.rstrip(),
        ])
        summary.append(("build_normal", rc))
        print(f"[build normal] exit={rc}")
        if out.strip():
            print(out.rstrip())
        if err.strip():
            print(err.rstrip())
        if rc != 0:
            failures.append(f"normal build failed (exit {rc})")

        # 2) normal run -----------------------------------------------------
        if rc == 0:
            rc_run, out_run, err_run = run_cmd([bin_norm])
            write_log("bridge_tests.log", [
                "step: normal test run (host simulation only)",
                f"binary: {bin_norm}",
                "concurrency: single-threaded host simulation only; concurrent access not supported/tested",
                f"exit_code: {rc_run}",
                "--- stdout ---", out_run.rstrip(),
                "--- stderr ---", err_run.rstrip(),
            ])
            summary.append(("tests_normal", rc_run))
            print(out_run.rstrip())
            if err_run.strip():
                print(err_run.rstrip())
            print(f"[test normal] exit={rc_run}")
            if rc_run != 0 or "0 failures -> PASS" not in out_run:
                failures.append(f"normal tests failed (exit {rc_run})")

        # 3) sanitized build/run -------------------------------------------
        san_flags = base_flags + ["-fsanitize=address,undefined",
                                  "-fno-omit-frame-pointer", "-g", "-O1"]
        bin_san = os.path.join(tmp, "test_bridge_san")
        cmd_san = [cc] + san_flags + srcs + ["-o", bin_san]
        rc_sb, out_sb, err_sb = run_cmd(cmd_san)
        write_log("bridge_build_sanitized.log", [
            "step: ASan/UBSan build (clang -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1)",
            "command: " + " ".join(cmd_san),
            f"exit_code: {rc_sb}",
            "--- stdout ---", out_sb.rstrip(),
            "--- stderr ---", err_sb.rstrip(),
        ])
        summary.append(("build_sanitized", rc_sb))
        print(f"[build sanitized] exit={rc_sb}")
        if rc_sb != 0:
            if err_sb.strip():
                print(err_sb.rstrip())
            failures.append(f"sanitized build failed (exit {rc_sb})")

        if rc_sb == 0:
            env = os.environ.copy()
            env["UBSAN_OPTIONS"] = "print_stacktrace=1"
            rc_sr, out_sr, err_sr = run_cmd([bin_san], env=env)
            write_log("bridge_tests_sanitized.log", [
                "step: ASan/UBSan test run (host simulation only)",
                "note: ASAN_OPTIONS=detect_leaks=1 is not supported on this macOS platform (observed: 'AddressSanitizer: detect_leaks is not supported on this platform'); leak checking is done by the prototype's own host/shim counters and destroy report, while ASan checks OOB/UAF/double-free and UBSan checks undefined behaviour.",
                "env: UBSAN_OPTIONS=print_stacktrace=1",
                f"exit_code: {rc_sr}",
                "--- stdout ---", out_sr.rstrip(),
                "--- stderr ---", err_sr.rstrip(),
            ])
            summary.append(("tests_sanitized", rc_sr))
            print(out_sr.rstrip())
            if err_sr.strip():
                print(err_sr.rstrip())
            print(f"[test sanitized] exit={rc_sr}")
            if rc_sr != 0 or "0 failures -> PASS" not in out_sr:
                failures.append(f"sanitized tests failed (exit {rc_sr})")

        # 4) phase-1 contract selftest regression --------------------------
        if SELFTEST_SRC.is_file():
            bin_selftest = os.path.join(tmp, "contract_selftest")
            cmd_st = [cc] + base_flags + [str(SELFTEST_SRC), "-o", bin_selftest]
            rc_s, out_s, err_s = run_cmd(cmd_st)
            lines = [
                "step: phase-1 contract selftest regression",
                "command: " + " ".join(cmd_st),
                f"compile_exit: {rc_s}",
                "--- compile stdout ---", out_s.rstrip(),
                "--- compile stderr ---", err_s.rstrip(),
            ]
            run_ok = False
            if rc_s == 0:
                rc_s2, out_s2, err_s2 = run_cmd([bin_selftest])
                lines += [f"run_exit: {rc_s2}", "--- run stdout ---", out_s2.rstrip(),
                          "--- run stderr ---", err_s2.rstrip()]
                run_ok = (rc_s2 == 0 and "0 failures -> PASS" in out_s2)
                print(f"[contract selftest] exit={rc_s2}")
                if out_s2.strip():
                    print(out_s2.rstrip())
            else:
                print(f"[contract selftest] compile exit={rc_s}")
            write_log("bridge_contract_selftest.log", lines)
            summary.append(("contract_selftest", 0 if run_ok else 1))
            if not run_ok:
                failures.append("phase-1 contract selftest regression failed")

    # 5) C++17 header-only syntax check -----------------------------------
    if cxx:
        snippet = ('#include "cinebridge/cinebridge_contract.h"\n'
                   '#include "cinebridge/host_shim.h"\n'
                   '#include "cinebridge/cinebridge_host.h"\n'
                   'int main() { return 0; }\n')
        cmd_cxx = [cxx, "-x", "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-pedantic", "-I", str(INC), "-fsyntax-only", "-"]
        rc_c, out_c, err_c = run_cmd(cmd_cxx, input_text=snippet)
        write_log("bridge_cpp_header_check.log", [
            "step: C++17 header-only syntax check",
            "command: " + " ".join(cmd_cxx),
            f"exit_code: {rc_c}",
            "--- stdout ---", out_c.rstrip(),
            "--- stderr ---", err_c.rstrip(),
        ])
        summary.append(("cpp17_headers", rc_c))
        print(f"[C++17 headers] exit={rc_c}")
        if rc_c != 0:
            if err_c.strip():
                print(err_c.rstrip())
            failures.append(f"C++17 header check failed (exit {rc_c})")

    # summary log -----------------------------------------------------------
    lines = ["cinebridge bridge host test summary (HOST-ONLY SIMULATION; NOT hardware/XNU)",
             f"P2_ROOT: {P2}"]
    for name, rc in summary:
        lines.append(f"{name}: {'PASS' if rc == 0 else 'FAIL'} (exit {rc})")
    lines.append(f"failures: {len(failures)}")
    for item in failures:
        lines.append(" - " + item)
    lines.append("concurrency: single-threaded host simulation only; no concurrent access is supported or tested")
    lines.append("raw logs: evidence/logs/bridge_build.log, bridge_tests.log, bridge_build_sanitized.log, bridge_tests_sanitized.log, bridge_contract_selftest.log, bridge_cpp_header_check.log")
    write_log("bridge_summary.log", lines)

    if failures:
        print("RESULT: FAIL")
        for item in failures:
            print(" -", item)
        return 1
    print("RESULT: PASS (host simulation only; NOT XNU/hardware/kext)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
