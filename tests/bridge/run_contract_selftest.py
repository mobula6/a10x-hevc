#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-only compile + conformance check for the P2 cinebridge contract.

Runs on the local Mac only: no device, no network, no audio, no kext, no
signing, no kernel build.  It compiles the host mock selftest with the local C
compiler into a temporary directory, runs it, and separately syntax-checks the
contract header as C++17.  The mock is a simulation, never hardware decoding.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[2]
HEADER = P2_ROOT / "include" / "cinebridge" / "cinebridge_contract.h"
SELFTEST = P2_ROOT / "tests" / "bridge" / "cinebridge_contract_selftest.c"


def run(cmd, cwd=None, input_text=None):
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=input_text,
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def main():
    failures = []
    if not HEADER.is_file():
        print(f"FAIL: missing header: {HEADER}")
        return 1
    if not SELFTEST.is_file():
        print(f"FAIL: missing selftest: {SELFTEST}")
        return 1

    cc = shutil.which("clang") or shutil.which("cc")
    cxx = shutil.which("clang++") or shutil.which("c++")
    if not cc:
        print("FAIL: no host C compiler found")
        return 1

    print(f"P2 root: {P2_ROOT}")
    print(f"C compiler: {cc}")
    print(f"C++ compiler: {cxx or '(not found)'}")
    print(f"header bytes: {HEADER.stat().st_size}")
    print(f"selftest bytes: {SELFTEST.stat().st_size}")

    with tempfile.TemporaryDirectory(prefix="cinebridge_selftest_") as tmp:
        bin_path = os.path.join(tmp, "cinebridge_contract_selftest")
        cflags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                  "-I", str(P2_ROOT / "include")]
        cmd = [cc] + cflags + [str(SELFTEST), "-o", bin_path]
        print("compile:", " ".join(cmd))
        rc, out, err = run(cmd)
        if out.strip():
            print(out.rstrip())
        if err.strip():
            print(err.rstrip())
        if rc != 0:
            failures.append(f"C11 compile failed (exit {rc})")
        else:
            rc2, out2, err2 = run([bin_path])
            print(out2.rstrip())
            if err2.strip():
                print(err2.rstrip())
            print(f"selftest exit code: {rc2}")
            if rc2 != 0 or "0 failures -> PASS" not in out2:
                failures.append(f"selftest failed (exit {rc2})")

    # C++17 header-only syntax check (contract is also valid C++).
    if cxx:
        snippet = '#include "cinebridge/cinebridge_contract.h"\nint main() { return 0; }\n'
        cmd_cxx = [cxx, "-x", "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-pedantic", "-I", str(P2_ROOT / "include"), "-fsyntax-only", "-"]
        print("C++17 check:", " ".join(cmd_cxx))
        rc3, out3, err3 = run(cmd_cxx, input_text=snippet)
        if out3.strip():
            print(out3.rstrip())
        if err3.strip():
            print(err3.rstrip())
        if rc3 != 0:
            failures.append(f"C++17 header check failed (exit {rc3})")
        else:
            print("C++17 header check: PASS")

    if failures:
        print("RESULT: FAIL")
        for item in failures:
            print(" -", item)
        return 1
    print("RESULT: PASS (host mock conformance only; NOT hardware, NOT XNU)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
