#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline compile-only CineDummy object check for KG0/M0.

This check compiles kext_stub/cine_dummy_offline.c with local clang into a single
relocatable Mach-O object under /tmp. It does NOT link, sign, package, inject, or
load anything; no bundle or bootable image is produced. It then verifies:
  * the object is MH_OBJECT arm64 with no dylib/signature load commands;
  * every undefined external symbol resolves by exact name in the local 14G60
    kernelcache symbol table.

Because the stub uses local declarations rather than full XNU headers, this closes
only the offline clang/ABI-name/symbol-table sub-check. It does not prove a real
XNU kernel extension builds or loads.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(P2_ROOT / "tools"))
import audit_14g60_kernelcache as audit

DEFAULT_SOURCE = P2_ROOT / "kext_stub" / "cine_dummy_offline.c"
DEFAULT_KERNELCACHE = str(P2_ROOT / "inputs" / "kernelcache_decoded.bin")
DEFAULT_SDK = os.environ.get("IOS_SDK", os.path.expanduser("~/sdk/iPhoneOS10.3.sdk"))
DEFAULT_WORKDIR = "/tmp/cine_hevc_p2/kg0_cinedummy"
DEFAULT_OUT = P2_ROOT / "manifests" / "kg0_cinedummy_offline_compile.json"
DEFAULT_LOG = P2_ROOT / "evidence" / "logs" / "kg0_cinedummy_offline.log"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_macho_summary(data):
    if len(data) < 32:
        raise ValueError("object too small")
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IiiIIIII", data, 0)
    if magic != 0xfeedfacf:
        raise ValueError("not MH_MAGIC_64: 0x%x" % magic)
    cmds = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        cmds.append({"cmd": hex(cmd), "cmdsize": cmdsize})
        off += cmdsize
    return {
        "magic": hex(magic), "cputype": hex(cputype), "cpusubtype": hex(cpusub),
        "filetype": filetype, "filetype_name": "MH_OBJECT" if filetype == 1 else "OTHER",
        "ncmds": ncmds, "sizeofcmds": sizeofcmds, "flags": hex(flags),
        "load_commands": cmds,
        "has_dylib_or_signature": any(c["cmd"] in ("0xc", "0x1d") for c in cmds),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", default=str(DEFAULT_SOURCE))
    ap.add_argument("--kernelcache", default=DEFAULT_KERNELCACHE)
    ap.add_argument("--sdk", default=DEFAULT_SDK)
    ap.add_argument("--workdir", default=DEFAULT_WORKDIR)
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--log", default=str(DEFAULT_LOG))
    args = ap.parse_args(argv)

    log = []
    def emit(s=""):
        print(s)
        log.append(s)

    src = Path(args.source).resolve()
    if not src.is_file():
        raise SystemExit("missing source: %s" % src)
    workdir = Path(args.workdir).resolve()
    if not (str(workdir) == "/tmp" or str(workdir) == "/private/tmp" or
            str(workdir).startswith("/tmp/") or str(workdir).startswith("/private/tmp/")):
        raise SystemExit("workdir must be under /tmp; objects are not allowed in P2 or the research tree")
    workdir.mkdir(parents=True, exist_ok=True)
    obj = workdir / "CineDummyOffline.o"
    cc = shutil.which("clang")
    if not cc:
        raise SystemExit("clang not found")
    cmd = [
        cc, "-target", "arm64-apple-ios10.3",
        "-isysroot", str(Path(args.sdk).resolve()),
        "-mkernel", "-ffreestanding", "-fno-builtin", "-fno-exceptions", "-fno-rtti",
        "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-c", str(src), "-o", str(obj),
    ]
    emit("=== KG0 CineDummy offline compile-only check ===")
    emit("time_utc: %s" % datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    emit("source: %s sha256=%s bytes=%d" % (src, sha256_file(src), src.stat().st_size))
    emit("command: " + " ".join(cmd))
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if p.stdout.strip():
        emit(p.stdout.strip())
    if p.stderr.strip():
        emit(p.stderr.strip())
    if p.returncode != 0 or not obj.is_file():
        emit("compile failed exit=%d" % p.returncode)
        Path(args.log).parent.mkdir(parents=True, exist_ok=True)
        Path(args.log).write_text("\n".join(log) + "\n", encoding="utf-8")
        return 1
    data = obj.read_bytes()
    summary = parse_macho_summary(data)
    emit("object: %s bytes=%d filetype=%s arm64=%s dylib_or_sig=%s" % (
        obj, len(data), summary["filetype_name"],
        summary["cputype"] == "0x100000c", summary["has_dylib_or_signature"]))

    # Resolve undefined symbols with nm -m.
    nm = shutil.which("nm")
    if not nm:
        raise SystemExit("nm not found")
    pn = subprocess.run([nm, "-m", str(obj)], capture_output=True, text=True, timeout=60)
    if pn.returncode != 0:
        emit("nm failed: " + pn.stderr)
        return 1
    emit("nm_undefined_and_defined:")
    undef = []
    defined = []
    for line in pn.stdout.splitlines():
        emit("  " + line)
        m = re.match(r"\s*\(undefined\) external (.+)$", line)
        if m:
            undef.append(m.group(1).strip())
        m2 = re.match(r"[0-9a-fA-F]+\s+\(__TEXT,__text\)\s+external (.+)$", line)
        if m2:
            defined.append(m2.group(1).strip())
    kc_hash = sha256_file(args.kernelcache)
    img = audit.KernelImage(args.kernelcache)
    emit("kernelcache: size=%d sha256=%s symbols=%d matches_baseline=%s" % (
        img.size, kc_hash, len(img.symbols), kc_hash == audit.EXPECTED_KERNELCACHE_SHA256))
    resolved = []
    unresolved = []
    for s in undef:
        # nm may prefix Mach-O C symbol names differently; exact C++ mangled names match symtab.
        addr = img.sym_by_name.get(s)
        if addr is None and not s.startswith("_"):
            addr = img.sym_by_name.get("_" + s)
        if addr is None:
            unresolved.append(s)
        else:
            resolved.append({"symbol": s, "kernel_address": "0x%x" % addr})

    ok = (p.returncode == 0 and summary["filetype"] == 1 and summary["cputype"] == "0x100000c"
          and not summary["has_dylib_or_signature"] and len(undef) > 0 and not unresolved)
    result = {
        "schema": "p2-kg0-cinedummy-offline-compile/v1",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "tools/check_cine_dummy_offline.py",
        "evidence_grade": "VERIFIED_LOCAL (offline compile-only object in /tmp; symbol names checked against local kernelcache symtab)",
        "status": "COMPILE_ONLY_OBJECT_SYMBOL_NAMES_CLOSED" if ok else "FAILED",
        "scope_boundaries": {
            "not_a_driver": True, "not_loadable": True, "not_linked": True,
            "no_bundle_created": True, "no_signing": True, "no_injection": True,
            "no_full_xnu_headers": True, "object_kept_only_in_tmp": True,
            "object_inside_p2": False,
        },
        "source": {"path": str(src), "sha256": sha256_file(src), "bytes": src.stat().st_size},
        "toolchain": {"clang": cc, "target": "arm64-apple-ios10.3", "flags": "-mkernel -ffreestanding -fno-builtin -fno-exceptions -fno-rtti -fno-stack-protector"},
        "object": {
            "path": str(obj), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "macho_summary": summary,
            "defined_external_symbols": defined,
        },
        "kernelcache": {
            "path": str(args.kernelcache), "size": img.size, "sha256": kc_hash,
            "symbol_count": len(img.symbols),
            "matches_documented_baseline": kc_hash == audit.EXPECTED_KERNELCACHE_SHA256,
        },
        "undefined_symbols": {"resolved": resolved, "unresolved": unresolved,
                              "total": len(undef), "unresolved_count": len(unresolved)},
        "conclusion": (
            "Offline clang accepted arm64 kernel-mode compile flags and produced only an unlinked "
            "MH_OBJECT under /tmp; every external symbol name referenced by the stub exists in the "
            "local 14G60 kernelcache symbol table (0 unresolved names). This does not prove a real "
            "XNU kernel extension compiles, resolves layout/vtable ABI, links, signs, packages, or loads; "
            "full XNU headers/kext link/sign/injection remain BLOCKED and separate."
        ),
        "remaining_caveats": [
            "Stub uses local declarations, not full xnu-3789.70.16 headers; real IOKit C++ class layout/ABI not checked.",
            "No linker was run, so relocation overflow/veneer/kext link closure is not tested.",
            "Object is intentionally kept under /tmp and is not a loadable artifact; no device or boot action was taken.",
            "KG0 still needs owner signoff/ownership decision, v0.2 freeze/implementation, and KG1 independent-device validation.",
        ],
    }
    emit("undefined_symbols: total=%d resolved=%d unresolved=%d" % (len(undef), len(resolved), len(unresolved)))
    for r in resolved:
        emit("  RESOLVED %s -> %s" % (r["symbol"], r["kernel_address"]))
    for u in unresolved:
        emit("  UNRESOLVED " + u)
    emit("RESULT: " + result["status"])
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    Path(args.log).parent.mkdir(parents=True, exist_ok=True)
    Path(args.log).write_text("\n".join(log) + "\n", encoding="utf-8")
    emit("manifest_written: %s (%d bytes)" % (args.out, Path(args.out).stat().st_size))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
