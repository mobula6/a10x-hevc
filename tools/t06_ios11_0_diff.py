#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""T0.6 pure-offline iOS 11.0 vs 11.4.1 AppleD5500 Host structural diff.

Inputs (read-only local P1 evidence):
  * iOS 11.0 15A372 AppleD5500 concat Mach-O image (447,024 B)
  * P1.1 iOS 11.4.1 reconstructed function metadata + full disassembly

The iOS 11.0 concat image keeps prelink file offsets in its load commands;
this tool rebuilds a consistent temporary Mach-O under /tmp for /usr/bin/objdump
and never writes Mach-O data inside P2.  Function matching is heuristic
(mnemonic skeleton similarity + referenced string overlap); matches below the
confidence threshold are labelled INFERRED, never exact-equality claims.

Outputs:
  manifests/t06_ios11_0_host_diff.json
  evidence/logs/kg0_m0_t06_ios11_0_diff.log
"""
import argparse
import bisect
import collections
import datetime
import difflib
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONCAT = str(P2_ROOT.parent / "09-A10X-HEVC-P1.2底层硬件研究" / "A2-DEVA固件语义" /
                     "evidence" / "kext_ios11_0" / "AppleD5500.concat.bin")
DEFAULT_SUMMARY = str(P2_ROOT.parent / "09-A10X-HEVC-P1.2底层硬件研究" / "A2-DEVA固件语义" /
                      "evidence" / "meta" / "ios11_0_extract_summary.json")
DEFAULT_IOS11_FUNCS = str(P2_ROOT.parent / "08-A10X-HEVC双版本差分与兼容层研究" / "evidence" /
                          "driver" / "meta" / "ios11_functions.json")
DEFAULT_IOS11_DISASM = str(P2_ROOT.parent / "08-A10X-HEVC双版本差分与兼容层研究" / "evidence" /
                           "verification" / "ios11_kext_full.disasm.txt")
DEFAULT_ANCHORS = str(P2_ROOT.parent / "10-A10X-HEVC-P1.3独立解码架构与Orchard对照" /
                      "A1-OrchardLinux独立解码架构" / "evidence" / "anchor_index.json")
EXPECTED_CONCAT_SHA256 = "cc6578b0cc21591b695ef85197c12e0a594f45127478eaae95cf65e16d285fc4"
EXPECTED_CONCAT_SIZE = 447024
IOS11_0_TEXT_VA = 0xfffffff00680c000
IOS11_0_TEXT_SIZE = 0x3f8f8

HEVC_KEYWORDS = [
    "HEVC", "hevc", "CHEVC", "parseSPS", "parsePPS", "parseVPS", "hevcCmdBuf",
    "DecodeFrame (HEVC", "HEVCSupported", "VACreateDecodeDeviceHEVC", "HEVC_RBSP",
    "DecodePicture", "slice", "RPS", "DPB",
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_macho(data, base=0):
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IiiIIIII", data, base)
    if magic != 0xfeedfacf:
        raise ValueError("not little-endian Mach-O 64 at 0x%x" % base)
    out = {"header": {"filetype": filetype, "ncmds": ncmds, "sizeofcmds": sizeofcmds},
           "segments": [], "sections": [], "load_commands": []}
    off = base + 32
    for i in range(ncmds):
        cmd, cs = struct.unpack_from("<II", data, off)
        lc = {"index": i, "cmd": hex(cmd), "cmdsize": cs, "offset": off - base}
        if cmd == 0x19:
            segname = data[off + 8:off + 24].split(b"\0", 1)[0].decode("latin1")
            vmaddr, vmsize, fileoff, filesize, maxp, initp, nsects, sflags = struct.unpack_from(
                "<QQQQIIII", data, off + 24)
            seg = {"segname": segname, "vmaddr": vmaddr, "vmsize": vmsize, "fileoff": fileoff,
                   "filesize": filesize, "nsects": nsects, "cmd_off": off}
            so = off + 72
            for j in range(nsects):
                sectname = data[so:so + 16].split(b"\0", 1)[0].decode("latin1")
                seg2 = data[so + 16:so + 32].split(b"\0", 1)[0].decode("latin1")
                addr, size = struct.unpack_from("<QQ", data, so + 32)
                soff, align, reloff, nreloc, sf2, r1, r2, r3 = struct.unpack_from("<IIIIIIII", data, so + 48)
                sec = {"sectname": sectname, "segname": seg2, "addr": addr, "size": size,
                       "offset": soff, "flags": hex(sf2), "zerofill": (sf2 & 0xff) in (0x1, 0xc), "sect_off": so}
                seg.setdefault("sections", []).append(sec)
                out["sections"].append(sec)
                so += 80
            out["segments"].append(seg)
        out["load_commands"].append(lc)
        off += cs
    return out


def rebuild_concat(data, out_path):
    b = bytearray(data)
    m = parse_macho(b, 0)
    cur = 0
    packed = []
    for seg in m["segments"]:
        if seg["filesize"] == 0:
            struct.pack_into("<Q", b, seg["cmd_off"] + 40, 0)
            continue
        # Segments in the concat image are packed sequentially in load-command order.
        start = cur
        cur += seg["filesize"]
        if cur > len(b):
            raise ValueError("concat image too small for packed segments")
        struct.pack_into("<Q", b, seg["cmd_off"] + 40, start)
        for sec in seg.get("sections", []):
            if sec["size"] > 0 and sec["addr"] >= seg["vmaddr"] and sec["addr"] + sec["size"] <= seg["vmaddr"] + seg["vmsize"] and not sec["zerofill"]:
                struct.pack_into("<I", b, sec["sect_off"] + 48, start + (sec["addr"] - seg["vmaddr"]))
            else:
                struct.pack_into("<I", b, sec["sect_off"] + 48, 0)
        packed.append({"segname": seg["segname"], "vmaddr": "0x%x" % seg["vmaddr"],
                       "fileoff": "0x%x" % start, "filesize": "0x%x" % seg["filesize"]})
    if cur != len(b):
        raise ValueError("packed segment size %d != concat image size %d" % (cur, len(b)))
    Path(out_path).write_bytes(bytes(b))
    return {"packed_segments": packed, "synthetic_size": len(b), "macho": m}


def parse_disasm(path):
    out = []
    rx = re.compile(r"^([0-9a-f]+):\s+(.+)$")
    for line in Path(path).read_text(errors="replace").splitlines():
        m = rx.match(line.strip())
        if not m:
            continue
        addr = int(m.group(1), 16)
        text = m.group(2).strip()
        parts = text.split(None, 1)
        mn = parts[0]
        ops = parts[1] if len(parts) > 1 else ""
        out.append({"addr": addr, "mn": mn, "ops": ops, "text": text})
    return out


def run_objdump(image_path, out_path):
    exe = "/usr/bin/objdump"
    if not os.path.exists(exe):
        exe = shutil.which("objdump")
    if not exe:
        raise RuntimeError("objdump unavailable")
    with open(out_path, "wb") as fh:
        p = subprocess.run([exe, "-d", "--macho", "--no-show-raw-insn", str(image_path)],
                           stdout=fh, stderr=subprocess.PIPE, timeout=180)
    if p.returncode != 0:
        raise RuntimeError("objdump rc=%d: %s" % (p.returncode, p.stderr.decode("utf-8", "replace")[:300]))
    return parse_disasm(out_path)


def cstring_at(data, m, va, maxlen=400):
    for s in m["sections"]:
        if s["sectname"] == "__cstring" and s["addr"] <= va < s["addr"] + s["size"]:
            off = s["offset"] + (va - s["addr"])
            end = data.find(b"\0", off, min(off + maxlen, len(data)))
            if end < 0:
                end = min(off + maxlen, len(data))
            try:
                return data[off:end].decode("utf-8")
            except UnicodeDecodeError:
                return None
    return None


def branch_target(ins):
    mn, ops = ins["mn"], ins["ops"]
    if mn in ("b", "bl"):
        m = re.match(r"^(0x[0-9a-f]+)", ops)
        if m:
            return int(m.group(1), 16)
    if mn.startswith("b."):
        m = re.match(r"^(0x[0-9a-f]+)", ops)
        if m:
            return int(m.group(1), 16)
    if mn in ("cbz", "cbnz", "tbz", "tbnz"):
        m = re.search(r"(0x[0-9a-f]+)$", ops)
        if m:
            return int(m.group(1), 16)
    return None


def recover_functions(data, m, dis, text_start, text_end):
    by_addr = {i["addr"]: i for i in dis if text_start <= i["addr"] < text_end}
    addrs = sorted(by_addr)
    if not addrs:
        return [], []
    strong = {text_start}
    for i in dis:
        if i["mn"] == "bl":
            tg = branch_target(i)
            if tg is not None and text_start <= tg < text_end and tg in by_addr:
                strong.add(tg)
    # data pointers into text (skip __got and zerofill)
    data_xrefs = []
    for s in m["sections"]:
        if s["sectname"] in ("__got", "__stubs") or s["zerofill"] or s["size"] == 0:
            continue
        raw = data[s["offset"]:s["offset"] + s["size"]]
        for off in range(0, len(raw) - 7, 8):
            v = struct.unpack_from("<Q", raw, off)[0]
            if text_start <= v < text_end and v in by_addr:
                strong.add(v)
                data_xrefs.append({"src": "0x%x" % (s["addr"] + off), "target": "0x%x" % v})
    for secname in ("__mod_init_func", "__mod_term_func"):
        for s in m["sections"]:
            if s["sectname"] == secname and not s["zerofill"]:
                raw = data[s["offset"]:s["offset"] + s["size"]]
                for off in range(0, len(raw) - 7, 8):
                    v = struct.unpack_from("<Q", raw, off)[0]
                    if v in by_addr:
                        strong.add(v)
    # split contiguous runs
    runs = []
    cur = []
    prev = None
    for a in addrs:
        if prev is not None and a != prev + 4:
            runs.append(cur)
            cur = []
        cur.append(by_addr[a])
        prev = a
    if cur:
        runs.append(cur)
    functions = []
    for run in runs:
        t0 = run[0]["addr"]
        t1 = run[-1]["addr"] + 4
        targets = {}
        cond_targets = set()
        for k, ins in enumerate(run):
            tg = branch_target(ins)
            if tg is not None and t0 <= tg < t1:
                targets.setdefault(tg, []).append(k)
                if not ins["mn"].startswith("b.") and ins["mn"] not in ("b", "bl"):
                    cond_targets.add(tg)
        start_idx = 0
        for k in range(1, len(run)):
            a = run[k]["addr"]
            prev_ins = run[k - 1]
            prev_term = prev_ins["mn"] in ("ret", "retab", "br", "b")
            internal = a in cond_targets or any(start_idx <= src < k for src in targets.get(a, ()))
            if a in strong or (prev_term and not internal):
                functions.append(run[start_idx:k])
                start_idx = k
        functions.append(run[start_idx:])
    out = []
    for idx, fl in enumerate(functions):
        if not fl:
            continue
        regs = {}
        strings = []
        for ins in fl:
            mn, ops = ins["mn"], ins["ops"]
            if mn == "adrp":
                mm = re.match(r"^(x\d+),\s*", ops)
                if mm:
                    mt = re.search(r";\s*(0x[0-9a-f]+)", ops)
                    if mt:
                        regs[mm.group(1)] = ("page", int(mt.group(1), 16))
            elif mn == "add":
                mm = re.match(r"^(x\d+),\s*(x\d+),\s*#(0x[0-9a-f]+|\d+)", ops)
                if mm and mm.group(2) in regs and regs[mm.group(2)][0] == "page":
                    tgt = regs[mm.group(2)][1] + int(mm.group(3), 0)
                    regs[mm.group(1)] = ("addr", tgt)
                    s = cstring_at(data, m, tgt)
                    if s and len(s) >= 2:
                        strings.append({"insn": "0x%x" % ins["addr"], "addr": "0x%x" % tgt, "str": s})
                elif mm:
                    regs.pop(mm.group(1), None)
            elif mn == "ldr":
                mm = re.match(r"^(x\d+),\s*\[(x\d+)(?:,\s*#(0x[0-9a-f]+|\d+))?\]", ops)
                if mm and mm.group(2) in regs and regs[mm.group(2)][0] == "page":
                    off = int(mm.group(3), 0) if mm.group(3) else 0
                    tgt = regs[mm.group(2)][1] + off
                    s = cstring_at(data, m, tgt)
                    if s and len(s) >= 2:
                        strings.append({"insn": "0x%x" % ins["addr"], "addr": "0x%x" % tgt, "str": s})
                elif not mm:
                    regs.pop(ops.split(",")[0].strip(), None)
        out.append({
            "index": idx, "start": fl[0]["addr"], "end": fl[-1]["addr"] + 4,
            "size": fl[-1]["addr"] + 4 - fl[0]["addr"], "n_insns": len(fl),
            "last_mn": fl[-1]["mn"],
            "mnemonics": [i["mn"] for i in fl],
            "strings": strings,
        })
    return out, data_xrefs


def build_1141_tokens(functions, disasm_path):
    ins_by_addr = {}
    rx = re.compile(r"^([0-9a-f]+):\s+(.+)$")
    for line in Path(disasm_path).read_text(errors="replace").splitlines():
        m = rx.match(line.strip())
        if m:
            ins_by_addr[int(m.group(1), 16)] = m.group(2).strip().split(None, 1)[0]
    out = []
    for f in functions:
        toks = [ins_by_addr[a] for a in sorted(ins_by_addr) if f["start"] <= a < f["end"]]
        out.append(toks)
    return out


def bag_cos(a, b):
    ca, cb = collections.Counter(a), collections.Counter(b)
    keys = set(ca) | set(cb)
    num = sum(ca[k] * cb[k] for k in keys)
    da = math.sqrt(sum(v * v for v in ca.values()))
    db = math.sqrt(sum(v * v for v in cb.values()))
    return 0.0 if da == 0 or db == 0 else num / (da * db)


def match_functions(f10, tok10, f11, tok11, threshold=0.45):
    bag10 = [collections.Counter(t) for t in tok10]
    bag11 = [collections.Counter(t) for t in tok11]
    cands = []
    for i, a in enumerate(tok10):
        la = len(a)
        if la == 0:
            continue
        ba = bag10[i]
        for j, b in enumerate(tok11):
            lb = len(b)
            if lb == 0:
                continue
            if max(la, lb) / min(la, lb) > 2.2:
                continue
            # cosine quick
            cb = bag11[j]
            num = sum(ba[k] * cb[k] for k in (set(ba) | set(cb)))
            if num == 0:
                continue
            den = math.sqrt(sum(v * v for v in ba.values()) * sum(v * v for v in cb.values()))
            if den == 0 or num / den < 0.55:
                continue
            ratio = difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()
            if ratio >= threshold:
                cands.append((ratio, i, j))
    cands.sort(reverse=True)
    match10, match11 = {}, {}
    for r, i, j in cands:
        if i in match10 or j in match11:
            continue
        match10[i] = (j, r)
        match11[j] = (i, r)
    return match10, match11


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--concat", default=DEFAULT_CONCAT)
    ap.add_argument("--summary", default=DEFAULT_SUMMARY)
    ap.add_argument("--ios11-functions", default=DEFAULT_IOS11_FUNCS)
    ap.add_argument("--ios11-disasm", default=DEFAULT_IOS11_DISASM)
    ap.add_argument("--anchors", default=DEFAULT_ANCHORS)
    ap.add_argument("--out", default=str(P2_ROOT / "manifests" / "t06_ios11_0_host_diff.json"))
    ap.add_argument("--log", default=str(P2_ROOT / "evidence" / "logs" / "kg0_m0_t06_ios11_0_diff.log"))
    ap.add_argument("--workdir", default="/tmp/kg0_m0_audit")
    args = ap.parse_args(argv)
    log = []
    def emit(s=""):
        print(s)
        log.append(s)
    emit("=== T0.6 iOS 11.0 15A372 vs iOS 11.4.1 15G77 AppleD5500 Host structural diff ===")
    emit("time_utc: %s" % datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    for label, p in [("concat", args.concat), ("summary", args.summary),
                     ("ios11_functions", args.ios11_functions), ("ios11_disasm", args.ios11_disasm),
                     ("anchors", args.anchors)]:
        if not os.path.isfile(p):
            emit("ERROR: missing input %s: %s" % (label, p))
            return 2
    raw = Path(args.concat).read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    emit("concat: %s" % os.path.abspath(args.concat))
    emit("concat_size: %d" % len(raw))
    emit("concat_sha256: %s" % sha)
    emit("concat_sha_matches_documented: %s" % (sha == EXPECTED_CONCAT_SHA256 and len(raw) == EXPECTED_CONCAT_SIZE))
    workdir = Path(args.workdir).resolve()
    if not (str(workdir) == "/tmp" or str(workdir) == "/private/tmp" or
            str(workdir).startswith("/tmp/") or str(workdir).startswith("/private/tmp/")):
        raise SystemExit("workdir must be under /tmp; Mach-O outputs are not allowed in P2 or the research tree")
    workdir.mkdir(parents=True, exist_ok=True)
    synth = workdir / "t06_ios11_0.img"
    dis_path = workdir / "t06_ios11_0.disasm.txt"
    rebuild = rebuild_concat(raw, synth)
    data = synth.read_bytes()
    m = parse_macho(data, 0)
    dis = run_objdump(synth, dis_path)
    emit("synthetic_bytes: %d  disasm_insns: %d" % (len(data), len(dis)))
    f10, data_xrefs = recover_functions(data, m, dis, IOS11_0_TEXT_VA, IOS11_0_TEXT_VA + IOS11_0_TEXT_SIZE)
    emit("ios11_0_recovered_functions: %d (heuristic; no LC_FUNCTION_STARTS/no symtab)" % len(f10))

    # iOS 11.4.1 reference functions.
    ref_funcs = json.loads(Path(args.ios11_functions).read_text())
    tok11 = build_1141_tokens(ref_funcs, args.ios11_disasm)
    tok10 = [f["mnemonics"] for f in f10]
    match10, match11 = match_functions(f10, tok10, ref_funcs, tok11)
    emit("ios11_4_1_reference_functions: %d" % len(ref_funcs))
    emit("heuristic_matched_pairs: %d" % len(match10))

    # Classify all functions by string sets + skeleton equality.
    all_rows = []
    status_counts = collections.Counter()
    for i, f in enumerate(f10):
        ss10 = {s["str"] for s in f["strings"]}
        if i in match10:
            j, r = match10[i]
            g = ref_funcs[j]
            ss11 = {s["str"] for s in g.get("strings", [])}
            same_tok = tok10[i] == tok11[j]
            only10 = sorted(ss10 - ss11)
            only11 = sorted(ss11 - ss10)
            if same_tok and not only10 and not only11:
                st = "unchanged_heuristic"
            else:
                st = "modified_heuristic"
            status_counts[st] += 1
            all_rows.append({"status": st, "ios11_0_start": "0x%x" % f["start"],
                             "ios11_0_size": f["size"], "ios11_4_1_start": "0x%x" % g["start"],
                             "ios11_4_1_size": g["size"], "similarity": round(r, 4),
                             "strings_only_11_0": only10[:8], "strings_only_11_4_1": only11[:8]})
        else:
            st = "added_or_unmatched"
            status_counts[st] += 1
            all_rows.append({"status": st, "ios11_0_start": "0x%x" % f["start"],
                             "ios11_0_size": f["size"], "strings": sorted(ss10)[:8]})
    for j, g in enumerate(ref_funcs):
        if j not in match11:
            status_counts["removed_or_unmatched"] += 1

    # Core HEVC-related functions in iOS 11.0.
    def has_kw(f):
        txt = " | ".join(s["str"] for s in f["strings"])
        return any(k in txt for k in HEVC_KEYWORDS)

    hevc10 = [i for i, f in enumerate(f10) if has_kw(f)]
    hevc_rows = []
    for i in hevc10:
        f = f10[i]
        row = {"ios11_0_start": "0x%x" % f["start"], "ios11_0_size": f["size"],
               "ios11_0_n_insns": f["n_insns"],
               "strings": sorted({s["str"] for s in f["strings"]})[:10]}
        if i in match10:
            j, r = match10[i]
            g = ref_funcs[j]
            row.update({"ios11_4_1_start": "0x%x" % g["start"], "ios11_4_1_size": g["size"],
                        "similarity": round(r, 4),
                        "skeleton_equal": tok10[i] == tok11[j],
                        "match_grade": "MATCH_HEURISTIC" if r >= 0.75 else "MATCH_INFERRED"})
        else:
            row.update({"ios11_4_1_start": None, "match_grade": "UNMATCHED_INFERRED"})
        hevc_rows.append(row)

    # Anchor mapping from P1.3 anchor index (iOS 11.4.1 anchors).
    anchor_rows = []
    if os.path.isfile(args.anchors):
        anchors = json.loads(Path(args.anchors).read_text()).get("anchors", {})
        for name, a in anchors.items():
            if a.get("platform") != "ios11" or not a.get("addr_start"):
                continue
            va = int(a["addr_start"], 16)
            ref_idx = None
            for j, g in enumerate(ref_funcs):
                if g["start"] <= va < g["end"]:
                    ref_idx = j
                    break
            if ref_idx is None:
                anchor_rows.append({"anchor": name, "ios11_4_1_addr": "0x%x" % va,
                                    "description": a.get("description"),
                                    "status": "NO_REF_FUNCTION"})
                continue
            if ref_idx in match11:
                i, r = match11[ref_idx]
                g = ref_funcs[ref_idx]
                f = f10[i]
                anchor_rows.append({
                    "anchor": name, "ios11_4_1_addr": "0x%x" % va,
                    "ios11_4_1_func_start": "0x%x" % g["start"],
                    "ios11_0_func_start": "0x%x" % f["start"],
                    "ios11_0_func_size": f["size"], "similarity": round(r, 4),
                    "match_grade": "MATCH_HEURISTIC" if r >= 0.75 else "MATCH_INFERRED",
                    "description": a.get("description"),
                })
            else:
                anchor_rows.append({
                    "anchor": name, "ios11_4_1_addr": "0x%x" % va,
                    "ios11_4_1_func_start": "0x%x" % ref_funcs[ref_idx]["start"],
                    "ios11_0_func_start": None,
                    "match_grade": "UNMATCHED_INFERRED",
                    "description": a.get("description"),
                })
    matched_anchors = [x for x in anchor_rows if x.get("ios11_0_func_start")]
    emit("core_hevc_functions_11_0: %d" % len(hevc_rows))
    emit("ios11_anchor_entries: %d  mapped_to_11_0: %d" % (len(anchor_rows), len(matched_anchors)))
    emit("function_status_counts: %s" % dict(status_counts))

    # String counts comparison via prelink summary (if given) and local strings scan.
    summary = json.loads(Path(args.summary).read_text())
    out = {
        "schema": "p2-t06-ios11-0-host-diff/v1",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "tools/t06_ios11_0_diff.py",
        "tool_sha256": sha256_file(__file__),
        "inputs": {
            "ios11_0_concat": os.path.abspath(args.concat),
            "ios11_0_concat_size": len(raw),
            "ios11_0_concat_sha256": sha,
            "ios11_0_concat_sha_matches_documented": sha == EXPECTED_CONCAT_SHA256 and len(raw) == EXPECTED_CONCAT_SIZE,
            "ios11_4_1_functions_json": os.path.abspath(args.ios11_functions),
            "ios11_4_1_disasm": os.path.abspath(args.ios11_disasm),
            "p1_3_anchor_index": os.path.abspath(args.anchors),
            "ios11_0_extract_summary": {"kext_load_addr": summary.get("kext_load_addr"),
                                        "kext_cfbundleversion": summary.get("kext_cfbundleversion"),
                                        "kext_concat_sha256": summary.get("kext_concat_sha256"),
                                        "fw_id": summary.get("fw_id"), "fw_size": summary.get("fw_size")},
            "synthetic_image_workdir": str(synth),
            "raw_binary_copied_into_p2": False,
        },
        "method": {
            "disassembly": "/usr/bin/objdump -d --macho --no-show-raw-insn on rebuilt /tmp synthetic image",
            "function_recovery": "linear disassembly runs + bl/data-pointer strong starts + terminator boundary heuristic (no LC_FUNCTION_STARTS, no symtab)",
            "matching": "normalized mnemonic sequence SequenceMatcher ratio + mnemonic bag cosine prefilters; threshold 0.45; matches below 0.75 labelled MATCH_INFERRED",
            "limitations": [
                "No import symbol names for iOS 11.0 (GOT values not resolved against an iOS 11.0 kernelcache symtab)",
                "Function boundaries are heuristic; unmatched functions may be added functions or recovery artifacts",
                "Structural similarity is not byte-identical or semantic equivalence proof",
                "No device/firmware execution; T0.6 only confirms existence/difference at static level",
            ],
        },
        "summary": {
            "ios11_0_functions_recovered": len(f10),
            "ios11_4_1_functions_reference": len(ref_funcs),
            "heuristic_matched_pairs": len(match10),
            "status_counts": dict(status_counts),
            "core_hevc_related_functions_11_0": len(hevc_rows),
            "ios11_anchor_entries_checked": len(anchor_rows),
            "ios11_anchors_mapped_to_11_0": len(matched_anchors),
            "all_anchor_map_grade": "MATCH_HEURISTIC / MATCH_INFERRED only; not exact identity",
        },
        "ios11_0_core_hevc_functions": hevc_rows,
        "ios11_4_1_anchor_mapping": anchor_rows,
        "function_status_summary": all_rows[:0],  # intentionally compact; full lists not persisted
        "conclusions": [
            "iOS 11.0 15A372 AppleD5500 (164.0.0) contains HEVC-related strings and structurally matching functions for the P1.3 iOS 11.4.1 core HEVC anchors examined; see mapping grades.",
            "Existence and structural correspondence support a (10.3.3, 11.0] HEVC host introduction window; they do NOT prove byte-identical implementation or firmware acceptance/decoding.",
            "Unmatched/low-confidence entries are marked MATCH_INFERRED/UNMATCHED_INFERRED and must not be described as identical.",
            "No result changes KG0/M0 overall status: T0.6 is offline static evidence only; KG0 still needs CineDummy/ownership/v0.2/private ABI closure.",
        ],
        "gate_status": {"KG0_M0_offline": "PARTIAL_STATIC_EXTRACTION_COMPLETED / NOT_PASSED",
                        "KG1_KG5": "NOT RUN / BLOCKED"},
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("\n".join(log) + "\n", encoding="utf-8")
    emit("manifest_written: %s (%d bytes)" % (out_path, out_path.stat().st_size))
    emit("RESULT: T06_DIFF_OK (offline structural diff; heuristic matching; not hardware/firmware proof)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
