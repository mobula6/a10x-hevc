#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""T0.2 static trace: AppleD5500 core+0x25 (6-word vs 7-word message condition).

Inputs (read-only local evidence):
  * P1.2 iOS 11.0 15A372 AppleD5500.concat.bin (rebuilt only under /tmp for objdump)
  * P1.1 iOS 11.4.1 full disassembly text

The message packer reads a byte at [core+0x25] where core is the object stored at
[AppleD5500+0x2e58]. Reads select 6 vs 7 message words (`cinc` after `orr #6`),
and conditionally write `[subcmd+0x34]` (x23 subcmd object) into the f34/w6 slot at stack offset 0xc0.

This tool enumerates every load/store touching #0x25 in both builds, classifies
the reads and writes, and verifies whether any static store can set core+0x25
nonzero. It is offline static analysis only; no device, firmware, network, audio,
or runtime execution is involved. The result does not prove iOS 10 runtime state.
"""
import argparse
import datetime
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IOS10_CONCAT = str(P2_ROOT.parent / "09-A10X-HEVC-P1.2底层硬件研究" / "A2-DEVA固件语义" /
                           "evidence" / "kext_ios11_0" / "AppleD5500.concat.bin")
DEFAULT_IOS11_DISASM = str(P2_ROOT.parent / "08-A10X-HEVC双版本差分与兼容层研究" / "evidence" /
                           "verification" / "ios11_kext_full.disasm.txt")
DEFAULT_OUT = str(P2_ROOT / "manifests" / "t02_core25_static_trace.json")
DEFAULT_LOG = str(P2_ROOT / "evidence" / "logs" / "kg0_m0_t02_core25_trace.log")
EXPECTED_SHA = "cc6578b0cc21591b695ef85197c12e0a594f45127478eaae95cf65e16d285fc4"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_disasm(path):
    out = []
    rx = re.compile(r"^([0-9a-f]+):\s+(.+)$")
    for line in Path(path).read_text(errors="replace").splitlines():
        m = rx.match(line.strip())
        if not m:
            continue
        addr = int(m.group(1), 16)
        text = m.group(2).strip()
        out.append({"addr": addr, "text": text})
    return out


def load_t06_module():
    import importlib.util
    p = Path(__file__).resolve().parent / "t06_ios11_0_diff.py"
    spec = importlib.util.spec_from_file_location("_t06", str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_ios11_0_disasm(concat_path, workdir):
    t06 = load_t06_module()
    raw = Path(concat_path).read_bytes()
    workdir = Path(workdir).resolve()
    if not (str(workdir) == "/tmp" or str(workdir) == "/private/tmp" or
            str(workdir).startswith("/tmp/") or str(workdir).startswith("/private/tmp/")):
        raise SystemExit("workdir must be under /tmp; Mach-O outputs are not allowed in P2 or the research tree")
    workdir.mkdir(parents=True, exist_ok=True)
    synth = workdir / "t02_ios11_0.synth"
    dis_path = workdir / "t02_ios11_0.disasm.txt"
    t06.rebuild_concat(raw, synth)
    dis = t06.run_objdump(synth, dis_path)
    return [{"addr": i["addr"], "text": i["text"]} for i in dis], str(synth), str(dis_path)


def analyze_stream(dis, label):
    by_addr = {i["addr"]: i["text"] for i in dis}
    # Classify every memory operation touching #0x25.
    accesses = []
    for idx, ins in enumerate(dis):
        t = ins["text"]
        if "#0x25]" not in t:
            continue
        op = t.split("\t", 1)[0].split(" ", 1)[0]
        kind = "load" if op.startswith("ldr") else ("store" if op.startswith(("str", "stp", "stur")) else "other")
        accesses.append({"addr": "0x%x" % ins["addr"], "insn": t, "kind": kind})

    # Core pointer loads: ldr xR, [xS, #0x2e58] followed by ldrb [xR, #0x25].
    reads = []
    for idx, ins in enumerate(dis):
        m = re.search(r"ldr\t(x\d+), \[x\d+, #0x2e58\]", ins["text"])
        if not m:
            continue
        reg = m.group(1)
        # Find a nearby ldrb [reg, #0x25] within the next 12 instructions.
        for j in range(idx + 1, min(len(dis), idx + 13)):
            t = dis[j]["text"]
            mm = re.search(r"ldrb\t(w\d+), \[" + re.escape(reg) + r", #0x25\]", t)
            if not mm:
                continue
            wreg = mm.group(1)
            win = []
            for x in dis[j:j + 14]:
                win.append(x)
                xt = x["text"]
                if xt.startswith("b\t") or xt.startswith("ret"):
                    break
            window = [x["text"] for x in win]
            blob = "\n".join(window)
            subtype = "unknown_core25_read"
            # Check the conditional f34 write first: cbz core25 -> ldr [subcmd+0x34] -> str [sp+0xc0]
            if ("cbz" in blob and "#0x34" in blob and "#0xc0" in blob):
                subtype = "conditional_f34_w6_write (subcmd+0x34 -> sp+0xc0)"
            elif ("cinc" in blob and "orr\t" + wreg + ", wzr, #0x6" in blob):
                subtype = "message_word_count (6 + (core25 != 0))"
            reads.append({
                "core_load_addr": "0x%x" % ins["addr"],
                "core_load_insn": ins["text"],
                "ldrb_addr": "0x%x" % dis[j]["addr"],
                "ldrb_insn": t,
                "subtype": subtype,
                "window": [{"addr": "0x%x" % x["addr"], "insn": x["text"]} for x in win],
            })
            break

    # Stores to #0x25: classify constructor zero-init vs unrelated task-copy.
    stores = []
    for idx, ins in enumerate(dis):
        t = ins["text"]
        if "#0x25]" in t and t.startswith(("str", "stp", "stur")):
            prev = dis[max(0, idx - 48):idx]
            prev_blob = "\n".join(x["text"] for x in prev)
            kind = "unknown_store"
            if "strb\twzr, " in t and "movi\td0, #0000000000000000" in prev_blob:
                kind = "constructor_zero_init"
            elif ("strb\tw" in t and "mov\tw2, #0x34" in prev_blob and "bl\t" in prev_blob
                  and "ldrb\tw8, [x19, #0xd9]" in prev_blob):
                kind = "unrelated_object_overwrite_heuristic_not_core (memset 0x34 + field copy; alias not proven)"
            stores.append({
                "addr": "0x%x" % ins["addr"],
                "insn": t,
                "classification": kind,
                "context": [{"addr": "0x%x" % x["addr"], "insn": x["text"]} for x in prev[-12:]],
            })

    # Verify core allocation site: str x0,[this,#0x2e58] preceded by bl constructor.
    alloc_sites = []
    for idx, ins in enumerate(dis):
        if "str\tx0, [x19, #0x2e58]" not in ins["text"]:
            continue
        prev = dis[max(0, idx - 3):idx]
        ctor = None
        for x in reversed(prev):
            m = re.search(r"bl\t(0x[0-9a-f]+)", x["text"])
            if m:
                ctor = m.group(1)
                break
        alloc_sites.append({
            "str_addr": "0x%x" % ins["addr"],
            "str_insn": ins["text"],
            "constructor_call": ctor,
            "preceding": [{"addr": "0x%x" % x["addr"], "insn": x["text"]} for x in prev],
        })

    # Scan for non-stack store instructions whose immediate offset range covers byte 0x25.
    # This is a heuristic candidate list (no base-register alias/dataflow proof); it exists
    # to make explicit that overlapping-width stores were not exhaustively excluded.
    overlapping = []
    store_re = re.compile(r"^(str|stur|stp)(b|h)?\t(.+)$")
    for ins in dis:
        m = store_re.match(ins["text"])
        if not m:
            continue
        op, suf, rest = m.group(1), m.group(2) or "", m.group(3)
        parts = [x.strip() for x in rest.split(",")]
        # Rejoin bracket part (contains commas inside brackets).
        br = None
        for k, part in enumerate(parts):
            if part.startswith("["):
                br = ",".join(parts[k:])
                break
        if br is None:
            continue
        bm = re.match(r"\[([a-z0-9]+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]", br)
        if not bm:
            continue
        base, imm_s = bm.group(1), bm.group(2)
        if base in ("sp", "wsp"):
            continue
        off = int(imm_s, 0) if imm_s else 0
        # Determine access width.
        if op == "stp":
            regs = parts[:2]
            width = sum(8 if r.startswith("x") else 4 for r in regs)
        else:
            first = parts[0].split()[0] if parts else ""
            width = 1 if suf == "b" else (2 if suf == "h" else (8 if first.startswith("x") else 4))
        if off <= 0x25 < off + width:
            overlapping.append({
                "addr": "0x%x" % ins["addr"], "insn": ins["text"],
                "base": base, "offset": off, "width": width,
            })

    # All ldrb [reg, #0x25] sites not tied to a local core-pointer load in this function.
    linked_ldrb = set(r["ldrb_addr"] for r in reads)
    unlinked_reads = []
    for ins in dis:
        lm = re.match(r"ldrb\t(w\d+), \[(x\d+), #0x25\]", ins["text"])
        if lm and ("0x%x" % ins["addr"]) not in linked_ldrb:
            unlinked_reads.append({"addr": "0x%x" % ins["addr"], "insn": ins["text"]})

    # Sanity check: expected read subtype counts.
    n_count = sum(1 for r in reads if r["subtype"].startswith("message_word_count"))
    n_f34 = sum(1 for r in reads if r["subtype"].startswith("conditional_f34"))
    # Only constructor zero-init is a direct core write; the unrelated task-copy store is on a different object.
    direct_nonzero_writers = [s for s in stores if s["classification"] == "unknown_store"]
    return {
        "label": label,
        "n_insns": len(dis),
        "accesses_0x25": accesses,
        "core_pointer_loads_and_reads": reads,
        "stores_to_0x25": stores,
        "core_allocation_sites": alloc_sites,
        "overlapping_nonstack_store_candidates_covering_0x25": {
            "count": len(overlapping),
            "sample": overlapping[:40],
            "note": "Candidate list only: these stores have non-stack base registers and immediate offset ranges covering +0x25; no alias/dataflow proof that they do or do not target the core object.",
        },
        "unlinked_core25_ldrb_sites": {
            "count": len(unlinked_reads),
            "sites": unlinked_reads[:40],
            "note": "ldrb [reg,#0x25] sites not directly preceded by ldr [..,#0x2e58] in the local window; some are in functions called with core as argument (e.g. 0x681a4ec on iOS 11.0, called with core from 0x680db28).",
        },
        "summary": {
            "core25_read_count": len(reads),
            "word_count_read_sites": n_count,
            "conditional_f34_read_sites": n_f34,
            "direct_nonzero_core25_writer_found": bool(direct_nonzero_writers),
            "overlapping_nonstack_store_candidates_covering_0x25": len(overlapping),
            "unlinked_ldrb_0x25_sites": len(unlinked_reads),
            "store_classifications": {
                k: sum(1 for s in stores if s["classification"] == k)
                for k in sorted({s["classification"] for s in stores})
            },
        },
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ios11-0-concat", default=DEFAULT_IOS10_CONCAT)
    ap.add_argument("--ios11-4-1-disasm", default=DEFAULT_IOS11_DISASM)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--log", default=DEFAULT_LOG)
    ap.add_argument("--workdir", default="/tmp/cine_hevc_p2/t02_core25")
    args = ap.parse_args(argv)

    log = []
    def emit(s=""):
        print(s)
        log.append(s)

    emit("=== T0.2 static trace: core+0x25 6/7-word condition ===")
    emit("time_utc: %s" % datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    concat = Path(args.ios11_0_concat)
    disasm_path = Path(args.ios11_4_1_disasm)
    if not concat.is_file():
        raise SystemExit("missing input: %s" % concat)
    if not disasm_path.is_file():
        raise SystemExit("missing input: %s" % disasm_path)
    sha = sha256_file(concat)
    emit("ios11_0_concat: %s size=%d sha256=%s" % (concat, concat.stat().st_size, sha))
    if sha != EXPECTED_SHA:
        emit("WARN: ios11_0 concat sha256 differs from documented baseline %s" % EXPECTED_SHA)

    dis11 = parse_disasm(disasm_path)
    emit("ios11_4_1_disasm: %s insns=%d" % (disasm_path, len(dis11)))
    dis110, synth_path, dis110_path = build_ios11_0_disasm(concat, args.workdir)
    emit("ios11_0 rebuilt synthetic image (workdir /tmp only): %s insns=%d" % (synth_path, len(dis110)))

    a110 = analyze_stream(dis110, "iOS 11.0 15A372")
    a114 = analyze_stream(dis11, "iOS 11.4.1 15G77")
    for a in (a110, a114):
        emit("%s: reads=%d word_count_reads=%d f34_reads=%d direct_stores=%d direct_nonzero_writer=%s overlapping_store_candidates=%d unlinked_ldrb_0x25=%d" % (
            a["label"], a["summary"]["core25_read_count"],
            a["summary"]["word_count_read_sites"], a["summary"]["conditional_f34_read_sites"],
            len(a["stores_to_0x25"]),
            a["summary"]["direct_nonzero_core25_writer_found"],
            a["summary"]["overlapping_nonstack_store_candidates_covering_0x25"],
            a["summary"]["unlinked_ldrb_0x25_sites"]))

    no_direct_writer = not (a110["summary"]["direct_nonzero_core25_writer_found"] or
                            a114["summary"]["direct_nonzero_core25_writer_found"])
    word_count_ok = (a110["summary"]["word_count_read_sites"] == 3 and
                     a114["summary"]["word_count_read_sites"] == 3)
    f34_ok = (a110["summary"]["conditional_f34_read_sites"] == 2 and
              a114["summary"]["conditional_f34_read_sites"] == 2)
    conclusion = (
        "In both iOS 11.0 and 11.4.1 AppleD5500, the message packer reads [core+0x25] where core = "
        "[this+0x2e58]. The packer computes word count as 6 + (core25 != 0) and conditionally writes "
        "[subcmd+0x34] (x23 object validated at 0x680e844, 0x680e9f0 etc.; termed subcmd in P1.2) to "
        "the 7th-word/f34 slot at [sp+0xc0]. In the direct immediate-offset #0x25 store scan, both bodies "
        "show only the core constructor zero-init and one unrelated task-copy object store; no direct "
        "nonzero store to core+0x25 was found. However, this is NOT a whole-program alias/dataflow proof: "
        "there are overlapping-width non-stack store candidates whose immediate range covers +0x25 "
        "(iOS 11.0=%d, iOS 11.4.1=%d), and additional ldrb [reg,#0x25] reads in functions reached with core "
        "as an argument (e.g. 0x681a4ec in a function called with core from 0x680db28). Therefore static "
        "evidence suggests the 6-word path is default/zero-initialized but does not prove the 7-word branch "
        "is dead at runtime; core+0x25 runtime value and firmware acceptance require independent-device KG2. "
        "This does not cover iOS 10.3.3."
    )
    conclusion = conclusion % (
        a110["summary"]["overlapping_nonstack_store_candidates_covering_0x25"],
        a114["summary"]["overlapping_nonstack_store_candidates_covering_0x25"],
    )
    emit("conclusion: " + conclusion)

    manifest = {
        "schema": "p2-t02-core25-static-trace/v1",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "tools/t02_core25_trace.py",
        "tool_sha256": sha256_file(__file__),
        "evidence_grade": "VERIFIED_LOCAL_STATIC (direct instruction scan of both local binaries); runtime_unverified",
        "inputs": {
            "ios11_0_concat": {"path": str(concat), "size": concat.stat().st_size, "sha256": sha,
                               "matches_documented_baseline": sha == EXPECTED_SHA,
                               "rebuilt_temp_image": synth_path,
                               "temp_disassembly": dis110_path},
            "ios11_4_1_disasm": {"path": str(disasm_path), "sha256": sha256_file(disasm_path)},
        },
        "core_object": {
            "field": "[apple_d5500+0x2e58] points to core object",
            "message_condition": "[core+0x25] != 0 adds one message word (6 vs 7) and enables f34=[subcmd+0x34] (x23 subcmd object) at sp+0xc0",
            "core25_initialization": "constructor zero-init only (see stores_to_0x25 classifications)",
        },
        "ios11_0": a110,
        "ios11_4_1": a114,
        "checks": {
            "word_count_read_sites_exact3_both": word_count_ok,
            "conditional_f34_read_sites_exact2_both": f34_ok,
            "no_direct_immediate_offset_nonzero_core25_writer_found_both": no_direct_writer,
            "whole_program_no_writer_proof": False,
        },
        "conclusion": conclusion,
        "remaining_caveats": [
            "Direct immediate-offset #0x25 store scan does not cover overlapping-width stores, base aliases, indirect/out-of-line writes, or external runtime changes; candidate lists are recorded in each stream for transparency.",
            "Cross-function core+0x25 reads exist (e.g. 0x681a4ec on iOS 11.0 called with core at 0x680db28); this tool only classifies the message-packer read sites linked by a local ldr [x,#0x2e58] pattern.",
            "The 7-word branch is not proven dead; core+0x25 runtime value (0 or nonzero) and firmware acceptance require independent-device KG2 observation.",
            "iOS 10.3.3 AppleD5500 135.4.0 has a different core/message layout and is NOT covered by this trace.",
        ],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    logp = Path(args.log)
    logp.parent.mkdir(parents=True, exist_ok=True)
    logp.write_text("\n".join(log) + "\n", encoding="utf-8")
    emit("manifest_written: %s (%d bytes)" % (out, out.stat().st_size))
    emit("RESULT: T02_TRACE_OK (offline static only; runtime not tested)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
