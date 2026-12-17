#!/usr/bin/env python3
"""devafw.py - offline DEVA (Imagination MTX/D5500-class) firmware parser, differ and evolution tool.

Target: AppleD5500 embedded DEVA firmware images (e.g. REL_812.0_10_Deva / REL_812.0_14_Deva).
Pure Python standard library; runs under `python3 -I`; read-only on all inputs; no network.

Subcommands:
  parse      parse one firmware image: hashes, 15x40 B module table, sub-blocks, sub1 header
             pointers/slot array, sub2 structural tables, pointer families, metadata/id block.
  diff       compare two firmware images: word/byte/region diff + structural relocation analysis +
             per-module / per-metadata change classification.
  evolution  compare 2-3 firmware versions from a manifest and emit a lineage table + change summary.
  export     extract the main area, a module sub-block, or a byte range to a new file.
  hexdump    annotated hexdump of the main area / module sub-block / range.

Security boundary: analysis only. This tool never writes to input firmware/kext/IPSW files, never
accesses devices, and makes no claim about MTX instruction semantics; all semantic labels are
structural/statistical and documented as inferred where appropriate.
"""
import argparse
import collections
import difflib
import hashlib
import json
import math
import os
import struct
import sys

TOOL_VERSION = "devafw/1.0"
SCHEMA_PARSE = "devafw-parse/v1"
SCHEMA_DIFF = "devafw-diff/v1"
SCHEMA_EVOLUTION = "devafw-evolution/v1"

MODULE_TABLE_RECORDS = 15
MODULE_RECORD_SIZE = 40
CONST_A = 0x8090a000
CONST_B = 0x8288d000
CODE_BASE = 0x80900000      # main code pointer family: 0x80900000 + 2 * main_byte_offset
LOCAL_BASE = 0x8090a000     # module-local code pointer family: 0x8090a000 + 2 * module_sub0_byte_offset
DATA_BASE = 0x82880000      # byte-addressed data pointer family: 0x82880000 + byte_offset
SLOT_SENTINEL = 0x9000c000  # initial value of sub1 tail slot array
TRAILER_SENTINEL = 0xf0000000
METADATA_TAIL_SIZE = 0xb20  # main tail metadata region size (0x9500..0xa020 in REL_812.0_10_Deva)
KEYWORDS = ["REL_812", "Deva", "DEVA", "HEVC", "hevc", "H265", "h265", "HEVC_RBSP",
            "FW_DEVA", "VDEC", "VPS", "SPS", "PPS", "RPS"]


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def entropy_bytes(b):
    if not b:
        return 0.0
    n = len(b)
    c = collections.Counter(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def u32_list(b):
    n = len(b) // 4
    return list(struct.unpack("<%dI" % n, b[:n * 4]))


def hx(x):
    return "0x%x" % x


def halfword_deltas(old, new):
    """Return list of (halfword_index, delta) for 16-bit halves that changed."""
    out = []
    for k in range(2):
        a = (old >> (16 * k)) & 0xffff
        b = (new >> (16 * k)) & 0xffff
        if a != b:
            d = b - a
            if d >= 0x8000:
                d -= 0x10000
            out.append((k, d))
    return out


def is_ptr_8090(w):
    return 0x80900000 <= w < 0x80920000


def is_ptr_8288(w):
    return 0x82880000 <= w < 0x828a0000


def is_ptr_family(w):
    return is_ptr_8090(w) or is_ptr_8288(w)


def is_slot_id(w):
    return 0x40000000 <= w < 0x40010000


def tag_kind(w):
    k = (w >> 28) & 0xf
    return k if k in (0, 1, 3) else None


# --------------------------------------------------------------------------- module table
def find_module_table(data):
    """Locate a 15x40-byte module table whose records exactly tile [rec0.start, len(data))."""
    n = MODULE_TABLE_RECORDS
    size = n * MODULE_RECORD_SIZE
    for off in range(0, len(data) - size + 1, 4):
        recs = [struct.unpack_from("<10I", data, off + i * MODULE_RECORD_SIZE) for i in range(n)]
        if any(r[2] != CONST_A or r[3] != CONST_B for r in recs):
            continue
        ok = True
        for i in range(n):
            end = recs[i][1] + recs[i][4] + recs[i][5] + recs[i][6]
            if i + 1 < n:
                if end != recs[i + 1][1]:
                    ok = False
                    break
            elif end != len(data):
                ok = False
                break
        if ok and recs[0][1] > 0:
            return off, recs
    raise ValueError("module table not found (expected 15 records x 40 B with const 0x8090a000/0x8288d000)")


# --------------------------------------------------------------------------- structure parsing
def parse_sub2(data, rec, main_end):
    """Parse one module's sub2 table (structural grammar, verified against REL_812 family).

    Layout observed:
      [sec1: slot-binding entries (A8090 main-code ref, 0x4000xxxx slot id) and local entries
             (0x8090a000+2u local code ref followed by tag values 0x3xxxxxxx / 0xxxxxxx / 0x1xxxxxxx)]
      [sec2: data-ref groups: 0x8288xxxx byte pointer followed by tag values (0/1 pairs + tag 3)]
      [trailer: 0xf0000000, ...]
    """
    st, s0, s1, s2 = rec[1], rec[4], rec[5], rec[6]
    a = st + s0 + s1
    b = a + s2
    words = u32_list(data[a:b])
    if not words:
        raise ValueError("empty sub2")
    ti = len(words) - 1 - words[::-1].index(TRAILER_SENTINEL)
    body, trailer = words[:ti], words[ti:]
    first2 = next((k for k, w in enumerate(body) if is_ptr_8288(w)), len(body))
    sec1, sec2 = body[:first2], body[first2:]

    slot_entries = []
    local_entries = []
    k = 0
    while k < len(sec1):
        w = sec1[k]
        if not is_ptr_8090(w):
            raise ValueError("unexpected word in sec1 @%d: 0x%08x" % (k, w))
        if k + 1 < len(sec1) and is_slot_id(sec1[k + 1]):
            sid = sec1[k + 1]
            t = (w - CODE_BASE)
            t_byte = t // 2 if t % 2 == 0 else None
            t_half = (t // 4) if t % 4 == 0 else None
            u = (w - LOCAL_BASE) // 2 if (0x8090a000 <= w < 0x80920000 and (w - LOCAL_BASE) % 2 == 0) else None
            slot_off = (sid & 0xffff) * 2
            slot_entries.append({
                "word_index": k,
                "code_addr": hx(w),
                "main_halfword_offset": t_half,
                "main_byte_offset": t_byte,
                "main_target_in_range": bool(t_byte is not None and t_byte < main_end),
                "ambiguous_module_local_offset": (u if (u is not None and 0 <= u < s0) else None),
                "slot_id": hx(sid),
                "slot_offset": slot_off,
                "slot_offset_in_sub1": bool(s0 <= slot_off < s0 + s1),
            })
            k += 2
        else:
            # local entry: local code ref followed by one or more tag words
            tags = []
            j = k + 1
            while j < len(sec1) and not is_ptr_8090(sec1[j]):
                tw = sec1[j]
                if tag_kind(tw) is None:
                    raise ValueError("unexpected local tag 0x%08x" % tw)
                tags.append({"kind": tag_kind(tw), "raw": hx(tw), "value": tw & 0xffffff,
                             "byte_offset": 2 * (tw & 0xffffff),
                             "in_sub0": 2 * (tw & 0xffffff) < s0})
                j += 1
            u = (w - LOCAL_BASE) // 2 if (0x8090a000 <= w < 0x80920000 and (w - LOCAL_BASE) % 2 == 0) else None
            local_entries.append({
                "word_index": k, "addr": hx(w),
                "local_halfword_offset": (u // 2) if u is not None else None,
                "local_byte_offset": u,
                "in_sub0": bool(u is not None and 0 <= u < s0),
                "tags": tags,
            })
            k = j

    # sec2 groups
    data_groups = []
    cur = None
    for w in sec2:
        if is_ptr_8288(w):
            off = w - DATA_BASE
            cur = {"word_index": None, "data_addr": hx(w), "data_offset": off,
                   "data_target_in_main_metadata": bool(main_end - METADATA_TAIL_SIZE <= off < main_end),
                   "data_target_in_main": bool(off < main_end), "tags": []}
            data_groups.append(cur)
        elif tag_kind(w) is not None and cur is not None:
            cur["tags"].append({"kind": tag_kind(w), "raw": hx(w), "value": w & 0xffffff,
                                "byte_offset": 2 * (w & 0xffffff),
                                "in_sub0": 2 * (w & 0xffffff) < s0})
        else:
            raise ValueError("unexpected sec2 word 0x%08x" % w)

    # validations
    slot_offsets = sorted(e["slot_offset"] for e in slot_entries)
    n_slots = len(slot_offsets)
    expected_tail = list(range(s0 + s1 - 4 * n_slots, s0 + s1, 4)) if n_slots else []
    slots_tail_exact = (slot_offsets == expected_tail and len(set(slot_offsets)) == n_slots)
    all_tags = [t for e in local_entries for t in e["tags"]] + [t for g in data_groups for t in g["tags"]]
    tag_in_sub0_all = all(t["in_sub0"] for t in all_tags)
    # tag0 immediately followed by tag1 (>= start) in sec2 flat sequence
    flat2 = [t for g in data_groups for t in g["tags"]]
    t0 = t1 = t3 = 0
    pair_ok = True
    for i, t in enumerate(flat2):
        if t["kind"] == 0:
            t0 += 1
            if not (i + 1 < len(flat2) and flat2[i + 1]["kind"] == 1 and flat2[i + 1]["value"] >= t["value"]):
                pair_ok = False
        elif t["kind"] == 1:
            t1 += 1
            if not (i > 0 and flat2[i - 1]["kind"] == 0):
                pair_ok = False
        else:
            t3 += 1
    local_pair_ok = True
    for e in local_entries:
        ts = e["tags"]
        for i, t in enumerate(ts):
            if t["kind"] == 0 and not (i + 1 < len(ts) and ts[i + 1]["kind"] == 1 and ts[i + 1]["value"] >= t["value"]):
                local_pair_ok = False
            if t["kind"] == 1 and not (i > 0 and ts[i - 1]["kind"] == 0):
                local_pair_ok = False
    target_regions = collections.Counter()
    for g in data_groups:
        off = g["data_offset"]
        if main_end - METADATA_TAIL_SIZE <= off < main_end:
            target_regions["main_metadata"] += 1
        elif off < main_end:
            target_regions["main_other"] += 1
        else:
            target_regions["module_region"] += 1
    return {
        "sub2_offset": a, "sub2_size": s2, "word_count": len(words),
        "sec1_words": len(sec1), "sec2_words": len(sec2), "trailer": [hx(x) for x in trailer],
        "slot_entries": slot_entries, "local_entries": local_entries, "data_groups": data_groups,
        "counts": {
            "slot_entries": len(slot_entries), "local_entries": len(local_entries),
            "data_groups": len(data_groups),
            "sec2_tag0": t0, "sec2_tag1": t1, "sec2_tag3": t3,
            "local_tags": len([t for e in local_entries for t in e["tags"]]),
        },
        "validation": {
            "slots_tail_exact": slots_tail_exact,
            "slot_offsets_unique": len(set(slot_offsets)) == n_slots,
            "slot_offsets_in_sub1": all(s0 <= o < s0 + s1 for o in slot_offsets),
            "tags_all_in_sub0": tag_in_sub0_all,
            "sec2_tag01_pairs_ok": pair_ok,
            "local_tag01_pairs_ok": local_pair_ok,
            "all_slot_code_addrs_in_main_range": all(e["main_target_in_range"] for e in slot_entries),
        },
    }


def analyze_metadata_tail(data, main_end, table_off, module_parsed):
    """Scan main tail metadata for pointer roles & id block.

    metadata_tail_start = main_end - 0xb20 (fixed layout size in REL_812 family; verified for both
    known versions: 0x9500..0xa020 and 0x9680..0xa1a0).
    """
    meta_start = main_end - METADATA_TAIL_SIZE
    meta_words = u32_list(data[meta_start:main_end])
    # id block candidates: [non-pointer nonzero, P8288, P8288, P8288] where the 3 ptrs target metadata
    candidates = []
    for i in range(0, len(meta_words) - 3):
        w0, w1, w2, w3 = meta_words[i:i + 4]
        if is_ptr_family(w0) or w0 == 0:
            continue
        if is_ptr_8288(w1) and is_ptr_8288(w2) and is_ptr_8288(w3):
            offs = [w - DATA_BASE for w in (w1, w2, w3)]
            if len(set(offs)) == 3 and all(meta_start <= o < main_end for o in offs):
                candidates.append({"offset": meta_start + 4 * i, "word0": hx(w0), "pointers": [hx(w1), hx(w2), hx(w3)]})
    return {"metadata_tail_start": meta_start, "metadata_tail_size": METADATA_TAIL_SIZE,
            "metadata_tail_sha256": sha256_hex(data[meta_start:main_end]),
            "id_block_candidates": candidates}


def analyze_sub1(data, rec, sub2):
    st, s0, s1, s2 = rec[1], rec[4], rec[5], rec[6]
    a = st + s0
    words = u32_list(data[a:a + s1])
    local_ptrs = []
    nonlocal_8090 = []
    other_8288 = []
    for k, w in enumerate(words):
        if is_ptr_8090(w):
            u = w - LOCAL_BASE
            if u >= 0 and u % 2 == 0 and (u // 2) < s0:
                local_ptrs.append({"word_index": k, "addr": hx(w), "local_byte_offset": u // 2,
                                   "local_halfword_offset": u // 4, "in_sub0": True})
            else:
                nonlocal_8090.append({"word_index": k, "addr": hx(w)})
        elif is_ptr_8288(w):
            other_8288.append({"word_index": k, "addr": hx(w)})
    n_slots = sub2["counts"]["slot_entries"]
    tail = words[len(words) - n_slots:] if n_slots else []
    sentinel_ok = all(w == SLOT_SENTINEL for w in tail)
    sentinel_before = sum(1 for w in words[:len(words) - n_slots] if w == SLOT_SENTINEL)
    return {
        "sub1_offset": a, "sub1_size": s1, "word_count": len(words),
        "local_header_ptrs": local_ptrs,
        "nonlocal_8090_words": nonlocal_8090,
        "ptr_8288_words": other_8288,
        "slot_array_count": n_slots,
        "slot_array_all_sentinel_0x9000c000": sentinel_ok,
        "slot_array_sentinel_before_tail": sentinel_before,
    }


def parse_firmware_bytes(data, label=None, meta=None, path=None):
    size = len(data)
    table_off, recs = find_module_table(data)
    table_bytes = data[table_off:table_off + MODULE_RECORD_SIZE * MODULE_TABLE_RECORDS]
    main_end = recs[0][1]
    modules = []
    for i, r in enumerate(recs):
        f0, start, ca, cb, s0, s1, s2, p0, p1, p2 = r
        mod = {"index": i, "field0": hx(f0), "start": start, "start_hex": hx(start),
               "const_a": hx(ca), "const_b": hx(cb), "sizes": [s0, s1, s2],
               "end": start + s0 + s1 + s2, "pad": [p0, p1, p2],
               "blocks": {}}
        for nm, off, sz in (("sub0", start, s0), ("sub1", start + s0, s1), ("sub2", start + s0 + s1, s2)):
            b = data[off:off + sz]
            mod["blocks"][nm] = {
                "offset": off, "size": sz, "sha256": sha256_hex(b),
                "entropy": round(entropy_bytes(b), 4),
                "zero_pct": round(100.0 * b.count(0) / sz, 2) if sz else 0.0,
                "first16_hex": b[:16].hex(),
            }
        mod["region_sha256"] = sha256_hex(data[start:start + s0 + s1 + s2])
        sub2 = parse_sub2(data, r, main_end)
        sub1 = analyze_sub1(data, r, sub2)
        mod["sub2"] = sub2
        mod["sub1_structure"] = sub1
        # sub0 u16 token stats (lightweight structural descriptor)
        s0b = data[start:start + s0]
        n16 = len(s0b) // 2
        if n16:
            c = collections.Counter(struct.unpack("<%dH" % n16, s0b[:n16 * 2]))
            mod["blocks"]["sub0"]["unique_u16"] = len(c)
            mod["blocks"]["sub0"]["u16_count"] = n16
            mod["blocks"]["sub0"]["top16_u16_mass"] = round(sum(v for _, v in c.most_common(16)) / n16, 4)
        modules.append(mod)

    meta_tail = analyze_metadata_tail(data, main_end, table_off, modules)

    # pointer role inventory
    role_counts = collections.Counter()
    role_examples = collections.defaultdict(list)
    # module table fields
    for i, r in enumerate(recs):
        base = table_off + i * MODULE_RECORD_SIZE
        if is_ptr_8090(r[2]):
            role_counts["module_table_const_a"] += 1
        if is_ptr_8288(r[3]):
            role_counts["module_table_const_b"] += 1
    # modules
    for m in modules:
        for e in m["sub1_structure"]["local_header_ptrs"]:
            role_counts["module_local_header_8090"] += 1
        for e in m["sub1_structure"]["nonlocal_8090_words"]:
            role_counts["sub1_nonlocal_8090"] += 1
        for e in m["sub1_structure"]["ptr_8288_words"]:
            role_counts["sub1_8288"] += 1
        for e in m["sub2"]["slot_entries"]:
            role_counts["slot_table_main_ref_8090"] += 1
        for e in m["sub2"]["local_entries"]:
            role_counts["module_local_special_8090"] += 1
        for g in m["sub2"]["data_groups"]:
            role_counts["sub2_data_ref_8288"] += 1
    # main region pointer-family words not yet accounted (metadata tail)
    meta_start = meta_tail["metadata_tail_start"]
    # count main pointer-family words by offset in metadata tail
    main_ptrs_8090 = []
    main_ptrs_8288 = []
    for off in range(0, main_end, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if not is_ptr_family(w):
            continue
        if table_off <= off < table_off + MODULE_RECORD_SIZE * MODULE_TABLE_RECORDS:
            continue  # module table fields counted above
        if is_ptr_8090(w):
            main_ptrs_8090.append((off, w))
        else:
            main_ptrs_8288.append((off, w))
    role_counts["main_metadata_8090"] = len(main_ptrs_8090)
    role_counts["main_metadata_8288"] = len(main_ptrs_8288)
    raw_8090 = sum(1 for w in u32_list(data) if is_ptr_8090(w))
    raw_8288 = sum(1 for w in u32_list(data) if is_ptr_8288(w))

    # top-level stats
    cb = collections.Counter(data)
    w32 = u32_list(data)
    cw = collections.Counter(w32)
    printable_runs = []
    run = 0
    for b in data:
        if 0x20 <= b < 0x7f:
            run += 1
        else:
            if run >= 4:
                printable_runs.append(run)
            run = 0
    if run >= 4:
        printable_runs.append(run)
    kw_counts = {k: data.count(k.encode()) for k in KEYWORDS}
    first16 = data[:16]
    meta_fw_id = None
    if isinstance(meta, dict):
        v = meta.get("fw_id")
        if isinstance(v, str):
            try:
                meta_fw_id = int(v, 16) if v.startswith(("0x", "0X")) else int(v)
            except ValueError:
                meta_fw_id = None
        elif isinstance(v, int):
            meta_fw_id = v
    fw_id_offsets = []
    selected_id_block = None
    if meta_fw_id is not None:
        idb = struct.pack("<I", meta_fw_id)
        fw_id_offsets = [i for i in range(0, size - 3, 4) if data[i:i + 4] == idb]
        for c in meta_tail["id_block_candidates"]:
            if int(c["word0"], 16) == meta_fw_id:
                selected_id_block = c
                break
    elif len(meta_tail["id_block_candidates"]) == 1:
        selected_id_block = meta_tail["id_block_candidates"][0]

    result = {
        "schema": SCHEMA_PARSE, "tool_version": TOOL_VERSION,
        "label": label or (os.path.basename(path) if path else "firmware"),
        "path": path,
        "size": size, "word_count": len(w32), "sha256": sha256_hex(data),
        "entropy": round(entropy_bytes(data), 4),
        "zero_bytes": data.count(0), "zero_pct": round(100.0 * data.count(0) / size, 2),
        "distinct_bytes": len(cb),
        "first_32_hex": data[:32].hex(),
        "first_16_sha256": sha256_hex(first16),
        "keyword_counts": kw_counts,
        "printable_runs_ge4": len(printable_runs),
        "printable_bytes_ge4": sum(printable_runs),
        "top_u32": [(hx(w), n) for w, n in cw.most_common(8)],
        "module_table": {
            "offset": table_off, "offset_hex": hx(table_off), "size": len(table_bytes),
            "sha256": sha256_hex(table_bytes), "record_count": len(recs),
            "partition": {
                "contiguous_no_gap_no_overlap": True,
                "first_start": recs[0][1], "first_start_hex": hx(recs[0][1]),
                "last_end": recs[-1][1] + recs[-1][4] + recs[-1][5] + recs[-1][6],
                "last_end_equals_size": recs[-1][1] + recs[-1][4] + recs[-1][5] + recs[-1][6] == size,
            },
        },
        "main_end": main_end, "main_end_hex": hx(main_end),
        "modules": modules,
        "metadata_tail": meta_tail,
        "selected_id_block": selected_id_block,
        "fw_id_offsets": fw_id_offsets,
        "pointer_families": {
            "raw_8090_count": raw_8090, "raw_8288_count": raw_8288,
            "role_counts": dict(sorted(role_counts.items())),
            "main_metadata_8090_occurrences": [
                {"offset": off, "addr": hx(w), "main_byte_offset": (w - CODE_BASE) // 2,
                 "main_halfword_offset": (w - CODE_BASE) // 4} for off, w in main_ptrs_8090[:64]],
            "main_metadata_8288_occurrences": [
                {"offset": off, "addr": hx(w), "data_byte_offset": w - DATA_BASE} for off, w in main_ptrs_8288[:64]],
        },
        "sub1_header_local_pointer_total": sum(len(m["sub1_structure"]["local_header_ptrs"]) for m in modules),
        "sub2_slot_entry_total": sum(len(m["sub2"]["slot_entries"]) for m in modules),
        "sub2_local_entry_total": sum(len(m["sub2"]["local_entries"]) for m in modules),
        "sub2_data_ref_total": sum(len(m["sub2"]["data_groups"]) for m in modules),
    }
    if meta is not None:
        result["meta"] = meta
    return result


# --------------------------------------------------------------------------- layout / diff helpers
def build_anchor_map(d_old, d_new, max_old=None):
    idx = collections.defaultdict(list)
    limit = len(d_new) - 8
    for i in range(0, limit + 1, 4):
        idx[d_new[i:i + 8]].append(i)
    anchors = {}
    end = len(d_old) - 8 if max_old is None else min(max_old, len(d_old) - 8)
    for i in range(0, end + 1, 4):
        v = idx.get(d_old[i:i + 8])
        if v and len(v) == 1:
            anchors[i] = v[0] - i
    return anchors


def anchor_segments(anchors, gap=0x30, min_anchors=10):
    runs = []
    for i in sorted(anchors):
        s = anchors[i]
        if runs and runs[-1]["shift"] == s and (i - runs[-1]["last_anchor"]) <= gap:
            runs[-1]["last_anchor"] = i
            runs[-1]["anchor_count"] += 1
        else:
            runs.append({"first_anchor": i, "last_anchor": i, "shift": s, "anchor_count": 1})
    out = []
    for r in runs:
        if r["anchor_count"] >= min_anchors:
            out.append({
                "old_start": r["first_anchor"], "old_end": r["last_anchor"] + 8,
                "new_start": r["first_anchor"] + r["shift"], "new_end": r["last_anchor"] + 8 + r["shift"],
                "shift": r["shift"], "anchor_count": r["anchor_count"],
            })
    return out


def detect_main_layout(a, b):
    """Detect main-region constant-shift zones and rewritten blocks from unique 8-byte anchors."""
    d_old = a["_data"]
    d_new = b["_data"]
    main_old = a["main_end"]
    main_new = b["main_end"]
    anchors = build_anchor_map(d_old, d_new, main_old)
    segs = anchor_segments(anchors, gap=0x30, min_anchors=10)
    # dominant positive shifts
    shift_counts = collections.Counter(s for s in anchors.values())
    pos_shifts = [s for s, n in shift_counts.items() if s > 0 and n >= 100]
    pos_shifts.sort(key=lambda s: sum(1 for i, v in anchors.items() if v == s))
    layout = {"anchor_count_main": len(anchors), "anchor_shift_histogram_top": [
        {"shift": hx(s) if s >= 0 else "-" + hx(-s), "anchors": n} for s, n in shift_counts.most_common(8)],
        "anchor_segments_major": segs, "zones": [], "rewrite_blocks": []}
    if not pos_shifts:
        layout["fallback"] = "no dominant positive shift found; structural zones unavailable"
        return layout
    # nearest positive shift after 0 -> zone A; largest positive shift -> zone C
    sA = min(pos_shifts)
    sC = max(pos_shifts)

    def segs_with_shift(s):
        return [sg for sg in segs if sg["shift"] == s]

    def refine_right(start_off, shift):
        o = start_off
        while o + 4 <= main_old and o + shift + 4 <= len(d_new) and d_old[o:o + 4] == d_new[o + shift:o + shift + 4]:
            o += 4
        return o

    seg0 = segs_with_shift(0)
    segA = segs_with_shift(sA)
    if seg0 and segA:
        zone0_end = refine_right(seg0[-1]["old_end"], 0)
        zoneA_start = segA[0]["old_start"]
        zoneA_end = refine_right(segA[-1]["old_end"], sA)
        blockA_old = (zone0_end, zoneA_start)
        blockA_new = (zone0_end, zoneA_start + sA)
        # zoneC start: first old offset at 0x100 page granularity from which every anchored page has dominant sC
        page_stats = collections.defaultdict(collections.Counter)
        for i, s in anchors.items():
            page_stats[(i // 0x100) * 0x100][s] += 1
        pages = sorted(page_stats)
        zoneC_start = None
        for idx, pg in enumerate(pages):
            if pg <= zoneA_end:
                continue
            rest = [p for p in pages[idx:] if sum(page_stats[p].values()) >= 5]
            if len(rest) >= 3 and all(page_stats[p].most_common(1)[0][0] == sC for p in rest):
                zoneC_start = pg
                break
        if zoneC_start is None:
            zoneC_start = zoneA_end
        blockB_old = (zoneA_end, zoneC_start)
        blockB_new = (zoneA_end + sA, zoneC_start + sC)
        meta_old_start = a["metadata_tail"]["metadata_tail_start"]
        layout["zones"] = [
            {"name": "zone0", "old_start": 0, "old_end": zone0_end, "shift": 0, "word_count": zone0_end // 4},
            {"name": "zoneA", "old_start": zoneA_start, "old_end": zoneA_end, "shift": sA,
             "word_count": (zoneA_end - zoneA_start) // 4},
            {"name": "zoneC", "old_start": zoneC_start, "old_end": meta_old_start, "shift": sC,
             "word_count": (meta_old_start - zoneC_start) // 4},
        ]
        layout["rewrite_blocks"] = [
            {"name": "blockA", "old_start": blockA_old[0], "old_end": blockA_old[1],
             "new_start": blockA_new[0], "new_end": blockA_new[1],
             "old_words": (blockA_old[1] - blockA_old[0]) // 4,
             "new_words": (blockA_new[1] - blockA_new[0]) // 4,
             "delta_words": ((blockA_new[1] - blockA_new[0]) - (blockA_old[1] - blockA_old[0])) // 4},
            {"name": "blockB", "old_start": blockB_old[0], "old_end": blockB_old[1],
             "new_start": blockB_new[0], "new_end": blockB_new[1],
             "old_words": (blockB_old[1] - blockB_old[0]) // 4,
             "new_words": (blockB_new[1] - blockB_new[0]) // 4,
             "delta_words": ((blockB_new[1] - blockB_new[0]) - (blockB_old[1] - blockB_old[0])) // 4},
        ]
        layout["_shift_A"] = sA
        layout["_shift_C"] = sC
        layout["_zoneA"] = (zoneA_start, zoneA_end)
        layout["_zoneC"] = (zoneC_start, meta_old_start)
        layout["_blockA_old"] = blockA_old
        layout["_blockA_new"] = blockA_new
        layout["_blockB_old"] = blockB_old
        layout["_blockB_new"] = blockB_new
    return layout


def main_byte_map(off, layout):
    """Map an old main-region byte offset to new offset via detected layout; None if rewritten/unknown."""
    for z in layout.get("zones", []):
        if z["old_start"] <= off < z["old_end"]:
            return off + z["shift"]
    meta_start = None
    if "_zoneC" not in layout:
        return None
    sC = layout["_shift_C"]
    # metadata tail has same shift as zoneC in REL_812 family (verified: 0x9500->0x9680)
    if off >= layout["_zoneC"][1]:
        return off + sC
    return None


def main_word_map(w, layout):
    """Map a main-relative 0x8090xxxx pointer word via detected layout."""
    if not is_ptr_8090(w):
        return None
    t = (w - CODE_BASE) // 2
    t2 = main_byte_map(t, layout)
    if t2 is None:
        return None
    return CODE_BASE + 2 * t2


def data_word_map(w, layout):
    """Map a byte-addressed 0x8288xxxx pointer word targeting main; module-region targets stay fixed."""
    if not is_ptr_8288(w):
        return None
    t = w - DATA_BASE
    t2 = main_byte_map(t, layout)
    if t2 is not None:
        return DATA_BASE + t2
    return w  # target outside main (e.g. module3.sub0 region) -> unchanged


def best_insertion_alignment(old_words, new_words):
    """For new_words longer by d>=1, find insertion index k maximizing aligned equality."""
    d = len(new_words) - len(old_words)
    if d <= 0:
        return None
    best = None
    for k in range(0, len(old_words) + 1):
        eq = 0
        for i in range(k):
            if old_words[i] == new_words[i]:
                eq += 1
        for i in range(k, len(old_words)):
            if old_words[i] == new_words[i + d]:
                eq += 1
        if best is None or eq > best[1]:
            best = (k, eq)
    k, eq = best
    inserted = new_words[k:k + d]
    aligned_new = new_words[:k] + new_words[k + d:]
    return {"insert_index": k, "insert_byte_offset": 4 * k, "inserted_words": [hx(x) for x in inserted],
            "aligned_equal_words": eq}

def diff_sub0(old_sub0, new_sub0):
    w_old, w_new = u32_list(old_sub0), u32_list(new_sub0)
    res = {"old_words": len(w_old), "new_words": len(w_new), "delta_words": len(w_new) - len(w_old)}
    if len(w_old) == len(w_new):
        changed = []
        for i, (x, y) in enumerate(zip(w_old, w_new)):
            if x != y:
                changed.append({"offset": 4 * i, "old": hx(x), "new": hx(y), "halfword_deltas": halfword_deltas(x, y)})
        res.update({"insertion": None, "changed_words": changed, "equal_words": len(w_old) - len(changed)})
    elif len(w_new) > len(w_old):
        ins = best_insertion_alignment(w_old, w_new)
        w_new2 = list(w_new)
        del w_new2[ins["insert_index"]:ins["insert_index"] + (len(w_new) - len(w_old))]
        changed = []
        for i, (x, y) in enumerate(zip(w_old, w_new2)):
            if x != y:
                changed.append({"offset": 4 * i, "new_offset": 4 * (i + (1 if i >= ins["insert_index"] else 0)),
                                "old": hx(x), "new": hx(y), "halfword_deltas": halfword_deltas(x, y)})
        res.update({"insertion": ins, "changed_words": changed, "equal_words": len(w_old) - len(changed)})
    else:
        res.update({"insertion": None, "changed_words": [], "note": "sub0 shrank; structural alignment not implemented"})
    # delta summary
    dc = collections.Counter()
    for c in res["changed_words"]:
        hd = c["halfword_deltas"]
        if len(hd) == 1:
            dc[hd[0][1]] += 1
        elif len(hd) == 2:
            dc["multi"] += 1
        else:
            dc["none"] += 1
    res["delta_histogram"] = {str(k): v for k, v in sorted(dc.items(), key=lambda kv: (-kv[1], str(kv[0])))}
    res["changed_count"] = len(res["changed_words"])
    return res


def diff_firmware(a, b, slow_byte_lcs=False):
    d_old, d_new = a["_data"], b["_data"]
    w_old, w_new = u32_list(d_old), u32_list(d_new)
    # word-level SequenceMatcher summary (P1.1-compatible definition)
    sm = difflib.SequenceMatcher(None, w_old, w_new, autojunk=False)
    ops = sm.get_opcodes()
    eq = sum(a2 - a1 for t, a1, a2, b1, b2 in ops if t == "equal")
    r10 = sum(a2 - a1 for t, a1, a2, b1, b2 in ops if t == "replace")
    r11 = sum(b2 - b1 for t, a1, a2, b1, b2 in ops if t == "replace")
    ins = sum(b2 - b1 for t, a1, a2, b1, b2 in ops if t == "insert")
    dele = sum(a2 - a1 for t, a1, a2, b1, b2 in ops if t == "delete")
    single = sum(1 for t, a1, a2, b1, b2 in ops if t == "replace" and a2 - a1 == 1 and b2 - b1 == 1)
    big_blocks = []
    for t, a1, a2, b1, b2 in ops:
        if t == "equal":
            continue
        if t in ("insert", "delete") or max(a2 - a1, b2 - b1) >= 4:
            big_blocks.append({"op": t, "old_off": hx(a1 * 4), "old_end": hx(a2 * 4), "old_words": a2 - a1,
                               "new_off": hx(b1 * 4), "new_end": hx(b2 * 4), "new_words": b2 - b1})
    # byte-level stats (fast, same-offset) + optional slow exact LCS
    m = min(len(d_old), len(d_new))
    byte_eq_same = sum(1 for i in range(m) if d_old[i] == d_new[i])
    prefix = 0
    while prefix < m and d_old[prefix] == d_new[prefix]:
        prefix += 1
    suffix = 0
    while suffix < m - prefix and d_old[len(d_old) - 1 - suffix] == d_new[len(d_new) - 1 - suffix]:
        suffix += 1
    byte_stats = {
        "same_offset_equal": byte_eq_same,
        "same_offset_equal_pct_of_old": round(100.0 * byte_eq_same / len(d_old), 2),
        "common_prefix_bytes": prefix, "common_suffix_bytes": suffix,
        "slow_byte_lcs": None,
    }
    if slow_byte_lcs:
        bsm = difflib.SequenceMatcher(None, d_old, d_new, autojunk=False)
        bops = bsm.get_opcodes()
        beq = sum(a2 - a1 for t, a1, a2, b1, b2 in bops if t == "equal")
        byte_stats["slow_byte_lcs"] = {
            "equal": beq, "equal_pct_of_old": round(100.0 * beq / len(d_old), 2),
            "replaced_old": sum(a2 - a1 for t, a1, a2, b1, b2 in bops if t == "replace"),
            "inserted": sum(b2 - b1 for t, a1, a2, b1, b2 in bops if t == "insert"),
            "deleted": sum(a2 - a1 for t, a1, a2, b1, b2 in bops if t == "delete"),
            "op_count": len(bops),
        }
    layout = detect_main_layout(a, b)
    sA = layout.get("_shift_A", 0)
    sC = layout.get("_shift_C", 0)

    # ---- structural main zone accounting
    zone_stats = []
    main_code_patches = []
    zone_ranges = []
    if layout.get("zones"):
        for z in layout["zones"]:
            a0, a1, sh = z["old_start"], z["old_end"], z["shift"]
            changed = []
            for off in range(a0, a1, 4):
                x = struct.unpack_from("<I", d_old, off)[0]
                y = struct.unpack_from("<I", d_new, off + sh)[0]
                if x != y:
                    changed.append((off, x, y))
            ptr_ch = [c for c in changed if is_ptr_family(c[1]) or is_ptr_family(c[2])]
            np_ch = [c for c in changed if not (is_ptr_family(c[1]) or is_ptr_family(c[2]))]
            hc = collections.Counter()
            for _, x, y in np_ch:
                hd = halfword_deltas(x, y)
                if len(hd) == 1:
                    hc[hd[0][1]] += 1
                elif len(hd) == 2:
                    hc["multi"] += 1
                else:
                    hc["none"] += 1
            zone_stats.append({"name": z["name"], "old_start": a0, "old_end": a1, "shift": sh,
                               "words": (a1 - a0) // 4, "changed_words": len(changed),
                               "changed_pct": round(100.0 * len(changed) / max(1, (a1 - a0) // 4), 2),
                               "ptr_changed": len(ptr_ch), "nonptr_changed": len(np_ch),
                               "halfword_delta_top": [{"delta": k, "count": v} for k, v in hc.most_common(10)]})
            zone_ranges.append((z["name"], a0, a1, sh))
            for off, x, y in changed:
                main_code_patches.append((z["name"], off, x, y))
    # rewrite blocks structural stats
    rewrite_stats = []
    for rb in layout.get("rewrite_blocks", []):
        old_seg = d_old[rb["old_start"]:rb["old_end"]]
        new_seg = d_new[rb["new_start"]:rb["new_end"]]
        wo = set(u32_list(old_seg))
        wn = set(u32_list(new_seg))
        # unique 4-byte word anchors inside block -> preserved runs >=2
        idx_new4 = collections.defaultdict(list)
        for i in range(0, len(new_seg) - 4, 4):
            idx_new4[new_seg[i:i + 4]].append(i)
        uniq4 = {}
        for i in range(0, len(old_seg) - 4, 4):
            v = idx_new4.get(old_seg[i:i + 4])
            if v and len(v) == 1:
                uniq4[i] = v[0]
        runs = []
        for i in sorted(uniq4):
            j = uniq4[i]
            if runs and i == runs[-1][0] + runs[-1][2] and j == runs[-1][1] + runs[-1][2]:
                runs[-1][2] += 4
            else:
                runs.append([i, j, 4])
        runs_ge2 = [r for r in runs if r[2] >= 8]
        preserved_words = sum(r[2] // 4 for r in runs_ge2)
        rewrite_stats.append({
            "name": rb["name"], "old_start": rb["old_start"], "old_end": rb["old_end"],
            "new_start": rb["new_start"], "new_end": rb["new_end"],
            "old_words": rb["old_words"], "new_words": rb["new_words"], "delta_words": rb["delta_words"],
            "old_sha256": sha256_hex(old_seg), "new_sha256": sha256_hex(new_seg),
            "old_entropy": round(entropy_bytes(old_seg), 4), "new_entropy": round(entropy_bytes(new_seg), 4),
            "old_zero_pct": round(100.0 * old_seg.count(0) / len(old_seg), 2),
            "new_zero_pct": round(100.0 * new_seg.count(0) / len(new_seg), 2),
            "old_distinct_u32": len(wo), "new_distinct_u32": len(wn),
            "common_distinct_u32": len(wo & wn),
            "verbatim_unique_word_runs_ge2": len(runs_ge2),
            "words_in_verbatim_runs_ge2": preserved_words,
            "longest_verbatim_run_words": max([r[2] // 4 for r in runs_ge2], default=0),
        })

    # ---- metadata tail diff
    meta_old_start = a["metadata_tail"]["metadata_tail_start"]
    meta_new_start = b["metadata_tail"]["metadata_tail_start"]
    meta_changes = []
    meta_cat = collections.Counter()
    meta_other = []
    if meta_new_start - meta_old_start == sC:
        for rel in range(0, METADATA_TAIL_SIZE, 4):
            off_old = meta_old_start + rel
            x, y = struct.unpack_from("<I", d_old, off_old)[0], struct.unpack_from("<I", d_new, meta_new_start + rel)[0]
            if x == y:
                continue
            cat = "other"
            if is_ptr_8090(x) and is_ptr_8090(y):
                exp = main_word_map(x, layout)
                cat = "main_code_ptr_8090_reloc" if exp == y else "main_code_ptr_8090_unexpected"
            elif is_ptr_8288(x) and is_ptr_8288(y):
                exp = data_word_map(x, layout)
                cat = "data_ptr_8288_reloc" if exp == y else "data_ptr_8288_unexpected"
            elif a["module_table"]["offset"] <= off_old < a["module_table"]["offset"] + 600:
                cat = "module_table_field"
            else:
                cat = "metadata_head_or_id"
            meta_cat[cat] += 1
            item = {"old_offset": off_old, "new_offset": meta_new_start + rel, "old": hx(x), "new": hx(y), "category": cat}
            meta_changes.append(item)
            if cat in ("metadata_head_or_id", "other", "main_code_ptr_8090_unexpected", "data_ptr_8288_unexpected"):
                meta_other.append(item)
    else:
        meta_cat["metadata_shift_mismatch"] = 1

    # ---- module diffs
    mod_table_field_diffs = []
    for i in range(min(len(a["modules"]), len(b["modules"]))):
        ra, rb = a["modules"][i], b["modules"][i]
        names = ["field0", "start", "const_a", "const_b", "s0", "s1", "s2", "pad0", "pad1", "pad2"]
        va = [int(ra[k], 16) if isinstance(ra[k], str) and ra[k].startswith("0x") else ra[k] for k in ("field0", "start", "const_a", "const_b")] + ra["sizes"] + ra["pad"]
        vb = [int(rb[k], 16) if isinstance(rb[k], str) and rb[k].startswith("0x") else rb[k] for k in ("field0", "start", "const_a", "const_b")] + rb["sizes"] + rb["pad"]
        diffs = []
        for j, nm in enumerate(names):
            if va[j] != vb[j]:
                diffs.append({"field": nm, "old": hx(va[j]) if nm not in ("s0", "s1", "s2") else va[j],
                              "new": hx(vb[j]) if nm not in ("s0", "s1", "s2") else vb[j], "delta": vb[j] - va[j]})
        mod_table_field_diffs.append({"module": i, "diffs": diffs})

    module_diffs = []
    sub2_class = collections.Counter()
    sub2_exceptions = []
    local_header_changes = []
    for i in range(min(len(a["modules"]), len(b["modules"]))):
        ra, rb = a["modules"][i], b["modules"][i]
        sub0_old = d_old[ra["blocks"]["sub0"]["offset"]:ra["blocks"]["sub0"]["offset"] + ra["sizes"][0]]
        sub0_new = d_new[rb["blocks"]["sub0"]["offset"]:rb["blocks"]["sub0"]["offset"] + rb["sizes"][0]]
        sub1_old = d_old[ra["blocks"]["sub1"]["offset"]:ra["blocks"]["sub1"]["offset"] + ra["sizes"][1]]
        sub1_new = d_new[rb["blocks"]["sub1"]["offset"]:rb["blocks"]["sub1"]["offset"] + rb["sizes"][1]]
        sub2_old = d_old[ra["blocks"]["sub2"]["offset"]:ra["blocks"]["sub2"]["offset"] + ra["sizes"][2]]
        sub2_new = d_new[rb["blocks"]["sub2"]["offset"]:rb["blocks"]["sub2"]["offset"] + rb["sizes"][2]]
        d0 = diff_sub0(sub0_old, sub0_new)
        d1_words = []
        w1o, w1n = u32_list(sub1_old), u32_list(sub1_new)
        if len(w1o) == len(w1n):
            for k, (x, y) in enumerate(zip(w1o, w1n)):
                if x != y:
                    cat = "other"
                    if is_ptr_8090(x) and is_ptr_8090(y) and (x - LOCAL_BASE) % 2 == 0 and (y - LOCAL_BASE) % 2 == 0:
                        cat = "module_local_ptr"
                    d1_words.append({"offset": 4 * k, "old": hx(x), "new": hx(y), "category": cat,
                                     "delta": y - x})
                    if cat == "module_local_ptr":
                        local_header_changes.append({"module": i, "offset": 4 * k, "old": hx(x), "new": hx(y),
                                                     "delta": y - x})
        # sub2 structural diff
        p_old, p_new = ra["sub2"], rb["sub2"]
        s0_old, s0_new = ra["sizes"][0], rb["sizes"][0]
        ins_byte = d0["insertion"]["insert_byte_offset"] if d0.get("insertion") else None
        step = {"module": i, "sub0": d0, "sub1_changed_words": d1_words,
                "sub2_slot_entries": len(p_old["slot_entries"]),
                "sub2_counts_old": p_old["counts"], "sub2_counts_new": p_new["counts"]}
        # compare slot entries by position
        if len(p_old["slot_entries"]) == len(p_new["slot_entries"]):
            for k, (e, f) in enumerate(zip(p_old["slot_entries"], p_new["slot_entries"])):
                x, y = int(e["code_addr"], 16), int(f["code_addr"], 16)
                if x != y:
                    exp = main_word_map(x, layout)
                    if exp == y:
                        sub2_class["slot_entry_code_ptr_relocated"] += 1
                    else:
                        sub2_exceptions.append({"module": i, "kind": "slot_code_ptr", "index": k,
                                                "old": e["code_addr"], "new": f["code_addr"], "expected": hx(exp) if exp else None})
                        sub2_class["slot_entry_code_ptr_UNEXPECTED"] += 1
                sx, sy = e["slot_offset"], f["slot_offset"]
                if sx != sy:
                    exp_slot = sx + (s0_new - s0_old)
                    if exp_slot == sy:
                        sub2_class["slot_offset_shifted_with_s0"] += 1
                    else:
                        sub2_class["slot_offset_UNEXPECTED"] += 1
                        sub2_exceptions.append({"module": i, "kind": "slot_offset", "index": k,
                                                "old": hex(sx), "new": hex(sy), "expected": hex(exp_slot)})
        # local entries
        if len(p_old["local_entries"]) == len(p_new["local_entries"]):
            for k, (e, f) in enumerate(zip(p_old["local_entries"], p_new["local_entries"])):
                x, y = int(e["addr"], 16), int(f["addr"], 16)
                if x != y:
                    if (x - LOCAL_BASE) % 2 == 0 and (y - LOCAL_BASE) % 2 == 0:
                        uo, un = (x - LOCAL_BASE) // 2, (y - LOCAL_BASE) // 2
                        exp_u = uo + ((s0_new - s0_old) if (ins_byte is not None and uo >= ins_byte) else 0)
                        if un == exp_u:
                            sub2_class["local_entry_ptr_relocated"] += 1
                        else:
                            sub2_class["local_entry_ptr_UNEXPECTED"] += 1
                            sub2_exceptions.append({"module": i, "kind": "local_ptr", "index": k,
                                                    "old": e["addr"], "new": f["addr"], "expected_u": exp_u})
                    else:
                        sub2_class["local_entry_ptr_UNEXPECTED"] += 1
                # tags
                if len(e["tags"]) == len(f["tags"]):
                    for tk, (ta, tb) in enumerate(zip(e["tags"], f["tags"])):
                        if ta["value"] != tb["value"] or ta["kind"] != tb["kind"]:
                            exp_v = ta["value"] + (2 if (ins_byte is not None and 2 * ta["value"] >= ins_byte) else 0)
                            if tb["value"] == exp_v and tb["kind"] == ta["kind"]:
                                sub2_class["local_tag_shifted"] += 1
                            else:
                                sub2_class["local_tag_UNEXPECTED"] += 1
                                sub2_exceptions.append({"module": i, "kind": "local_tag", "index": k, "tag": tk,
                                                        "old": ta["raw"], "new": tb["raw"], "expected_value": exp_v})
        # sec2 data groups
        if len(p_old["data_groups"]) == len(p_new["data_groups"]):
            for k, (g, h) in enumerate(zip(p_old["data_groups"], p_new["data_groups"])):
                x, y = int(g["data_addr"], 16), int(h["data_addr"], 16)
                if x != y:
                    exp = data_word_map(x, layout)
                    if exp == y:
                        sub2_class["data_ref_ptr_relocated"] += 1
                    else:
                        sub2_class["data_ref_ptr_UNEXPECTED"] += 1
                        sub2_exceptions.append({"module": i, "kind": "data_ref", "index": k,
                                                "old": g["data_addr"], "new": h["data_addr"], "expected": hx(exp) if exp else None})
                if len(g["tags"]) == len(h["tags"]):
                    for tk, (ta, tb) in enumerate(zip(g["tags"], h["tags"])):
                        if ta["value"] != tb["value"] or ta["kind"] != tb["kind"]:
                            exp_v = ta["value"] + (2 if (ins_byte is not None and 2 * ta["value"] >= ins_byte) else 0)
                            if tb["value"] == exp_v and tb["kind"] == ta["kind"]:
                                sub2_class["sec2_tag_shifted"] += 1
                            else:
                                sub2_class["sec2_tag_UNEXPECTED"] += 1
                                sub2_exceptions.append({"module": i, "kind": "sec2_tag", "index": k, "tag": tk,
                                                        "old": ta["raw"], "new": tb["raw"], "expected_value": exp_v})
        # trailer diff by position
        tr_old = [int(x, 16) for x in p_old["trailer"]]
        tr_new = [int(x, 16) for x in p_new["trailer"]]
        trailer_changes = []
        for k in range(max(len(tr_old), len(tr_new))):
            a_w = tr_old[k] if k < len(tr_old) else None
            b_w = tr_new[k] if k < len(tr_new) else None
            if a_w != b_w:
                trailer_changes.append({"index": k, "old": None if a_w is None else hx(a_w),
                                        "new": None if b_w is None else hx(b_w)})
                sub2_class["trailer_changed"] += 1
                sub2_exceptions.append({"module": i, "kind": "trailer", "index": k,
                                        "old": None if a_w is None else hx(a_w), "new": None if b_w is None else hx(b_w)})
        step["sub2_trailer_changes"] = trailer_changes
        step["sub0_equal_bytes"] = (sub0_old == sub0_new)
        step["sub1_equal_bytes"] = (sub1_old == sub1_new)
        step["sub2_equal_bytes"] = (sub2_old == sub2_new)
        module_diffs.append(step)

    # ---- growth decomposition
    growth = {}
    total_delta_words = len(w_new) - len(w_old)
    for rb in rewrite_stats:
        growth[rb["name"] + "_delta_words"] = rb["delta_words"]
    for md in module_diffs:
        d0 = md["sub0"]
        if d0["delta_words"]:
            growth["module_%02d_sub0_delta_words" % md["module"]] = d0["delta_words"]
    growth["total_delta_words"] = total_delta_words
    growth["accounted_delta_words"] = sum(growth.values()) - total_delta_words

    # summary counters
    module_semantic_changes = []
    for md in module_diffs:
        sub0_changed = md["sub0"]["changed_count"] + (len(md["sub0"]["insertion"]["inserted_words"]) if md["sub0"].get("insertion") else 0)
        sub1_changed = len(md["sub1_changed_words"])
        sub2_trailer = len(md["sub2_trailer_changes"])
        if sub0_changed or sub1_changed or sub2_trailer:
            module_semantic_changes.append({
                "module": md["module"],
                "sub0_changed_plus_inserted": sub0_changed,
                "sub0_insertion": md["sub0"].get("insertion"),
                "sub1_changed_words": sub1_changed,
                "sub2_trailer_changes": sub2_trailer,
            })

    # module-local header pointers changed across versions
    header_ptr_shifted = 0
    header_ptr_exceptions = []
    for i in range(min(len(a["modules"]), len(b["modules"]))):
        ha = a["modules"][i]["sub1_structure"]["local_header_ptrs"]
        hb = b["modules"][i]["sub1_structure"]["local_header_ptrs"]
        if len(ha) == len(hb):
            for x, y in zip(ha, hb):
                if x["addr"] != y["addr"]:
                    header_ptr_shifted += 1
                    if x["addr"] not in [c["old"] for c in local_header_changes if c["module"] == i]:
                        header_ptr_exceptions.append({"module": i, "old": x["addr"], "new": y["addr"]})

    # sub2 0x8288 data-reference cross-version target-content diagnostic
    # (in this sample 131 pointer values are identical while mod3.sub0 shifts +0x180;
    # under data_addr = 0x82880000 + file_offset those pointers select different content)
    ref_total = 0
    ref_identical = 0
    ref_same_offset_equal = 0
    ref_shift_offset_equal = 0
    ref_examples = []
    target_shift = meta_new_start - meta_old_start
    for i in range(min(len(a["modules"]), len(b["modules"]))):
        ga = a["modules"][i]["sub2"]["data_groups"]
        gb = b["modules"][i]["sub2"]["data_groups"]
        if len(ga) != len(gb):
            continue
        for x, y in zip(ga, gb):
            xa, ya = int(x["data_addr"], 16), int(y["data_addr"], 16)
            if not (is_ptr_8288(xa) and is_ptr_8288(ya)):
                continue
            ref_total += 1
            if xa == ya:
                ref_identical += 1
            xo = xa - DATA_BASE
            if (xa == ya and 0 <= xo and xo + 16 <= len(d_old) and xo + 16 <= len(d_new)
                    and 0 <= xo + target_shift and xo + target_shift + 16 <= len(d_new)):
                same_ok = d_old[xo:xo + 16] == d_new[xo:xo + 16]
                shift_ok = d_old[xo:xo + 16] == d_new[xo + target_shift:xo + target_shift + 16]
                if same_ok:
                    ref_same_offset_equal += 1
                if shift_ok:
                    ref_shift_offset_equal += 1
                if len(ref_examples) < 8:
                    ref_examples.append({"module": a["modules"][i]["index"], "data_addr": x["data_addr"],
                                         "target_offset": xo, "same_offset_equal": same_ok,
                                         "shifted_offset": xo + target_shift, "shifted_equal": shift_ok})
    mismatch = bool(ref_identical and ref_same_offset_equal < ref_identical
                    and ref_shift_offset_equal == ref_identical)
    data_ref_check = {
        "data_refs_total": ref_total,
        "pointer_values_identical": ref_identical,
        "target_window_bytes": 16,
        "target_shift_hex": hx(target_shift),
        "equal_at_same_offset": ref_same_offset_equal,
        "equal_at_shifted_offset": ref_shift_offset_equal,
        "status": "unconfirmed_target_relocation_mismatch" if mismatch else "no_mismatch_detected",
        "note": ("0x8288 sub2 data refs keep the same value across versions while the target region (mod3.sub0) "
                 "shifts +0x180; under data_addr = 0x82880000 + file_offset the unchanged pointers target different "
                 "content on iOS 11 (same-offset 16 B windows differ; +0x180 windows match). Whether these entries are "
                 "non-static/module-relative pointers or involve an unknown relocation/address mapping is [unconfirmed]."
                 if mismatch else "computed diagnostic (no target-content mismatch detected)"),
        "examples": ref_examples,
    }

    # main code single-word patch delta relation to zone shifts (in 16-bit units)
    shift_units = set()
    if sA:
        shift_units.update([sA // 2, -sA // 2])
    if sC:
        shift_units.update([sC // 2, -sC // 2])
        if sA:
            shift_units.update([(sC - sA) // 2, -(sC - sA) // 2])
    related = 0
    total_single_half = 0
    for zn, off, x, y in main_code_patches:
        if is_ptr_family(x) or is_ptr_family(y):
            continue
        hd = halfword_deltas(x, y)
        if len(hd) == 1:
            total_single_half += 1
            if hd[0][1] in shift_units:
                related += 1

    result = {
        "schema": SCHEMA_DIFF, "tool_version": TOOL_VERSION,
        "old": {"label": a["label"], "path": a.get("path"), "size": a["size"], "sha256": a["sha256"]},
        "new": {"label": b["label"], "path": b.get("path"), "size": b["size"], "sha256": b["sha256"]},
        "identical": d_old == d_new,
        "size_delta_bytes": len(d_new) - len(d_old),
        "word_delta": len(w_new) - len(w_old),
        "byte_diff": byte_stats,
        "word_diff_sequence_matcher": {
            "old_words": len(w_old), "new_words": len(w_new),
            "equal_words": eq, "equal_pct_of_old": round(100.0 * eq / len(w_old), 2) if w_old else 0.0,
            "replace_old_words": r10, "replace_new_words": r11,
            "insert_words": ins, "delete_words": dele, "single_word_replaces": single,
            "non_equal_ops": sum(1 for o in ops if o[0] != "equal"),
            "big_blocks_ge4_or_indel": big_blocks,
        },
        "main_layout": {k: v for k, v in layout.items() if not k.startswith("_")},
        "main_zone_change_stats": zone_stats,
        "main_rewrite_block_stats": rewrite_stats,
        "main_code_patch_shift_relation": {
            "single_halfword_changed_words": total_single_half,
            "matching_zone_shift_units": related,
            "shift_units_considered": sorted(shift_units),
        },
        "metadata_tail_diff": {
            "old_start": meta_old_start, "new_start": meta_new_start,
            "changed_words": len(meta_changes), "categories": dict(sorted(meta_cat.items())),
            "non_relocation_changes": meta_other,
        },
        "module_table_field_diffs": mod_table_field_diffs,
        "module_diff_summary": {
            "modules_total": len(module_diffs),
            "sub0_byte_identical_modules": [md["module"] for md in module_diffs if md["sub0_equal_bytes"]],
            "sub1_byte_identical_modules": [md["module"] for md in module_diffs if md["sub1_equal_bytes"]],
            "sub2_byte_identical_modules": [md["module"] for md in module_diffs if md["sub2_equal_bytes"]],
            "sub2_structural_change_classes": dict(sorted(sub2_class.items())),
            "sub2_structural_exceptions": sub2_exceptions,
            "sub1_local_ptr_changes": local_header_changes,
            "sub1_local_ptr_shifted_count": header_ptr_shifted,
            "semantic_changes_outside_relocation": module_semantic_changes,
        },
        "modules": module_diffs,
        "sub2_data_ref_target_check": data_ref_check,
        "growth_decomposition_words": growth,
    }
    return result


# --------------------------------------------------------------------------- output rendering
def fmt_table(headers, rows):
    widths = [len(str(h)) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(str(c)))
    lines = ["| " + " | ".join(str(h).ljust(widths[i]) for i, h in enumerate(headers)) + " |",
             "| " + " | ".join("-" * widths[i] for i in range(len(headers))) + " |"]
    for r in rows:
        lines.append("| " + " | ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)) + " |")
    return "\n".join(lines)


def render_diff_md(diff):
    o, n = diff["old"], diff["new"]
    L = []
    L.append("# DEVA firmware structural diff: %s ↔ %s" % (o["label"], n["label"]))
    L.append("")
    L.append("- old: `%s`  %d B  SHA-256 `%s`" % (o.get("path"), o["size"], o["sha256"]))
    L.append("- new: `%s`  %d B  SHA-256 `%s`" % (n.get("path"), n["size"], n["sha256"]))
    L.append("- identical: **%s**; size delta: %+d B (%+d words)" % (diff["identical"], diff["size_delta_bytes"], diff["word_delta"]))
    L.append("")
    L.append("## 1. Word-level diff (SequenceMatcher on u32 LE, compatible with P1.1 definition)")
    wd = diff["word_diff_sequence_matcher"]
    L.append("")
    L.append(f"- equal: {wd['equal_words']}/{wd['old_words']} words ({wd['equal_pct_of_old']}%)")
    L.append(f"- replace: old {wd['replace_old_words']} / new {wd['replace_new_words']} words; insert {wd['insert_words']} / delete {wd['delete_words']}; single-word replaces {wd['single_word_replaces']}; non-equal ops {wd['non_equal_ops']}")
    L.append(f"- byte same-offset equality: {diff['byte_diff']['same_offset_equal']}/{o['size']} ({diff['byte_diff']['same_offset_equal_pct_of_old']}%), common prefix {diff['byte_diff']['common_prefix_bytes']} B, common suffix {diff['byte_diff']['common_suffix_bytes']} B")
    L.append("")
    L.append("Largest non-equal ops (>=4 words or indel):")
    L.append("")
    rows = []
    for b in wd["big_blocks_ge4_or_indel"][:30]:
        rows.append([b["op"], f"{b['old_off']}..{b['old_end']}", b["old_words"], f"{b['new_off']}..{b['new_end']}", b["new_words"]])
    L.append(fmt_table(["op", "old range", "old w", "new range", "new w"], rows))
    L.append("")
    L.append("## 2. Detected main-region layout")
    L.append("")
    ml = diff["main_layout"]
    rows = []
    for z in ml.get("zones", []):
        rows.append([z["name"], f"{hex(z['old_start'])}..{hex(z['old_end'])}", f"{z['shift']:+#x}", z["word_count"]])
    L.append(fmt_table(["zone", "old byte range", "content shift", "words"], rows))
    L.append("")
    rows = []
    for rb in diff["main_rewrite_block_stats"]:
        rows.append([rb["name"], f"{hex(rb['old_start'])}..{hex(rb['old_end'])}", rb["old_words"],
                     f"{hex(rb['new_start'])}..{hex(rb['new_end'])}", rb["new_words"], f"{rb['delta_words']:+d}",
                     rb["common_distinct_u32"], rb["words_in_verbatim_runs_ge2"], rb["longest_verbatim_run_words"]])
    L.append(fmt_table(["rewrite block", "old range", "old w", "new range", "new w", "delta w", "common distinct u32", "words in verbatim runs>=2", "longest run w"], rows))
    L.append("")
    L.append("## 3. Structurally aligned change accounting")
    L.append("")
    rows = []
    for z in diff["main_zone_change_stats"]:
        rows.append([z["name"], f"{hex(z['old_start'])}..{hex(z['old_end'])}", z["words"], z["changed_words"], str(z["changed_pct"]) + "%", z["ptr_changed"], z["nonptr_changed"]])
    L.append(fmt_table(["main zone", "range", "words", "changed", "changed%", "ptr", "nonptr"], rows))
    L.append("")
    md = diff["metadata_tail_diff"]
    L.append(f"- metadata tail `{hex(md['old_start'])}..` ↔ `{hex(md['new_start'])}..`: {md['changed_words']} changed words; categories: `{md['categories']}`")
    L.append(f"- main code single-halfword changed words: {diff['main_code_patch_shift_relation']['single_halfword_changed_words']}; matching zone-shift halfword deltas {diff['main_code_patch_shift_relation']['shift_units_considered']}: {diff['main_code_patch_shift_relation']['matching_zone_shift_units']}")
    L.append("")
    L.append("## 4. Module structure / change classification")
    L.append("")
    ms = diff["module_diff_summary"]
    L.append(f"- sub0 byte-identical modules ({len(ms['sub0_byte_identical_modules'])}/15): {ms['sub0_byte_identical_modules']}")
    L.append(f"- sub1 byte-identical modules ({len(ms['sub1_byte_identical_modules'])}/15): {ms['sub1_byte_identical_modules']}")
    L.append(f"- sub2 byte-identical modules ({len(ms['sub2_byte_identical_modules'])}/15): {ms['sub2_byte_identical_modules']} (all others differ only by structural pointer/offset relocation unless listed as exception)")
    L.append(f"- sub2 structural change classes: `{ms['sub2_structural_change_classes']}`")
    L.append(f"- sub2 structural exceptions: `{ms['sub2_structural_exceptions']}`")
    dc = diff["sub2_data_ref_target_check"]
    L.append(f"- sub2 0x8288 data-ref target check: total {dc['data_refs_total']}, identical values {dc['pointer_values_identical']}, "
             f"16 B window equal at same offset {dc['equal_at_same_offset']}, at {dc['target_shift_hex']} shift {dc['equal_at_shifted_offset']} "
             f"-> `{dc['status']}`")
    L.append(f"- sub1 module-local pointer changes: `{ms['sub1_local_ptr_changes']}`")
    L.append(f"- modules with non-relocation changes: `{ms['semantic_changes_outside_relocation']}`")
    L.append("")
    rows = []
    for md in diff["modules"]:
        d0 = md["sub0"]
        ins = d0.get("insertion")
        ins_s = "-" if not ins else f"@{hex(ins['insert_byte_offset'])} {','.join(ins['inserted_words'])}"
        rows.append([f"mod{md['module']:02d}", d0["changed_count"], ins_s, len(md["sub1_changed_words"]),
                     len(md["sub2_trailer_changes"]), md["sub0_equal_bytes"], md["sub1_equal_bytes"], md["sub2_equal_bytes"]])
    L.append(fmt_table(["module", "sub0 changed", "sub0 insertion", "sub1 changed", "sub2 trailer changed", "sub0 eq", "sub1 eq", "sub2 eq"], rows))
    L.append("")
    L.append("## 5. Growth decomposition")
    L.append("")
    L.append("`" + json.dumps(diff["growth_decomposition_words"], sort_keys=True) + "`")
    L.append("")
    return "\n".join(L) + "\n"


def render_parse_text(p):
    L = [f"DEVA firmware parse: {p['label']}",
         f"  size={p['size']} B words={p['word_count']} sha256={p['sha256']}",
         f"  entropy={p['entropy']} zero={p['zero_pct']}% distinct_bytes={p['distinct_bytes']}",
         f"  module_table @ {hex(p['module_table']['offset'])} sha256={p['module_table']['sha256']} records={p['module_table']['record_count']} last_end==size={p['module_table']['partition']['last_end_equals_size']}",
         f"  main_end={hex(p['main_end'])} metadata_tail_start={hex(p['metadata_tail']['metadata_tail_start'])}",
         f"  pointer families raw: 8090={p['pointer_families']['raw_8090_count']} 8288={p['pointer_families']['raw_8288_count']}",
         f"  pointer roles: {p['pointer_families']['role_counts']}",
         f"  sub1 local header ptrs={p['sub1_header_local_pointer_total']} sub2 slots={p['sub2_slot_entry_total']} local entries={p['sub2_local_entry_total']} data refs={p['sub2_data_ref_total']}",
         f"  selected id block: {p['selected_id_block']}",
         "", "modules:"]
    for m in p["modules"]:
        c = m["sub2"]["counts"]
        v = m["sub2"]["validation"]
        L.append(f"  mod{m['index']:02d} start={hex(m['start'])} s0={m['sizes'][0]:#x} s1={m['sizes'][1]:#x} s2={m['sizes'][2]:#x} "
                 f"sub0_ent={m['blocks']['sub0']['entropy']} sub1_zero={m['blocks']['sub1']['zero_pct']}% sub2_ent={m['blocks']['sub2']['entropy']} "
                 f"slots={c['slot_entries']} local={c['local_entries']} datarefs={c['data_groups']} tail_exact={v['slots_tail_exact']} tags_ok={v['tags_all_in_sub0']}")
    return "\n".join(L)


# --------------------------------------------------------------------------- version manifest / evolution
def load_manifest(manifest_path):
    with open(manifest_path, "r", encoding="utf-8") as f:
        m = json.load(f)
    base = os.path.dirname(os.path.abspath(manifest_path))
    versions = []
    for v in m.get("versions", []):
        item = dict(v)
        fw = item.get("firmware")
        if fw and not os.path.isabs(fw):
            item["firmware"] = os.path.normpath(os.path.join(base, fw))
        versions.append(item)
    return {"raw": m, "versions": versions}


def evolution_report(manifest_path):
    man = load_manifest(manifest_path)
    entries = []
    parsed = []
    for v in man["versions"]:
        data = open(v["firmware"], "rb").read()
        meta = v.get("extract_meta") or {}
        if meta and not os.path.isabs(meta):
            meta = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(manifest_path)), meta))
        meta_obj = None
        if meta and os.path.exists(meta):
            try:
                meta_obj = json.load(open(meta, "r", encoding="utf-8"))
            except Exception:
                meta_obj = None
        p = parse_firmware_bytes(data, label=v.get("label"), meta=meta_obj, path=v["firmware"])
        entries.append({
            "label": v.get("label"), "build": v.get("build"), "os_version": v.get("os_version"),
            "device": v.get("device", "iPad7,3/7,4"),
            "host_kext_version": v.get("host_kext_version"),
            "firmware_version": v.get("fw_version"), "firmware_date": v.get("fw_date"),
            "firmware_id": v.get("fw_id"),
            "firmware_path": v["firmware"], "size": p["size"], "sha256": p["sha256"],
            "module_table_offset": p["module_table"]["offset"],
            "module_starts": [m["start"] for m in p["modules"]],
            "module_sizes": [m["sizes"] for m in p["modules"]],
            "id_block": p["selected_id_block"],
            "sub1_header_local_pointer_total": p["sub1_header_local_pointer_total"],
            "sub2_slot_entry_total": p["sub2_slot_entry_total"],
            "sub2_data_ref_total": p["sub2_data_ref_total"],
        })
        parsed.append((p, data))
    # identical groups by sha256
    groups = collections.OrderedDict()
    for e in entries:
        groups.setdefault(e["sha256"], []).append(e["label"])
    for e in entries:
        e["identical_firmware_group"] = groups[e["sha256"]]
    # pairwise transitions
    transitions = []
    for i in range(len(parsed) - 1):
        pa, da = parsed[i]
        pb, db = parsed[i + 1]
        pa2 = dict(pa); pa2["_data"] = da
        pb2 = dict(pb); pb2["_data"] = db
        if da == db:
            transitions.append({
                "from": entries[i]["label"], "to": entries[i + 1]["label"],
                "firmware_identical": True, "size_delta_bytes": 0, "word_delta": 0,
                "host_kext_version_from": entries[i]["host_kext_version"],
                "host_kext_version_to": entries[i + 1]["host_kext_version"],
                "changed_main_blocks": [], "changed_modules": [],
                "note": "identical firmware bytes; any OS/kext difference is host-side only",
            })
        else:
            d = diff_firmware(pa2, pb2)
            transitions.append({
                "from": entries[i]["label"], "to": entries[i + 1]["label"],
                "firmware_identical": False,
                "size_delta_bytes": d["size_delta_bytes"], "word_delta": d["word_delta"],
                "host_kext_version_from": entries[i]["host_kext_version"],
                "host_kext_version_to": entries[i + 1]["host_kext_version"],
                "word_equal_pct": d["word_diff_sequence_matcher"]["equal_pct_of_old"],
                "main_zones": d["main_zone_change_stats"],
                "rewrite_blocks": d["main_rewrite_block_stats"],
                "module_semantic_changes": d["module_diff_summary"]["semantic_changes_outside_relocation"],
                "module_sub2_change_classes": d["module_diff_summary"]["sub2_structural_change_classes"],
                "module_sub2_exceptions": d["module_diff_summary"]["sub2_structural_exceptions"],
                "growth_decomposition_words": d["growth_decomposition_words"],
                "changed_main_blocks": [rb["name"] for rb in d["main_rewrite_block_stats"]],
                "changed_modules": [m["module"] for m in d["module_diff_summary"]["semantic_changes_outside_relocation"]],
            })
    # also compare first vs last if 3 distinct? include all pairs distinct firmware
    distinct_transitions = []
    for i in range(len(parsed)):
        for j in range(i + 1, len(parsed)):
            if parsed[i][1] == parsed[j][1]:
                continue
            if j == i + 1 and not transitions[i]["firmware_identical"] and transitions[i]["from"] == entries[i]["label"]:
                continue
            a2 = dict(parsed[i][0]); a2["_data"] = parsed[i][1]
            b2 = dict(parsed[j][0]); b2["_data"] = parsed[j][1]
            d = diff_firmware(a2, b2)
            distinct_transitions.append({
                "from": entries[i]["label"], "to": entries[j]["label"],
                "firmware_identical": False, "size_delta_bytes": d["size_delta_bytes"],
                "word_equal_pct": d["word_diff_sequence_matcher"]["equal_pct_of_old"],
                "changed_main_blocks": [rb["name"] for rb in d["main_rewrite_block_stats"]],
                "changed_modules": [m["module"] for m in d["module_diff_summary"]["semantic_changes_outside_relocation"]],
            })
    # window summary: which adjacent transition carries the firmware revision
    rev_transitions = [t for t in transitions if not t["firmware_identical"]]
    return {
        "schema": SCHEMA_EVOLUTION, "tool_version": TOOL_VERSION,
        "manifest": manifest_path,
        "versions": entries,
        "distinct_firmware_images": len(groups),
        "identical_firmware_groups": [{"sha256": k, "labels": v, "size": next(x["size"] for x in entries if x["sha256"] == k)} for k, v in groups.items()],
        "transitions": transitions,
        "other_distinct_pairs": distinct_transitions,
        "firmware_change_window": {
            "transitions_with_firmware_change": [{"from": t["from"], "to": t["to"]} for t in rev_transitions],
            "transitions_with_identical_firmware": [{"from": t["from"], "to": t["to"]} for t in transitions if t["firmware_identical"]],
        },
    }


def render_evolution_md(ev):
    L = ["# DEVA firmware evolution (%d versions)" % len(ev["versions"])]
    L.append("")
    rows = []
    for e in ev["versions"]:
        rows.append([e["label"], e.get("build") or "-", e.get("host_kext_version") or "-",
                     e.get("firmware_version") or "-", e.get("firmware_date") or "-",
                     e.get("firmware_id") or "-", e["size"], e["sha256"][:16] + "…",
                     hex(e["module_table_offset"]), ",".join(g for g in e["identical_firmware_group"] if g != e["label"]) or "-"])
    L.append(fmt_table(["label", "build", "host kext", "DEVA version", "DEVA date", "fw id", "bytes", "sha256", "table off", "same fw as"], rows))
    L.append("")
    L.append("Distinct firmware images: **%d**" % ev["distinct_firmware_images"])
    L.append("")
    for g in ev["identical_firmware_groups"]:
        L.append(f"- `{g['sha256']}` ({g['size']} B): {', '.join(g['labels'])}")
    L.append("")
    L.append("## Adjacent transitions")
    L.append("")
    for t in ev["transitions"]:
        L.append(f"### {t['from']} → {t['to']}")
        L.append("")
        L.append(f"- firmware identical: **{t['firmware_identical']}**; size delta {t['size_delta_bytes']:+d} B; word delta {t['word_delta']:+d}")
        if t.get("host_kext_version_from") or t.get("host_kext_version_to"):
            L.append(f"- host kext: {t.get('host_kext_version_from')} → {t.get('host_kext_version_to')}")
        if t["firmware_identical"]:
            L.append("- " + t["note"])
        else:
            L.append(f"- word-level equal: {t['word_equal_pct']}%")
            L.append(f"- changed main blocks: {t['changed_main_blocks']}; changed modules (non-relocation): {t['changed_modules']}")
            L.append(f"- growth decomposition (words): `{t['growth_decomposition_words']}`")
            rows = []
            for z in t["main_zones"]:
                rows.append([z["name"], f"{hex(z['old_start'])}..{hex(z['old_end'])}", z["words"], z["changed_words"], str(z["changed_pct"]) + "%"])
            L.append("")
            L.append(fmt_table(["main zone", "old range", "words", "changed", "changed%"], rows))
            rows = []
            for rb in t["rewrite_blocks"]:
                rows.append([rb["name"], f"{rb['old_words']}→{rb['new_words']} ({rb['delta_words']:+d}w)", rb["common_distinct_u32"], rb["words_in_verbatim_runs_ge2"], rb["longest_verbatim_run_words"]])
            L.append("")
            L.append(fmt_table(["rewrite block", "words", "common distinct u32", "verbatim-run words", "longest run"], rows))
            L.append("")
            L.append(f"- module sub2 structural change classes: `{t['module_sub2_change_classes']}`")
            L.append(f"- module sub2 exceptions: `{t['module_sub2_exceptions']}`")
            L.append(f"- non-relocation module changes: `{t['module_semantic_changes']}`")
        L.append("")
    if ev.get("other_distinct_pairs"):
        L.append("## Other distinct-version pairs")
        L.append("")
        for t in ev["other_distinct_pairs"]:
            L.append(f"- {t['from']} ↔ {t['to']}: size delta {t['size_delta_bytes']:+d} B; word equal {t['word_equal_pct']}%; blocks {t['changed_main_blocks']}; modules {t['changed_modules']}")
        L.append("")
    w = ev["firmware_change_window"]
    L.append("## Firmware change window")
    L.append("")
    L.append(f"- transitions carrying a firmware change: `{w['transitions_with_firmware_change']}`")
    L.append(f"- transitions with byte-identical firmware: `{w['transitions_with_identical_firmware']}`")
    L.append("")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- export / hexdump
def region_bytes(data, args):
    table_off, recs = find_module_table(data)
    if args.range:
        a_s, b_s = args.range.split(":")
        a = int(a_s, 16) if a_s else 0
        b = int(b_s, 16) if b_s else len(data)
        if not (0 <= a <= b <= len(data)):
            raise ValueError("range out of bounds")
        return a, data[a:b], "range"
    if args.main:
        return 0, data[:recs[0][1]], "main"
    if args.module is not None:
        mi = args.module
        if not (0 <= mi < len(recs)):
            raise ValueError("module index out of range")
        r = recs[mi]
        sub = args.sub
        if sub is None:
            return r[1], data[r[1]:r[1] + r[4] + r[5] + r[6]], "module"
        if sub not in (0, 1, 2):
            raise ValueError("--sub must be 0,1,2")
        off = r[1] + (0 if sub == 0 else r[4] if sub == 1 else r[4] + r[5])
        size = r[4 + sub]
        return off, data[off:off + size], "module_sub%d" % sub
    raise ValueError("specify --main, --module M [--sub S], or --range A:B")


def annotated_hexdump(data, start, blob, table_off=None, recs=None, max_words=None):
    lines = [f"# base offset: {hex(start)}  size: {len(blob)}  sha256: {sha256_hex(blob)}"]
    # build annotation map offset->string for aligned words
    annotations = {}
    if recs is None:
        try:
            table_off, recs = find_module_table(data)
        except Exception:
            recs = None
    if recs is not None:
        for mi, r in enumerate(recs):
            st, s0, s1, s2 = r[1], r[4], r[5], r[6]
            # module table record
            if table_off + mi * 40 <= start < table_off + mi * 40 + 40:
                pass
        for mi, r in enumerate(recs):
            st, s0, s1, s2 = r[1], r[4], r[5], r[6]
            ann = {
                "module_start": f"mod{mi:02d} start",
                "sub1_start": f"mod{mi:02d} sub1 start (header/slots)",
                "sub2_start": f"mod{mi:02d} sub2 start",
            }
            annotations.setdefault(st, []).append(ann["module_start"])
            annotations.setdefault(st + s0, []).append(ann["sub1_start"])
            annotations.setdefault(st + s0 + s1, []).append(ann["sub2_start"])
        if recs[0][1] <= start < recs[0][1] + 0:  # no-op
            pass
    nbytes = len(blob) if max_words is None else min(len(blob), max_words * 4)
    for rel in range(0, nbytes, 4):
        off = start + rel
        w = struct.unpack_from("<I", blob, rel)[0] if rel + 4 <= len(blob) else None
        if off % 16 == 0:
            chunk = blob[rel:rel + 16]
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{off:06x}: {chunk.hex(' '):<47s}  {asc}")
        tags = list(annotations.get(off, []))
        if table_off is not None and table_off <= off < table_off + 600:
            i = (off - table_off) // 40
            field = ((off - table_off) % 40) // 4
            fname = ["field0", "start", "constA", "constB", "s0", "s1", "s2", "pad0", "pad1", "pad2"][field]
            tags.append(f"modtable[{i}].{fname}")
        if w is not None:
            if is_ptr_8090(w):
                t2 = (w - CODE_BASE) // 2
                u = (w - LOCAL_BASE) // 2 if w >= LOCAL_BASE and (w - LOCAL_BASE) % 2 == 0 else None
                s = f"PTR8090 main_byte={hex(t2)}" + (f" | local_u={hex(u)}" if u is not None else "")
                tags.append(s)
            elif is_ptr_8288(w):
                tags.append(f"PTR8288 byte_off={hex(w - DATA_BASE)}")
            elif is_slot_id(w):
                tags.append(f"SLOTID slot_off={hex((w & 0xffff) * 2) if (w & 0xffff) * 2 < 0x100000 else 'large'}")
            elif tag_kind(w) is not None and (w & 0xffffff) != 0:
                tags.append(f"TAG{w >> 28} value={hex(w & 0xffffff)} byte={hex(2 * (w & 0xffffff))}")
            if w == SLOT_SENTINEL:
                tags.append("SLOT_SENTINEL(0x9000c000)")
            if w == TRAILER_SENTINEL:
                tags.append("SUBTABLE_TRAILER(0xf0000000)")
        if tags:
            lines.append(f"    @{off:#07x} = {hx(w) if w is not None else '?':<12s} {'; '.join(tags)}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- CLI
def cmd_parse(args):
    data = open(args.firmware, "rb").read()
    meta = None
    if args.meta:
        meta = json.load(open(args.meta, "r", encoding="utf-8"))
    p = parse_firmware_bytes(data, label=args.label, meta=meta, path=args.firmware)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(p, f, indent=2, sort_keys=True)
            f.write("\n")
    if args.summary or not args.out:
        print(render_parse_text(p))
    return 0


def cmd_diff(args):
    da = open(args.old, "rb").read()
    db = open(args.new, "rb").read()
    pa = parse_firmware_bytes(da, label=args.label_a, path=args.old)
    pb = parse_firmware_bytes(db, label=args.label_b, path=args.new)
    pa["_data"], pb["_data"] = da, db
    d = diff_firmware(pa, pb, slow_byte_lcs=args.slow_byte_lcs)
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2, sort_keys=True)
            f.write("\n")
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as f:
            f.write(render_diff_md(d))
    if not args.out_json and not args.out_md:
        print(render_diff_md(d))
    return 0


def cmd_evolution(args):
    ev = evolution_report(args.manifest)
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(ev, f, indent=2, sort_keys=True)
            f.write("\n")
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as f:
            f.write(render_evolution_md(ev))
    if not args.out_json and not args.out_md:
        print(render_evolution_md(ev))
    return 0


def cmd_export(args):
    data = open(args.firmware, "rb").read()
    off, blob, kind = region_bytes(data, args)
    if args.out == "-":
        sys.stdout.buffer.write(blob)
        return 0
    with open(args.out, "wb") as f:
        f.write(blob)
    print(json.dumps({"firmware": args.firmware, "kind": kind, "offset": off, "size": len(blob),
                      "sha256": sha256_hex(blob), "out": args.out}, sort_keys=True))
    return 0


def cmd_hexdump(args):
    data = open(args.firmware, "rb").read()
    off, blob, kind = region_bytes(data, args)
    table_off, recs = find_module_table(data)
    txt = annotated_hexdump(data, off, blob, table_off=table_off, recs=recs, max_words=args.max_words)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(txt)
    else:
        sys.stdout.write(txt)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="devafw.py", description="Offline DEVA firmware parser/differ/evolution tool")
    p.add_argument("--version", action="version", version=TOOL_VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("parse", help="parse one DEVA firmware image")
    sp.add_argument("firmware")
    sp.add_argument("--label", default=None)
    sp.add_argument("--meta", default=None, help="optional extraction summary JSON for fw_id/meta enrichment")
    sp.add_argument("--out", default=None, help="write JSON to this path")
    sp.add_argument("--summary", action="store_true", help="print text summary in addition to JSON")
    sp.set_defaults(func=cmd_parse)

    sd = sub.add_parser("diff", help="diff two DEVA firmware images")
    sd.add_argument("old")
    sd.add_argument("new")
    sd.add_argument("--label-a", default="old")
    sd.add_argument("--label-b", default="new")
    sd.add_argument("--out-json", default=None)
    sd.add_argument("--out-md", default=None)
    sd.add_argument("--slow-byte-lcs", action="store_true", help="also compute exact byte-level SequenceMatcher stats (~50 s for 97 KB images)")
    sd.set_defaults(func=cmd_diff)

    se = sub.add_parser("evolution", help="multi-version lineage from a manifest JSON")
    se.add_argument("manifest")
    se.add_argument("--out-json", default=None)
    se.add_argument("--out-md", default=None)
    se.set_defaults(func=cmd_evolution)

    sx = sub.add_parser("export", help="export main / module / sub-block / byte range")
    sx.add_argument("firmware")
    sx.add_argument("--out", required=True)
    sx.add_argument("--main", action="store_true")
    sx.add_argument("--module", type=int, default=None)
    sx.add_argument("--sub", type=int, default=None)
    sx.add_argument("--range", default=None, metavar="START:END")
    sx.set_defaults(func=cmd_export)

    sh = sub.add_parser("hexdump", help="annotated hexdump")
    sh.add_argument("firmware")
    sh.add_argument("--main", action="store_true")
    sh.add_argument("--module", type=int, default=None)
    sh.add_argument("--sub", type=int, default=None)
    sh.add_argument("--range", default=None, metavar="START:END")
    sh.add_argument("--max-words", type=int, default=None)
    sh.add_argument("--out", default=None)
    sh.set_defaults(func=cmd_hexdump)
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as e:
        sys.stderr.write("devafw: error: %s\n" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
