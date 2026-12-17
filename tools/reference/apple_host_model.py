#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AppleD5500 host-side offline model for iOS 10.3.3 (14G60) and iOS 11.4.1 (15G77).

Read-only parser / validator for P1.1 evidence:
  * rebuild AppleD5500.kext Mach-O segment map (VA -> file offset)
  * IOExternalMethodDispatch tables (9 selectors, both versions)
  * 40-byte DEVA firmware descriptor templates + embedded firmware SHA-256
  * CHEVCDecoder vtable (iOS 11), VASetParams jump table, VADecodeFrame NAL-type
    jump table, runCommand command switch
  * CHEVCDecoder object layout arithmetic (verified inline regions + field table)

No device access, no IOKit calls, no system modification. Python 3 stdlib only.
Run with:  python3 -I apple_host_model.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import os
import json
import struct
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional

P11_DEFAULT = os.environ.get("A10X_P11_ROOT", "p11_evidence")
KEXT_REL = {
    "ios10": "evidence/bin/ios10/AppleD5500.kext",
    "ios11": "evidence/bin/ios11/AppleD5500.kext",
}
KEXT_SHA256 = {
    "ios10": "29706061c69ed7eabf900c1467a8da8312298e8151fe921757d778f63cd13fa1",
    "ios11": "e014caad66a091d879894c56fcdb1addfa4c36d410c29ab896f4c2fbd83a85ae",
}
FW_REL = {
    "ios10": "evidence/firmware/bin/ios10_DEVA_REL_812.0_10_Deva.bin",
    "ios11": "evidence/firmware/bin/ios11_DEVA_REL_812.0_14_Deva.bin",
}
FW_SHA256 = {
    "ios10": "2a04939f86f2330199885c4e00b14115c5afb18e2039f3003bfae22c9dbe7808",
    "ios11": "bf5167652e81540471aaca141943fd33d71c3990c137f145471305f5f5ade83b",
}

# ---------------------------------------------------------------------------
# Golden data transcribed from P1.1 verified disassembly / evidence.
# --check re-derives every table from raw kext bytes.
# ---------------------------------------------------------------------------
DISPATCH_TABLE_VA = {"ios10": 0xFFFFFFF006EF4508, "ios11": 0xFFFFFFF006F1C260}
DISPATCH_ENTRY_SIZE = 24
DISPATCH_EXPECTED = {
    "ios10": [
        (0, 0x100, 0x40, 0xFFFFFFF006788370),
        (1, 0x4, 0x84, 0xFFFFFFF00678837C),
        (2, 0x850, 0x410, 0xFFFFFFF006788384),
        (3, 0x8, 0x4, 0xFFFFFFF006788390),
        (4, 0x4, 0x4, 0xFFFFFFF006788398),
        (5, 0x4, 0x4, 0xFFFFFFF0067883A0),
        (6, 0x18, 0x4, 0xFFFFFFF0067883D8),
        (7, 0x4, 0x4, 0xFFFFFFF0067883E0),
        (8, 0x10, 0x4, 0xFFFFFFF006788418),
    ],
    "ios11": [
        (0, 0x100, 0x48, 0xFFFFFFF0067985CC),
        (1, 0x4, 0x84, 0xFFFFFFF0067985D8),
        (2, 0x850, 0x410, 0xFFFFFFF0067985E0),
        (3, 0x8, 0x4, 0xFFFFFFF0067985EC),
        (4, 0x4, 0x4, 0xFFFFFFF0067985F4),
        (5, 0x4, 0x4, 0xFFFFFFF0067985FC),
        (6, 0x18, 0x4, 0xFFFFFFF006798614),
        (7, 0x4, 0x4, 0xFFFFFFF00679861C),
        (8, 0x10, 0x4, 0xFFFFFFF006798654),
    ],
}
DISPATCH_LABELS = {
    0: "CreateDecoder", 1: "DestroyDecoder", 2: "DecodeFrameFig",
    3: "MapPixelBuffer", 4: "UnmapPixelBuffer", 5: "unnamed_runCommand(inferred)",
    6: "SetCryptSession", 7: "unnamed_deviceType(inferred)", 8: "SetCallback",
}

FW_DESCRIPTOR_VA = {"ios10": 0xFFFFFFF006EF45E0, "ios11": 0xFFFFFFF006F1C3C0}
FW_DESCRIPTOR_EXPECTED = {
    "ios10": {
        "version": "REL_812.0_10_Deva",
        "date": "23/03/2016-11:37:56.26",
        "min_mtx_mem": 0xA020,
        "fw_size": 0x17D14,
        "fw_ptr": 0xFFFFFFF005ECAC80,
        "flags": 0x04000000,
        "fw_id": 0x111B4F77,
    },
    "ios11": {
        "version": "REL_812.0_14_Deva",
        "date": "08/11/2016-17:08:44.79",
        "min_mtx_mem": 0xA1A0,
        "fw_size": 0x17E98,
        "fw_ptr": 0xFFFFFFF005CE4828,
        "flags": 0x04000000,
        "fw_id": 0x9C92D132,
    },
}

CHEVC_VTABLE_VA = 0xFFFFFFF006F1C348
CHEVC_VTABLE_EXPECTED = [
    (0x00, 0xFFFFFFF00679B50C, "deleting destructor / free surfaces"),
    (0x08, 0xFFFFFFF00679B68C, "deleting destructor wrapper"),
    (0x10, 0xFFFFFFF00679B6C8, "VAStartDecode (NAL prefix + PS dispatch)"),
    (0x18, 0xFFFFFFF00679C138, "VADecodeFrame"),
    (0x20, 0xFFFFFFF00679BF78, "drain/wait loop (fn202)"),
    (0x28, 0xFFFFFFF00679D988, "nop stub (8 B)"),
    (0x30, 0xFFFFFFF00679D990, "VAReleaseOutputSurface"),
    (0x38, 0xFFFFFFF00679DA68, "VAMapPixelBuffer"),
    (0x40, 0xFFFFFFF00679DB30, "unmap/release surface slot"),
    (0x48, 0xFFFFFFF00679DA2C, "enqueue output surface index"),
    (0x50, 0xFFFFFFF00679DBB0, "VAGetParams"),
    (0x58, 0xFFFFFFF00679DD4C, "VASetParams"),
    (0x60, 0xFFFFFFF00679DF08, "init check (16 B, returns 1)"),
    (0x68, 0xFFFFFFF00679E7A4, "VAGetIOSurfaceIDForBufferIndex"),
]

VASETPARAMS_JT_VA = 0xFFFFFFF00679DED0  # 14 signed s32 offsets for tags 5..18
VASETPARAMS_TAG_TARGETS = {
    5: (0xFFFFFFF00679DD78, "byte[x2] -> this+0x137260"),
    6: (0xFFFFFFF00679DD88, "unsupported (returns 0x134)"),
    7: (0xFFFFFFF00679DD9C, "dword pair [x2] <<4 -> this+0x137258"),
    8: (0xFFFFFFF00679DD88, "unsupported"),
    9: (0xFFFFFFF00679DD88, "unsupported"),
    10: (0xFFFFFFF00679DDB8, "8 B [x2+4] -> this+0x137258; dword[x2] -> this+0x137264"),
    11: (0xFFFFFFF00679DDD8, "flag=1 at this+0x1372f5; ptr -> this+0x1372f8"),
    12: (0xFFFFFFF00679DD88, "unsupported"),
    13: (0xFFFFFFF00679DDFC, "dword[x2] -> this+0x137300"),
    14: (0xFFFFFFF00679DE0C, "if this+0x137260==0: byte[x2] -> this+0x13726c"),
    15: (0xFFFFFFF00679DE2C, "dword[x2] -> this+0x137224"),
    16: (0xFFFFFFF00679DE44, "byte[x2] -> this+0x137304; qword[x2+4] -> this+0x137308"),
    17: (0xFFFFFFF00679DE6C, "copy 0x30 B x2 -> this+0x137228 (NULL => memset 0)"),
    18: (0xFFFFFFF00679DE9C, "byte[x2] -> this+0x137310"),
}

VADECODE_NAL_JT_VA = 0xFFFFFFF00679C9B4  # 41 entries for nal_unit_type 0..0x28
VADECODE_NAL_TARGETS = {
    0x00: (0xFFFFFFF00679C33C, "slice NAL (0..9)"),
    0x20: (0xFFFFFFF00679C544, "VPS -> parseVPS(rbsp, this+0x30)"),
    0x21: (0xFFFFFFF00679C558, "SPS -> parseSPS(rbsp, this+0x2a8)"),
    0x22: (0xFFFFFFF00679C5C0, "PPS -> parsePPS(rbsp, this+0x48c28)"),
    0x24: (0xFFFFFFF00679C5FC, "EOS (36) -> sets this+0x136290 = 1"),
    0x28: (0xFFFFFFF00679C60C, "SUFFIX_SEI (40) -> if this+0x137310: 0x45c0 tbl + VASetParams(17)"),
}

RUNCOMMAND_JT_VA = 0xFFFFFFF00679325C  # 13 entries for command IDs 1..13
RUNCOMMAND_EXPECTED = {
    3: 0xFFFFFFF006793150,   # submitCommandInternal(driver, state, ...)
    8: 0xFFFFFFF0067931AC,   # deallocateKernelMemory-like
    10: 0xFFFFFFF0067931E8,  # context restore / reinit helper
    12: 0xFFFFFFF006793210,  # enqueue decode job -> func#43 (0x67946cc)
}

# ---------------------------------------------------------------------------
# Verified CHEVCDecoder inline layout (iOS 11.4.1, object size 0x137318)
# ---------------------------------------------------------------------------
CHEVC_OBJECT_SIZE = 0x137318
CHEVCDECODER_REGIONS = [
    # name, offset, count, stride, note, source instruction address
    ("VPS", 0x30, 1, 0x278,
     "single VPS buffer, parseVPS memset 0x278", 0xFFFFFFF0067AB394),
    ("SPS_SLOTS", 0x2A8, 16, 0x4898,
     "parseSPS: sps_seq_parameter_set_id<16, memset 0x4898 per slot", 0xFFFFFFF0067ACAA8),
    ("PPS_SLOTS", 0x48C28, 64, 0x25C8,
     "parsePPS: pps_pic_parameter_set_id<64, memset 0x25c8 per slot", 0xFFFFFFF0067AFAF0),
    ("ACTIVE_PS_META", 0xDFE28, 1, 0x20,
     "active SPS id (+0xdfe28), active PPS id (+0xdfe2c), 0x18 B padding to slice array",
     0xFFFFFFF00679CC5C),
    ("SLICE_HEADERS", 0xDFE48, 240, 0x5C0,
     "VADecodeFrame: slice idx<0xef, memset 0x59c, stride 0x5c0", 0xFFFFFFF00679C354),
]
# Field table: name -> (offset, size, source_insn_va, note)
CHEVC_FIELDS = {
    "active_sps_id": (0xDFE28, 4, 0xFFFFFFF00679CC60, "VAGetParams tag4 checks <0"),
    "active_pps_id": (0xDFE2C, 4, 0xFFFFFFF00679CBE4, "copied from slice->pps_id"),
    "cb_pool0_base_ptr": (0x136248, 8, 0xFFFFFFF0067B72F4, "pool type 0 (8 x 0x90 descriptors)"),
    "cb_ctx_array_ptr": (0x136258, 8, 0xFFFFFFF0067B7BBC, "8 x 0xb00 command contexts"),
    "cb_ctx_ptr": (0x136260, 8, 0xFFFFFFF00679CAB8, "current command context"),
    "cb_pool0_index": (0x136278, 4, 0xFFFFFFF0067B7300, "rotates mod 8"),
    "cb_ctx_index": (0x13627C, 4, 0xFFFFFFF0067B7BC8, "rotates mod 8"),
    "nal_length_size": (0x13629C, 4, 0xFFFFFFF00679C1BC, "1/2/4-byte NAL length prefix"),
    "rbsp_obj_ptr": (0x1362A0, 8, 0xFFFFFFF00679B1A0, "0xa0 B RBSP reader object"),
    "nal_type_is_idr": (0x1364AB, 1, 0xFFFFFFF00679C350, "NAL 19/20"),
    "nal_type_is_irap": (0x1364AC, 1, 0xFFFFFFF0067BD904, "NAL 16..23"),
    "nal_type_is_bla": (0x1364AD, 1, 0xFFFFFFF0067BD918, "NAL 16..18"),
    "nal_type_is_cra": (0x1364AE, 1, 0xFFFFFFF0067BD92C, "NAL 21"),
    "nal_type_is_rasl": (0x1364B4, 1, 0xFFFFFFF0067BD944, "NAL 8/9"),
    "nal_type_is_radl": (0x1364B5, 1, 0xFFFFFFF0067BD95C, "NAL 6/7"),
    "surface_table_ptr": (0x1364C8, 8, 0xFFFFFFF00679B278, "base of 0x408 B = 129 pointers"),
    "out_desc_ptr": (0x1364D0, 8, 0xFFFFFFF00679CE54, "current output descriptor"),
    "out_meminfo_ptr": (0x1364D8, 8, 0xFFFFFFF00679CE7C, "sMemInfo / picture memory object"),
    "out_surface_q_table": (0x136D58, 256, 0xFFFFFFF00679CDE4, "64 u32 output-surface queue values"),
    "out_surface_aux_table": (0x136E58, 256, 0xFFFFFFF00679CDF4, "64 u32 per-slot aux values"),
    "dummy_frame_flag": (0x136F7C, 1, 0xFFFFFFF00679B308, "if set: DecodeDummyFrame before slices"),
    "vs_dw15": (0x137224, 4, 0xFFFFFFF00679DE34, "VASetParams tag15"),
    "sei_param_3x16": (0x137228, 0x30, 0xFFFFFFF00679DE80, "VASetParams tag17 copy target"),
    "seq_wh_shifted": (0x137258, 8, 0xFFFFFFF00679DDA8, "VASetParams tag7/10; copied to out_desc+0x84"),
    "vs_flag5": (0x137260, 1, 0xFFFFFFF00679DEAC, "VASetParams tag5"),
    "vs_scratch": (0x137264, 4, 0xFFFFFFF00679DE3C, "VASetParams tag10 low dword"),
    "vs_byte14": (0x13726C, 1, 0xFFFFFFF00679DE24, "VASetParams tag14"),
    "provider_res": (0x137270, 8, 0xFFFFFFF0067991C0, "provider resolution written in CreateDecoder"),
    "svec_self_ptr": (0x137278, 8, 0xFFFFFFF00679B178, "embedded svec/queue self pointer"),
    "job_ptr": (0x137298, 8, 0xFFFFFFF00679D664, "0x168 B base-class job object"),
    "last_job_ptr": (0x1372A0, 8, 0xFFFFFFF00679C024, "pending completion job pointer"),
    "num_surfaces": (0x1372A8, 4, 0xFFFFFFF00679D738, "muiNumSurfaces (<= 22)"),
    "surface_cursor": (0x1372AC, 4, 0xFFFFFFF00679D728, "HoldSurface round-robin cursor"),
    "surface_used_bitmap": (0x1372B5, 64, 0xFFFFFFF00679B248, "64-byte used bitmap, memset 0x40"),
    "vs_scratch11_flag": (0x1372F5, 1, 0xFFFFFFF00679DDE8, "VASetParams tag11 flag"),
    "vs_scratch11_ptr": (0x1372F8, 8, 0xFFFFFFF00679DDF4, "VASetParams tag11 pointer"),
    "vs_scratch13": (0x137300, 4, 0xFFFFFFF00679DE3C, "VASetParams tag13"),
    "base_tlv_flag": (0x137304, 1, 0xFFFFFFF00679CF44, "VASetParams tag16; tile offset check enable"),
    "base_tlv_ptr": (0x137308, 8, 0xFFFFFFF00679CF94, "VASetParams tag16"),
    "suffix_sei_enable": (0x137310, 1, 0xFFFFFFF00679C60C, "VASetParams tag18; gates NAL 40 parsing"),
}
JOB_SURFACE_IDX_OFFSET = 0xE0  # inside job object at this+0x137298 (DecodePicture 0x679cdd0)


@dataclass
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    initprot: int
    maxprot: int


class MachOImage:
    """Minimal 64-bit little-endian Mach-O reader with VA -> file offset mapping."""

    def __init__(self, path: str):
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.path = path
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        magic, _cputype, _sub, filetype, ncmds, _sizeofcmds, _flags, _ = struct.unpack_from(
            "<IiiIIIII", self.data, 0
        )
        if magic != 0xFEEDFACF:
            raise ValueError("not a 64-bit Mach-O: %s" % path)
        self.filetype = filetype
        self.segments: List[Segment] = []
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.data, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                name = self.data[off + 8: off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", self.data, off + 24)
                maxprot, initprot = struct.unpack_from("<ii", self.data, off + 56)
                self.segments.append(
                    Segment(name, vmaddr, vmsize, fileoff, filesize, initprot, maxprot)
                )
            off += cmdsize

    def read_va(self, va: int, size: int) -> bytes:
        for seg in self.segments:
            if seg.filesize and seg.vmaddr <= va and va + size <= seg.vmaddr + seg.filesize:
                start = seg.fileoff + (va - seg.vmaddr)
                return self.data[start:start + size]
        raise KeyError("VA not mapped in file: 0x%x (%d B)" % (va, size))

    def read_cstring_va(self, va: int, limit: int = 256) -> str:
        raw = self.read_va(va, limit)
        return raw.split(b"\0", 1)[0].decode("ascii", "replace")


def parse_dispatch_table(img: MachOImage, base_va: int, count: int = 9) -> List[dict]:
    out = []
    for sel in range(count):
        raw = img.read_va(base_va + sel * DISPATCH_ENTRY_SIZE, DISPATCH_ENTRY_SIZE)
        fn, in_cnt, in_sz, out_cnt, out_sz = struct.unpack("<QIIII", raw)
        out.append(
            {
                "selector": sel,
                "entry_va": base_va + sel * DISPATCH_ENTRY_SIZE,
                "function_ptr": fn,
                "input_count": in_cnt,
                "input_size": in_sz,
                "output_count": out_cnt,
                "output_size": out_sz,
                "label": DISPATCH_LABELS.get(sel, ""),
            }
        )
    return out


def parse_fw_descriptor(img: MachOImage, template_va: int) -> dict:
    raw = img.read_va(template_va, 40)
    version_ptr, date_ptr, min_mtx_mem, fw_size, fw_ptr, flags, fw_id = struct.unpack(
        "<QQIIQII", raw
    )
    return {
        "template_va": template_va,
        "raw_hex": raw.hex(),
        "version_ptr": version_ptr,
        "date_ptr": date_ptr,
        "version": img.read_cstring_va(version_ptr),
        "date": img.read_cstring_va(date_ptr),
        "min_mtx_mem": min_mtx_mem,
        "fw_size": fw_size,
        "fw_ptr": fw_ptr,
        "flags": flags,
        "fw_id": fw_id,
    }


def parse_vtable(img: MachOImage, va: int, slots: int = 14) -> List[dict]:
    out = []
    for i in range(slots):
        ptr = struct.unpack("<Q", img.read_va(va + i * 8, 8))[0]
        out.append({"slot": i * 8, "address": va + i * 8, "target": ptr})
    return out


def parse_jump_table(img: MachOImage, base_va: int, count: int) -> Dict[int, int]:
    raw = img.read_va(base_va, count * 4)
    offs = struct.unpack("<%di" % count, raw)
    return {i: (base_va + off) & 0xFFFFFFFFFFFFFFFF for i, off in enumerate(offs)}


def analyze_layout() -> dict:
    """Arithmetic closure and field-bound checks for CHEVCDecoder (iOS 11.4.1)."""
    regions = []
    problems: List[str] = []
    prev_end = None
    for name, off, count, stride, note, src in CHEVCDECODER_REGIONS:
        size = count * stride
        regions.append(
            {
                "name": name, "offset": off, "count": count, "stride": stride,
                "end": off + size, "note": note, "source_insn": "0x%x" % src,
            }
        )
        if prev_end is not None and off != prev_end:
            problems.append("gap/overlap before %s: expected 0x%x got 0x%x" % (name, prev_end, off))
        prev_end = off + size
    cb_pool0_ptr_off = CHEVC_FIELDS["cb_pool0_base_ptr"][0]
    closure_ok = regions[-1]["end"] == cb_pool0_ptr_off
    if not closure_ok:
        problems.append(
            "region closure mismatch: slice end 0x%x != cb_pool0 ptr offset 0x%x"
            % (regions[-1]["end"], cb_pool0_ptr_off)
        )
    fields = []
    for name, (off, size, src, note) in sorted(CHEVC_FIELDS.items(), key=lambda kv: kv[1][0]):
        within = 0 <= off and off + size <= CHEVC_OBJECT_SIZE
        fields.append(
            {
                "name": name, "offset": off, "size": size, "end": off + size,
                "within_object": within, "source_insn": "0x%x" % src, "note": note,
            }
        )
        if not within:
            problems.append("field %s out of object bounds" % name)
    overlaps = []
    for f in fields:
        for r in regions:
            if f["offset"] < r["end"] and r["offset"] < f["end"]:
                # explicit sub-fields declared inside ACTIVE_PS_META are expected
                if r["name"] == "ACTIVE_PS_META" and f["name"] in ("active_sps_id", "active_pps_id"):
                    continue
                overlaps.append((f["name"], r["name"]))
    if overlaps:
        problems.append("field/region overlaps: %r" % (overlaps,))
    return {
        "object_size": CHEVC_OBJECT_SIZE,
        "regions": regions,
        "region_closure_exact": closure_ok,
        "fields": fields,
        "job_surface_idx_offset": JOB_SURFACE_IDX_OFFSET,
        "problems": problems,
    }


def run_checks(p11: str) -> dict:
    result = {"p11_root": p11, "checks": [], "failures": []}

    def check(name: str, cond: bool, detail: str = "") -> None:
        result["checks"].append({"name": name, "pass": bool(cond), "detail": detail})
        if not cond:
            result["failures"].append(name + (": " + detail if detail else ""))

    images = {}
    for ver in ("ios10", "ios11"):
        img = MachOImage("%s/%s" % (p11, KEXT_REL[ver]))
        images[ver] = img
        check("kext_sha256_%s" % ver, img.sha256 == KEXT_SHA256[ver], img.sha256)

    dispatch = {}
    for ver in ("ios10", "ios11"):
        tbl = parse_dispatch_table(images[ver], DISPATCH_TABLE_VA[ver])
        dispatch[ver] = tbl
        exp = DISPATCH_EXPECTED[ver]
        ok = all(
            (e[0] == t["selector"] and e[1] == t["input_size"] and e[2] == t["output_size"]
             and e[3] == t["function_ptr"] and t["input_count"] == 0 and t["output_count"] == 0)
            for e, t in zip(exp, tbl)
        )
        check("dispatch_table_%s" % ver, ok, "9 entries, scalar counts 0")
    result["dispatch_tables"] = dispatch

    fw_desc = {}
    for ver in ("ios10", "ios11"):
        desc = parse_fw_descriptor(images[ver], FW_DESCRIPTOR_VA[ver])
        exp = FW_DESCRIPTOR_EXPECTED[ver]
        ok = all(desc[k] == v for k, v in exp.items())
        check("fw_descriptor_fields_%s" % ver, ok,
              json.dumps({k: desc[k] for k in exp}, ensure_ascii=False))
        fw_bytes = images[ver].read_va(desc["fw_ptr"], desc["fw_size"])
        fw_sha = hashlib.sha256(fw_bytes).hexdigest()
        check("embedded_fw_sha256_%s" % ver, fw_sha == FW_SHA256[ver], fw_sha)
        with open("%s/%s" % (p11, FW_REL[ver]), "rb") as fh:
            disk = fh.read()
        check("disk_fw_matches_embedded_%s" % ver,
              disk == fw_bytes and len(disk) == desc["fw_size"], "%d B" % len(disk))
        desc["embedded_sha256"] = fw_sha
        fw_desc[ver] = desc
    result["firmware_descriptors"] = fw_desc

    vt = parse_vtable(images["ios11"], CHEVC_VTABLE_VA, slots=15)
    vt_ok = all(row["slot"] == slot and row["target"] == addr
                for (slot, addr, _n), row in zip(CHEVC_VTABLE_EXPECTED, vt))
    term_zero = vt[len(CHEVC_VTABLE_EXPECTED)]["target"] == 0
    check("chevc_vtable_ios11", vt_ok and term_zero,
          "13 slots + null terminator @0x%x" % (CHEVC_VTABLE_VA + 13 * 8))
    result["chevc_vtable"] = vt[:15]

    jt = parse_jump_table(images["ios11"], VASETPARAMS_JT_VA, 14)
    vas_ok = all(jt[tag - 5] == tgt for tag, (tgt, _d) in VASETPARAMS_TAG_TARGETS.items())
    check("vasetparams_jump_table", vas_ok, "tags 5..18")
    result["vasetparams_targets"] = {str(k + 5): "0x%x" % v for k, v in sorted(jt.items())}

    nal_jt = parse_jump_table(images["ios11"], VADECODE_NAL_JT_VA, 41)
    nal_ok = all(nal_jt[t] == tgt for t, (tgt, _d) in VADECODE_NAL_TARGETS.items())
    check("vadecodeframe_nal_jump_table", nal_ok, "NAL types 0/32/33/34/36/40")
    result["nal_type_table"] = {str(k): "0x%x" % v for k, v in sorted(nal_jt.items())}

    rc_jt = parse_jump_table(images["ios11"], RUNCOMMAND_JT_VA, 13)
    rc_ok = all(rc_jt[cmd - 1] == tgt for cmd, tgt in RUNCOMMAND_EXPECTED.items())
    check("runcommand_switch", rc_ok, "cmd 3/8/10/12")
    result["runcommand_switch"] = {str(k + 1): "0x%x" % v for k, v in sorted(rc_jt.items())}

    layout = analyze_layout()
    result["layout"] = layout
    check("layout_region_closure", layout["region_closure_exact"],
          "0x30..0x136248 contiguous; slice end == cb_pool0 ptr offset")
    check("layout_no_problems", not layout["problems"], "; ".join(layout["problems"]))

    result["ok"] = not result["failures"]
    return result


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--p11-root", default=P11_DEFAULT)
    ap.add_argument("--check", action="store_true", help="verify kext-derived assertions")
    ap.add_argument("--layout", action="store_true", help="print CHEVCDecoder layout model")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv)

    if args.layout and not args.check:
        layout = analyze_layout()
        print(json.dumps(layout, ensure_ascii=False, indent=2))
        return 0 if not layout["problems"] else 1

    res = run_checks(args.p11_root)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print("AppleD5500 host model check — P1.1 root: %s" % args.p11_root)
        for c in res["checks"]:
            print("  [%s] %s%s" % ("PASS" if c["pass"] else "FAIL", c["name"],
                                   (" — " + c["detail"]) if c["detail"] else ""))
        print("layout: contiguous closure 0x30..0x%x == cb_pool0_base_ptr; %d fields in-bounds"
              % (res["layout"]["regions"][-1]["end"], len(res["layout"]["fields"])))
        print("RESULT: %s (%d checks, %d failures)" %
              ("PASS" if res["ok"] else "FAIL", len(res["checks"]), len(res["failures"])))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
