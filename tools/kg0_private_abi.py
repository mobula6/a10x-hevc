#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deeper reproducible static ABI probe for 14G60 IOSurface and provider vtables.

This module consumes synthetic Mach-O images and disassembly already produced by
tools/audit_14g60_kernelcache.py (under /tmp only). It maps vtable slots to target
functions, matches IOSurface property-parser stores to object/plane field offsets,
and records instruction-level anchors for the private surface lock/unlock/lookup
and provider clock/power-gate wrapper paths.

It is a static 14G60 (iOS 10.3.3) analysis only. No device, firmware loading,
runtime execution, driver build, network, or audio is involved. ABI closure here
means the observed call shapes are anchored in local bytes; it does not replace
KG1/KG2 runtime validation on an independent approved device.
"""
import re
import struct
from pathlib import Path

IOSURFACE_VPTR = 0xfffffff006ec0548
IOSURFACE_ROOT_VPTR = 0xfffffff006ec0f38
IOSURFACE_ROOT_CLASS_ANCHOR = 0xfffffff006556a5c

# AppleD5500 135.4.0 surface vtable slots used by the observed call sequence.
IOSURFACE_SLOTS = [
    (0xc8, 0xfffffff006552cec, "getMemoryDescriptor", None, None,
     "virtual IOMemoryDescriptor *IOSurface::getMemoryDescriptor(IOService *)"),
    (0xd0, 0xfffffff006552dc8, "plane_base/global_offset", 0x8, 0xa0,
     "returns plane+0x8 (IOSurfacePlaneBase) or this+0xa0 (IOSurfaceOffset)"),
    (0xd8, 0xfffffff006552e00, "plane_offset/global_offset", 0xc, 0xa0,
     "returns plane+0xc (IOSurfacePlaneOffset) or this+0xa0 (IOSurfaceOffset)"),
    (0xe0, 0xfffffff006552f50, "plane_bytes_per_row/global_bytes_per_row", 0x10, 0x98,
     "returns plane+0x10 (IOSurfacePlaneBytesPerRow) or this+0x98 (IOSurfaceBytesPerRow)"),
    (0xe8, 0xfffffff006552f88, "plane_bytes_per_element/global_bytes_per_element", 0x18, 0x9c,
     "returns u16 plane+0x18 or u16 this+0x9c"),
    (0xf0, 0xfffffff006552ee0, "plane_element_width/global_element_width", 0x1a, 0x9e,
     "returns u8 plane+0x1a or u8 this+0x9e"),
    (0xf8, 0xfffffff006552f18, "plane_element_height/global_element_height", 0x1b, 0x9f,
     "returns u8 plane+0x1b or u8 this+0x9f"),
    (0x100, 0xfffffff006552e70, "plane_width/global_width", 0x0, 0x90,
     "returns plane+0x0 (IOSurfacePlaneWidth) or this+0x90 (IOSurfaceWidth)"),
    (0x108, 0xfffffff006552ea8, "plane_height/global_height", 0x4, 0x94,
     "returns plane+0x4 (IOSurfacePlaneHeight) or this+0x94 (IOSurfaceHeight)"),
    (0x110, 0xfffffff006552e38, "plane_size/global_alloc_size", 0x14, 0xac,
     "returns plane+0x14 (IOSurfacePlaneSize) or this+0xac (allocation size)"),
    (0x220, 0xfffffff006553a1c, "deviceLockSurface", None, None,
     "call shape (surface, w1=0) -> w0; logs deviceLockSurface error string at 0x5ec5695 if non-zero"),
    (0x228, 0xfffffff006553a80, "deviceUnlockSurface", None, None,
     "call shape (surface, w1=0) -> w0; logs deviceUnlockSurface error string at 0x5ec57a6 if non-zero"),
]

# Property parser anchors (instruction address -> expected prefix / field meaning).
IOSURFACE_FIELD_ANCHORS = [
    (0xfffffff006550f8c, "IOSurfaceWidth", "this+0x90 (32-bit global width)"),
    (0xfffffff006550fc0, "IOSurfaceHeight", "this+0x94 (32-bit global height)"),
    (0xfffffff006550ff4, "IOSurfaceElementWidth", "this+0x9e (u8 element width)"),
    (0xfffffff006551028, "IOSurfaceElementHeight", "this+0x9f (u8 element height)"),
    (0xfffffff0065510e0, "IOSurfaceBytesPerRow", "this+0x98 (32-bit bytes per row)"),
    (0xfffffff006551248, "IOSurfaceOffset", "this+0xa0 (32-bit offset)"),
    (0xfffffff00655127c, "IOSurfaceAllocSize", "this+0xac (32-bit alloc/required size)"),
    (0xfffffff006550df0, "IOSurfaceBitsPerBlock", "this+0x9c (u16 bytesPerElement from bits/8)"),
    (0xfffffff006550e28, "IOSurfaceBytesPerElement", "this+0x9c (u16 bytesPerElement)"),
    (0xfffffff006550fb4, None, "store w0 -> this+0x90"),
    (0xfffffff006550fe8, None, "store w0 -> this+0x94"),
    (0xfffffff00655101c, None, "store b0 -> this+0x9e"),
    (0xfffffff006551050, None, "store b0 -> this+0x9f"),
    (0xfffffff006551108, None, "store w0 -> this+0x98 (bytesPerRow)"),
    (0xfffffff00655120c, None, "store w0 -> this+0x98 (computed bytesPerRow)"),
    (0xfffffff006551270, None, "store w0 -> this+0xa0 (offset)"),
    (0xfffffff00655131c, None, "store w0 -> this+0xac (alloc size)"),
    (0xfffffff00655088c, "IOSurfacePlaneWidth", "plane property key; store to plane+0x0 at 0x65508bc"),
    (0xfffffff0065508cc, "IOSurfacePlaneHeight", "plane property key; store to plane+0x4 at 0x65508f8"),
    (0xfffffff006550908, "IOSurfacePlaneBytesPerElement", "plane property key; store u16 to plane+0x18 at 0x655096c"),
    (0xfffffff006550984, "IOSurfacePlaneElementWidth", "plane property key; store u8 to plane+0x1a at 0x65509b0"),
    (0xfffffff0065509dc, "IOSurfacePlaneElementHeight", "plane property key; store u8 to plane+0x1b at 0x6550a08"),
    (0xfffffff006550a58, "IOSurfacePlaneBytesPerRow", "plane property key; store to plane+0x10 at 0x6550a84"),
    (0xfffffff006550af4, "IOSurfacePlaneSize", "plane property key; store to plane+0x14 at 0x6550b40"),
    (0xfffffff006550b54, "IOSurfacePlaneOffset", "plane property key; store to plane+0xc at 0x6550b80"),
    (0xfffffff006550be8, "IOSurfacePlaneBase", "plane property key; store to plane+0x8 at 0x6550c28"),
    (0xfffffff0065508bc, None, "store w0 -> plane+0x0 (width)"),
    (0xfffffff0065508f8, None, "store w0 -> plane+0x4 (height)"),
    (0xfffffff00655096c, None, "store h0 -> plane+0x18 (bytesPerElement)"),
    (0xfffffff0065509b0, None, "store b0 -> plane+0x1a (elementWidth)"),
    (0xfffffff006550a08, None, "store b0 -> plane+0x1b (elementHeight)"),
    (0xfffffff006550a84, None, "store w0 -> plane+0x10 (bytesPerRow)"),
    (0xfffffff006550b40, None, "store w0 -> plane+0x14 (planeSize)"),
    (0xfffffff006550b80, None, "store w0 -> plane+0xc (planeOffset)"),
    (0xfffffff006550c28, None, "store w8 -> plane+0x8 (planeBase)"),
]

# AppleARMIODevice provider wrappers embedded in AppleARMPlatform image (observed vptr 0x6e1cf38).
PROVIDER_VPTR = 0xfffffff006e1cf38
PROVIDER_SLOTS = [
    (0x540, 0xfffffff0062d9218, "wrapper: clockIds[count=this+0x90, ptr=this+0x98][w1] -> parent [this+0x88] vtable +0x538"),
    (0x548, 0xfffffff0062d9248, "wrapper: clockIds[...] -> parent vtable +0x540"),
    (0x550, 0xfffffff0062d9278, "wrapper: clockIds ptr/count + x1 -> parent vtable +0x548"),
    (0x558, 0xfffffff0062d92a0, "wrapper: clockIds ptr/count + x1 -> parent vtable +0x550"),
    (0x560, 0xfffffff0062d92c8, "wrapper: clockGates[count=this+0xa0, ptr=this+0xa8][w2] + x1 -> parent +0x558"),
    (0x568, 0xfffffff0062d9374, "wrapper: powerGates[count=this+0xb0, ptr=this+0xb8][w3] + x1,x2 -> parent +0x560"),
    (0x570, 0xfffffff0062d942c, "wrapper: pin-group variable-length encoded entries (count=this+0xc0, ptr=this+0xc8) -> parent +0x568"),
]
PROVIDER_FIELD_ANCHORS = [
    (0xfffffff0062d96e4, "clock-ids", "count -> this+0x90 at 0x62d9734; ptr -> this+0x98 at 0x62d9748"),
    (0xfffffff0062d9754, "clock-gates", "count -> this+0xa0 at 0x62d9798; ptr -> this+0xa8 at 0x62d97ac"),
    (0xfffffff0062d97b8, "power-gates", "count -> this+0xb0 at 0x62d97fc; ptr -> this+0xb8 at 0x62d9810"),
    (0xfffffff0062d981c, "pin-groups", "count -> this+0xc0 at 0x62d986c; ptr -> this+0xc8 at 0x62d9864"),
]


IOSURFACE_STORE_EXPECT = {
    0xfffffff006550fb4: "str\tw0, [x19, #0x90]",
    0xfffffff006550fe8: "str\tw0, [x19, #0x94]",
    0xfffffff00655101c: "strb\tw0, [x19, #0x9e]",
    0xfffffff006551050: "strb\tw0, [x19, #0x9f]",
    0xfffffff006551108: "str\tw0, [x19, #0x98]",
    0xfffffff00655120c: "str\tw0, [x19, #0x98]",
    0xfffffff006551270: "str\tw0, [x19, #0xa0]",
    0xfffffff00655131c: "str\tw0, [x19, #0xac]",
    0xfffffff0065508bc: "str\tw0, [x8, x9]",
    0xfffffff0065508f8: "str\tw0, [x8, #0x4]",
    0xfffffff00655096c: "strh\tw0, [x8, #0x18]",
    0xfffffff0065509b0: "strb\tw0, [x8, #0x1a]",
    0xfffffff006550a08: "strb\tw0, [x9, #0x1b]",
    0xfffffff006550a84: "str\tw0, [x8, #0x10]",
    0xfffffff006550b40: "str\tw0, [x8, #0x14]",
    0xfffffff006550b80: "str\tw0, [x8, #0xc]",
    0xfffffff006550c28: "str\tw8, [x9, #0x8]",
}


def _dis_map(dis):
    return {i["addr"]: i["text"] for i in dis}


def _read_va(data, m, va, n):
    for seg in m["segments"]:
        if seg["filesize"] and seg["vmaddr"] <= va and va + n <= seg["vmaddr"] + seg["filesize"]:
            off = seg["fileoff"] + (va - seg["vmaddr"])
            return data[off:off + n]
    return None


def _read_u64(data, m, va):
    raw = _read_va(data, m, va, 8)
    if raw is None:
        return None
    return struct.unpack("<Q", raw)[0]


def _read_cstr_va(data, m, va, maxlen=256):
    out = bytearray()
    for i in range(maxlen):
        raw = _read_va(data, m, va + i, 1)
        if not raw or raw[0] == 0:
            break
        if raw[0] < 32 or raw[0] >= 127:
            return None
        out.append(raw[0])
    return out.decode("ascii", "replace") if out else None


def _resolve_adrp_add_x1(dis_map, addr, data, m):
    t = dis_map.get(addr) or ""
    mm = re.match(r"adrp\s+x1,\s+-?\d+\s+;\s+(0x[0-9a-fA-F]+)", t)
    if not mm:
        return None, None
    page = int(mm.group(1), 16)
    for k in (1, 2, 3):
        t2 = dis_map.get(addr + k * 4) or ""
        m2 = re.match(r"add\s+x1, x1, #(0x[0-9a-fA-F]+|\d+)", t2)
        if m2:
            target = page + int(m2.group(1), 0)
            return target, _read_cstr_va(data, m, target)
    return None, None


def _function_text(dis_map, start, max_insns=48):
    """Fixed instruction window; includes cold fallback arms after an early ret."""
    addr = start
    out = []
    for _ in range(max_insns):
        t = dis_map.get(addr)
        if t is None:
            break
        out.append((addr, t))
        addr += 4
    return out


def _parse_macho(data):
    import sys as _sys
    import importlib.util
    # Local import by path avoids depending on cwd/sys.path under python3 -I.
    mod_path = Path(__file__).resolve().parent / "audit_14g60_kernelcache.py"
    spec = importlib.util.spec_from_file_location("_audit_mod", str(mod_path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.parse_macho(data, 0)


def _expect_insn(dis_map, addr, contains=None):
    t = dis_map.get(addr)
    ok = t is not None and (contains is None or contains in t)
    return {"addr": "0x%x" % addr, "insn": t, "expected_contains": contains, "ok": bool(ok)}


def analyze_iosurface(img, iso_info, iso_dis, d5):
    slice_path = iso_info["slice"]["synthetic_path"]
    data = Path(slice_path).read_bytes()
    m = _parse_macho(data)
    smap = _dis_map(iso_dis)
    d5map = _dis_map(d5)

    checks = []
    slots = []
    for off, expected_target, semantic, plane_off, global_off, desc in IOSURFACE_SLOTS:
        actual = _read_u64(data, m, IOSURFACE_VPTR + off)
        ptr_ok = (actual == expected_target)
        checks.append({"slot": "+0x%x" % off, "expected": "0x%x" % expected_target,
                       "actual": "0x%x" % actual if actual is not None else None,
                       "pointer_matches": ptr_ok})
        body = _function_text(smap, actual, 14 if plane_off is not None else 32) if actual else []
        item = {
            "slot": "+0x%x" % off,
            "target_va": "0x%x" % actual if actual is not None else None,
            "semantic": semantic,
            "description": desc,
            "pointer_matches_expected": ptr_ok,
            "function_disassembly_excerpt": [
                {"addr": "0x%x" % a, "insn": t} for a, t in body[:24]
            ],
        }
        if plane_off is not None:
            fields = []
            for a, t in body:
                mm = re.match(r"ldr([bh]?)\s+w0, \[(x8|x0), #(0x[0-9a-fA-F]+|\d+)\]", t)
                if mm:
                    fields.append({"addr": "0x%x" % a, "width": mm.group(1) or "w",
                                   "base": mm.group(2), "offset": int(mm.group(3), 0),
                                   "insn": t})
                    continue
                # Width getter at +0x100 multiplies index by 0x50 and indexes [x8, x9]
                # without adding the offset (field 0x0).
                mm2 = re.match(r"ldr\s+w0, \[x8, x9\]", t)
                if mm2:
                    fields.append({"addr": "0x%x" % a, "width": "w",
                                   "base": "x8", "offset": 0, "insn": t})
            item["getter_field_accesses"] = fields
            plane_ok = any(f["base"] == "x8" and f["offset"] == plane_off for f in fields)
            global_ok = any(f["base"] == "x0" and f["offset"] == global_off for f in fields)
            item["plane_field_matches"] = plane_ok
            item["global_fallback_matches"] = global_ok
            checks.append({"slot": "+0x%x" % off, "plane_field": plane_off,
                           "global_field": global_off, "plane_ok": plane_ok,
                           "global_ok": global_ok})
        slots.append(item)

    field_anchors = []
    for addr, key, meaning in IOSURFACE_FIELD_ANCHORS:
        t = smap.get(addr)
        resolved_string = None
        if key:
            target, resolved_string = _resolve_adrp_add_x1(smap, addr, data, m)
            ok = (t is not None and "adrp\tx1" in t and resolved_string is not None
                  and resolved_string.startswith(key))
            anchor_kind = "key_xref"
        else:
            expected = IOSURFACE_STORE_EXPECT.get(addr)
            ok = t is not None and (expected is None or expected in t)
            anchor_kind = "store"
        field_anchors.append({
            "addr": "0x%x" % addr,
            "kind": anchor_kind,
            "expected_string_or_role": key if key else IOSURFACE_STORE_EXPECT.get(addr, "(store)"),
            "resolved_string": resolved_string,
            "role": meaning,
            "insn_at_addr": t,
            "ok": bool(ok),
        })

    # Root vtable lookup slots.
    root_checks = []
    root_slots = {}
    for off, expected in ((0x538, 0xfffffff006557960), (0x558, 0xfffffff0065579f0)):
        actual = _read_u64(data, m, IOSURFACE_ROOT_VPTR + off)
        body = _function_text(smap, actual) if actual else []
        root_checks.append({"slot": "+0x%x" % off, "expected": "0x%x" % expected,
                            "actual": "0x%x" % actual if actual is not None else None,
                            "matches": actual == expected})
        root_slots["+0x%x" % off] = {
            "target_va": "0x%x" % actual if actual is not None else None,
            "disassembly_excerpt": [{"addr": "0x%x" % a, "insn": t} for a, t in body[:36]],
        }

    root_anchor = {
        "root_vptr": "0x%x" % IOSURFACE_ROOT_VPTR,
        "root_vtable_slot_checks": root_checks,
        "root_slots": root_slots,
        "wrapper_0x558_key_insns": [
            _expect_insn(smap, 0xfffffff006557a30, "#0x538"),
            _expect_insn(smap, 0xfffffff006557a44, "blr"),
            _expect_insn(smap, 0xfffffff006557a54, "#0x20"),
            _expect_insn(smap, 0xfffffff0065577b0, "#0x20"),
            _expect_insn(smap, 0xfffffff006557960, "sub"),
            _expect_insn(smap, 0xfffffff0065579cc, None),
        ],
        "lookup_internal_checks": {
            "surface_count_offset": "root+0xd8",
            "surface_array_offset": "root+0xd0",
            "surface_id_offset": "surface+0xc",
            "surface_owner_task_offset": "surface+0x70",
            "surface_flag_byte_offset": "surface+0x21",
            "root_lock_offset": "root+0x108",
            "root_lock_calls": [
                _expect_insn(smap, 0xfffffff006557a24, "0x108"),
                _expect_insn(smap, 0xfffffff006557a60, "0x108"),
            ],
        },
        "root_class_constructor_anchor": {
            "range": "0x6556a5c..0x6556a90",
            "instructions": [
                {"addr": "0x%x" % a, "insn": smap.get(a)}
                for a in (0xfffffff006556a5c, 0xfffffff006556a64, 0xfffffff006556aa8,
                          0xfffffff006556aac, 0xfffffff006556ab0)
            ],
        },
    }

    # AppleD5500 caller anchor texts.
    caller_anchors = [
        (0xfffffff006783f30, "#0x2370", "this+0x2370 holds root object"),
        (0xfffffff006783f38, "#0x558", "root vtable +0x558 called"),
        (0xfffffff006783f3c, "0xfffffff0067a6a18", "call _current_task stub"),
        (0xfffffff006783f5c, "#0x220", "surface +0x220 deviceLockSurface"),
        (0xfffffff006783f8c, "#0xc8", "surface +0xc8 getMemoryDescriptor"),
        (0xfffffff006783fac, "#0x20", "descriptor vtable +0x20 (OSObject::retain symbol at 0x746cdd0)"),
        (0xfffffff006783fbc, "#0xd0", "descriptor vtable +0xd0(0) call"),
        (0xfffffff006783fdc, "#0xd8", "surface +0xd8 plane offset getter"),
        (0xfffffff00678400c, "#0xe0", "surface +0xe0 plane bytesPerRow getter"),
        (0xfffffff00678403c, "#0x108", "surface +0x108 plane height getter"),
        (0xfffffff00678406c, "#0x100", "surface +0x100 plane width getter"),
        (0xfffffff006784120, "#0x228", "surface +0x228 deviceUnlockSurface"),
    ]
    caller = []
    for addr, needle, note in caller_anchors:
        e = _expect_insn(d5map, addr, needle)
        e["note"] = note
        caller.append(e)

    # Keep symbol resolution for vtable +0x20 / +0x28.
    sym_retain = img.lookup_symbol(0xfffffff00746cdd0, max_back=0)[0]
    sym_release = img.lookup_symbol(0xfffffff00746cde0, max_back=0)[0]

    all_slots_ok = all(c.get("pointer_matches", True) for c in checks if "pointer_matches" in c)
    all_getters_ok = all(
        (c.get("plane_ok", True) and c.get("global_ok", True)) for c in checks
    )
    root_ok = all(c["matches"] for c in root_checks)
    self_check = {
        "slot_pointers_ok": all_slots_ok,
        "getters_ok": all_getters_ok,
        "root_slots_ok": root_ok,
        "field_anchors_ok": all(x["ok"] for x in field_anchors),
        "wrapper_0x558_anchors_ok": all(x["ok"] for x in root_anchor["wrapper_0x558_key_insns"]),
        "root_lock_anchors_ok": all(x["ok"] for x in root_anchor["lookup_internal_checks"]["root_lock_calls"]),
        "caller_anchors_ok": all(x["ok"] for x in caller),
    }
    status = ("STATIC_ABI_CLOSED_FOR_14G60_CALL_SHAPE"
              if all(self_check.values()) else "PARTIAL_STATIC_EXTRACTED / CHECK_FAILED")
    return {
        "status": status,
        "self_check": self_check,
        "iosurface_vptr": "0x%x" % IOSURFACE_VPTR,
        "iosurface_vtable_slot_checks": checks,
        "iosurface_slots": slots,
        "field_layout_anchors": field_anchors,
        "root_lookup": root_anchor,
        "apple_d5500_caller_anchors": caller,
        "object_layout": {
            "global_fields": {
                "0x90": "width (u32)", "0x94": "height (u32)", "0x98": "bytesPerRow (u32)",
                "0x9c": "bytesPerElement (u16)", "0x9e": "elementWidth (u8)",
                "0x9f": "elementHeight (u8)", "0xa0": "offset (u32)", "0xa4": "pixelFormat (u32)",
                "0xac": "allocSize (u32)", "0xb0": "planeCount (u32)", "0xc8": "plane array ptr",
            },
            "plane_stride": 0x50,
            "plane_fields": {
                "0x0": "width (u32)", "0x4": "height (u32)", "0x8": "base (u32)",
                "0xc": "offset (u32)", "0x10": "bytesPerRow (u32)", "0x14": "size (u32)",
                "0x18": "bytesPerElement (u16)", "0x1a": "elementWidth (u8)",
                "0x1b": "elementHeight (u8)",
            },
            "evidence": "Derived from property-parser store anchors at 0x6550f8c..0x655131c and 0x655088c..0x6550c28; see field_layout_anchors.",
        },
        "ownership_and_lock_semantics": {
            "root_lookup_0x558": "wrapper 0x65579f0 finds task's client entry via root vtable +0x390 / 0x655772c, locks root+0x108, calls internal lookup root vtable +0x538 (0x6557960), then calls vtable +0x20 on returned surface; vtable +0x20 resolves to OSObject::retain; returns retained surface* (caller owns a reference and should release via vtable +0x28 OSObject::release when done; AppleD5500 stores returned surface pointer across mapping, exact release site not traced here).",
            "getMemoryDescriptor_0xc8": "function 0x6552cec looks up a helper object from this+0x28, calls helper vtable +0x3a0 with x3=service, x4=[this+0x38], x5=&this+0x1f0, x6=0; if return is 0 returns [this+0x1f0] else returns [this+0x38]; AppleD5500 immediately calls vtable +0x20 (OSObject::retain) on the returned descriptor at 0x6783fa8 before further use. Treat returned pointer as borrowed; retain if kept past the surface lock.",
            "deviceLockSurface_0x220": "function 0x6553a1c takes x0=surface and ignores w1 (AppleD5500 passes w1=0); locks [this+0x80], if [this+0x24] is set calls vtable +0x208 on self and clears byte, logs if [this+0x23] set then clears, unlocks and returns w0=0. Caller checks w0==0.",
            "deviceUnlockSurface_0x228": "function 0x6553a80 takes x0=surface, w1=flags; when (w1 & 1)==0 calls vtable +0x1b8(self,1,1) and increments u32 at *(this+0xc0)+8, returns w0=0; when bit0 set returns 0 without those actions. AppleD5500 passes w1=0 and checks w0.",
            "vtable_0x20_symbol": sym_retain,
            "vtable_0x28_symbol": sym_release,
        },
        "remaining_caveats": [
            "Addresses/slots are tied to local AppleD5500 135.4.0 + embedded IOSurface 159.9 bytes of 14G60; other builds may differ.",
            "Static call-shape closure does not prove runtime success, IOSurface entitlement policy, or locking sufficiency under concurrent use; KG1/KG2 independent-device validation is still required.",
            "The exact lifetime of the retained surface reference inside AppleD5500 after mapping setup (release site) is not traced in this probe; bridge must pair retain/release explicitly.",
            "DeviceLockSurface internal slot +0x208 effect and deviceUnlockSurface vtable +0x1b8 effect are not named; bridge should only rely on documented lock/unlock slot pair and preserve refcounts.",
        ],
    }


def analyze_provider(img, target_info, disasm):
    info = target_info.get("AppleARMPlatform")
    if not info or not info.get("found") or "error" in info:
        return {"status": "UNAVAILABLE", "reason": "AppleARMPlatform embedded image not extracted"}
    slice_path = info["slice"]["synthetic_path"]
    data = Path(slice_path).read_bytes()
    m = _parse_macho(data)
    amap = _dis_map(disasm.get("AppleARMPlatform", []))
    d5map = _dis_map(disasm.get("AppleD5500", []))

    slot_checks = []
    slots = []
    for off, expected, desc in PROVIDER_SLOTS:
        actual = _read_u64(data, m, PROVIDER_VPTR + off)
        slot_checks.append({"slot": "+0x%x" % off, "expected": "0x%x" % expected,
                            "actual": "0x%x" % actual if actual is not None else None,
                            "matches": actual == expected})
        body = _function_text(amap, actual) if actual else []
        slots.append({
            "slot": "+0x%x" % off, "target_va": "0x%x" % actual if actual is not None else None,
            "semantics": desc,
            "disassembly_excerpt": [{"addr": "0x%x" % a, "insn": t} for a, t in body[:32]],
        })

    fields = []
    for addr, key, role in PROVIDER_FIELD_ANCHORS:
        t = amap.get(addr)
        target, resolved = _resolve_adrp_add_x1(amap, addr, data, m)
        fields.append({"addr": "0x%x" % addr, "key": key, "role": role,
                       "insn_at_addr": t, "resolved_string": resolved,
                       "ok": bool(t is not None and "adrp\tx1" in t and resolved is not None
                                  and resolved.startswith(key))})

    # Verify key store/call anchors inside the provider parser and wrappers.
    anchor_specs = [
        (amap, 0xfffffff0062d96d8, "str\tx20, [x19, #0x88]", "store parent provider pointer"),
        (amap, 0xfffffff0062d9734, "str\tw8, [x19, #0x90]", "clock-ids count"),
        (amap, 0xfffffff0062d9748, "str\tx0, [x19, #0x98]", "clock-ids ptr"),
        (amap, 0xfffffff0062d9798, "str\tw8, [x19, #0xa0]", "clock-gates count"),
        (amap, 0xfffffff0062d97ac, "str\tx0, [x19, #0xa8]", "clock-gates ptr"),
        (amap, 0xfffffff0062d97fc, "str\tw8, [x19, #0xb0]", "power-gates count"),
        (amap, 0xfffffff0062d9810, "str\tx0, [x19, #0xb8]", "power-gates ptr"),
        (amap, 0xfffffff0062d9864, "str\tx0, [x19, #0xc8]", "pin-groups ptr"),
        (amap, 0xfffffff0062d986c, "str\tw8, [x19, #0xc0]", "pin-groups count"),
        (amap, 0xfffffff0062d922c, "#0x538", "clockIds wrapper tailcall parent +0x538"),
        (amap, 0xfffffff0062d925c, "#0x540", "clockIds wrapper tailcall parent +0x540"),
        (amap, 0xfffffff0062d9284, "#0x548", "clockIds wrapper tailcall parent +0x548"),
        (amap, 0xfffffff0062d92ac, "#0x550", "clockIds wrapper tailcall parent +0x550"),
        (amap, 0xfffffff0062d933c, "#0x558", "clock-gates wrapper tailcall parent +0x558"),
        (amap, 0xfffffff0062d93f0, "#0x560", "power-gates wrapper tailcall parent +0x560"),
        (amap, 0xfffffff0062d94e0, "#0x568", "pin-groups wrapper tailcall parent +0x568"),
    ]
    def _check(mp, addr, needle, note):
        t = mp.get(addr)
        return {"addr": "0x%x" % addr, "insn": t, "expected_contains": needle,
                "ok": bool(t is not None and needle in t), "note": note}
    anchors = [_check(mp, a, n, note) for mp, a, n, note in anchor_specs]

    d5_power_anchors = [
        _check(d5map, 0xfffffff006781728, "#0xfcb", "boot-arg string ref (forceVXDPowerOn at 0x5ec2fcb)"),
        _check(d5map, 0xfffffff006781744, "[x19, #0xa22]", "store boot-arg override byte"),
        _check(d5map, 0xfffffff00678175c, "[x19, #0xa22]", "default zero override byte"),
        _check(d5map, 0xfffffff006781b98, "#0x560", "provider vtable +0x560 call"),
        _check(d5map, 0xfffffff006781bb0, "#0x568", "provider vtable +0x568 call"),
        _check(d5map, 0xfffffff006781db8, "bl\t0xfffffff0067a694c", "changePowerStateToPriv stub call"),
        _check(d5map, 0xfffffff006781dd8, "bl\t0xfffffff0067a6940", "changePowerStateTo stub call"),
    ]

    power_handler_anchors = [
        _check(d5map, 0xfffffff006784b3c, "stp", "handler entry (setPowerState-like; args self,x1=state)"),
        _check(d5map, 0xfffffff006784b74, "x21, #0x1", "state argument comparison"),
        _check(d5map, 0xfffffff006784b78, "b.ne", "branch for state != 1"),
        _check(d5map, 0xfffffff006784b94, "blr", "provider clock-gate index0 call on state==1 path"),
        _check(d5map, 0xfffffff006784b98, "#0xaa0", "optional second clock-gate flag read"),
        _check(d5map, 0xfffffff006784bb8, "#0xa21", "clock/power flag a21 set"),
        _check(d5map, 0xfffffff006784bc4, "#0xa94", "x2=this+0xa94 passed to provider +0x568"),
        _check(d5map, 0xfffffff006784bd4, "blr", "provider +0x568 call on state==1 path"),
        _check(d5map, 0xfffffff006784bd8, "#0xa20", "power flag a20 set"),
        _check(d5map, 0xfffffff006784c04, "0xfffffff0067a6790", "IOSleep stub call in state!=1 wait loop"),
        _check(d5map, 0xfffffff006784c78, "#0x2014", "MMIO/state word 0x2014 cleared in power-down path"),
        _check(d5map, 0xfffffff006784c80, "0xfffffff00678be94", "core call in power-down path (semantics not traced)"),
        _check(d5map, 0xfffffff006784c90, "0xfffffff00678a8ec", "second core call with [this+0x2e88] byte (semantics not traced)"),
        _check(d5map, 0xfffffff006784ca0, "#0x568", "provider +0x568 call on power-down path"),
        _check(d5map, 0xfffffff006784cc0, "#0x560", "provider +0x560 call on power-down path"),
        _check(d5map, 0xfffffff006784d10, "0xfffffff0067a6964", "IOService::acknowledgeSetPowerState stub call"),
    ]
    good_slots = all(x["matches"] for x in slot_checks)
    good_anchors = all(x["ok"] for x in anchors)
    good_fields = all(x["ok"] for x in fields)
    good_d5 = all(x["ok"] for x in d5_power_anchors)
    good_handler = all(x["ok"] for x in power_handler_anchors)
    self_check = {
        "slot_pointers_ok": good_slots,
        "wrapper_anchors_ok": good_anchors,
        "property_anchors_ok": good_fields,
        "d5_start_anchors_ok": good_d5,
        "power_handler_anchors_ok": good_handler,
    }
    return {
        "status": ("STATIC_EXTRACTED / PROVIDER_VTABLE_AND_START_AND_STATE_CALL_SITES_ANCHORED / POWER_ON_STATE_MACHINE_NOT_CLOSED / RUNTIME_UNVERIFIED"
                   if all(self_check.values()) else "PARTIAL_STATIC_EXTRACTED / CHECK_FAILED"),
        "self_check": self_check,
        "provider_vptr": "0x%x" % PROVIDER_VPTR,
        "provider_vtable_slot_checks": slot_checks,
        "provider_wrapper_slots": slots,
        "provider_property_anchors": fields,
        "provider_instruction_anchors": anchors,
        "apple_d5500_start_power_anchors": d5_power_anchors,
        "apple_d5500_start_sequence_summary": {
            "force_vxd_power_on": "start() calls _PE_parse_boot_argn('forceVXDPowerOn', &value, 4); if present and nonzero stores low byte at this+0xa22 (0x6781738..0x6781744), else stores 0 (0x678175c).",
            "provider_setup": "after locating/casting the provider object, AppleD5500 calls provider vtable +0x560 with w1=1,w2=0 at 0x6781b94..0x6781ba4 and +0x568 with w1=1,x2=&this+0xa94,w3=0 at 0x6781bac..0x6781bc8; then sets this+0xa21 and this+0xa20 bytes to 1.",
            "power_state": "if this+0xa22 != 0 calls IOService::changePowerStateToPriv(1) at 0x6781db8, else calls IOService::changePowerStateTo(0) at 0x6781dd8; logs at 0x5ec3683/0x5ec36fd. Calls use public kernel symbols via stubs (confirmed GOT mapping in audit).",
            "interpretation": "The two provider slots align with AppleARMIODevice wrapper slots +0x560 (clock-gates array index w2, arg x1) and +0x568 (power-gates array index w3, args x1,x2); this is call-shape anchoring only. Exact device-tree gate count/IDs and runtime effect are not executed here.",
        },
        "power_state_handler_not_closed": {
            "handler_pointer_va": "0xfffffff006ef3d60",
            "handler_pointer_value": "0xfffffff006784b3c",
            "evidence": "kernelcache bytes at 0x6ef3d60 read 0x6784b3c (followed by 0x74c6ca8); function entry 0x6784b3c is a separate power-state handler distinct from start()",
            "anchors": power_handler_anchors,
            "unclosed_fields": [
                "full setPowerState state machine and transitions beyond state==1 vs other paths",
                "this+0xa94 contract: size, type, initialization, lifetime, whether it is an out-param shared with providers",
                "parent provider [this+0x88] vtable +0x558/+0x560 semantics and register effects",
                "firmware ready/exchange checks in the power-state path (e.g. call at 0x6784c80)"
            ],
            "handler_flow": {
                "state_eq_1": "provider vtable +0x560(w1=1,w2=0) enables clock/idle gate 0; if byte [this+0xaa0]!=0 also +0x560(w1=1,w2=1); sets [this+0xa21]=1; calls provider +0x568(w1=1,x2=this+0xa94,w3=0); sets [this+0xa20]=1; jumps to common tail 0x6784d0c -> IOService::acknowledgeSetPowerState (stub 0x67a6964).",
                "state_ne_1": "reads u16 [this+0x226a]; may loop up to 0x13 times with IOSleep(1) while the u16 has >0xff or low byte nonzero; locks mutex [this+0xe0] via lck_mtx_lock; if [this+0xa20] and [this+0x2290] are set, writes zero to [global_ptr+0x2014] (global pointer loaded from 0x767e110; likely D5500 MMIO mapping, UNVERIFIED), calls core 0x678be94 then core 0x678a8ec with byte [this+0x2e88], clears [this+0x2290]; clears [this+0xa20]; calls provider +0x568(w1=0,x2=this+0xa94,w3=0), +0x560(w1=0,w2=0), +0x560(w1=0,w2=1); clears [this+0xa20]/[this+0xa21]/[this+0x2290]/[this+0x2240]/[this+0xaa0]; unlocks [this+0xe0]; calls acknowledgeSetPowerState and returns 0.",
                "state_1_vs_default_start": "AppleD5500 start() calls changePowerStateTo(0) by default (unless boot-arg forceVXDPowerOn); state 1 path is reached through power management callback, so 'start() call sites' are not a complete power-up sequence.",
            },
            "this_0xa94_contract": {
                "passed_as_x2_to_provider_0x568_at": ["0x6781bc4 (start)", "0x6784bc4 (state==1 path)", "0x6784ca4 (state!=1 path)"],
                "adjacent_field": "this+0xa98 is a separate 8-byte pointer field used in GART code (str x0,[x19,#0xa98] at 0x67821c8; ldr x0,[x20,#0xa98] at 0x6782bb8/0x6782bcc); do not assume 0xa94 size from adjacency.",
                "unresolved": "size/type/initialization/ownership/out-param semantics of this+0xa94 and parent provider handling of x2/x3 are not extracted.",
            },
            "consequence": "POWER_ON cannot be claimed closed at static-design level. Only provider wrapper slots, select call-site shapes and a partial setPowerState flow are anchored; this+0xa94 contract, parent provider +0x558/+0x560 implementation, core calls 0x678be94/0x678a8ec and 0x2014 MMIO semantics remain unclosed; v0.2 must not implement power-up solely from this evidence.",
        },
        "provider_class_identity": {
            "class_name": "AppleARMIODevice",
            "embedded_in": "AppleARMPlatform embedded image (com.apple.driver.AppleARMPlatform)",
            "metaclass_getter": "0x62d90f4 returns 0x7653bb8",
            "metaclass_creation_anchor": "0x62d9924..0x62d993c passes class-name string VA 0x5dbbdfa = 'AppleARMIODevice' and size 0xd8",
            "object_constructor": "0x62d8c74 allocates 0xd8 bytes, stores vptr 0x6e1cf38 (0x6e1c000+0xf28+0x10), then calls setup method 0x62d9698",
            "apple_d5500_provider_cast": "0x67814c0..0x67814d4 loads metaclass 0x7653bb8 (via 0x6ef3648 -> 0x6e1cf18) and safeMetaCasts to AppleARMIODevice, matching the AppleD5500 personality IOProviderClass=AppleARMIODevice",
            "setup_method": "0x62d9698..0x62d98d8 parses properties and populates this+0x88..0xc8; exact IOKit selector/method name (not proven to be start()) was not extracted in this probe",
        },
        "remaining_caveats": [
            "Provider class identity is AppleARMIODevice (embedded in AppleARMPlatform image), not AppleARMPlatform; exact IOKit selector of setup method 0x62d9698 (often start/init-like) was not extracted.",
            "Parent provider [this+0x88] vtable slots +0x558/+0x560 (likely PMGR/T8011PMGR) are not resolved to named methods in this probe; calls are wrapper tailcalls only.",
            "Power-state handler 0x6784b3c (pointer at 0x6ef3d60), this+0xa94 contract and firmware/state calls are NOT closed; AppleD5500 default path calls changePowerStateTo(0), not necessarily power-up.",
            "Actual device-tree properties clock-gates/power-gates/pin-groups and runtime register effects on vdec0 require KG1/KG2 on an independent approved device.",
            "No enableDevicePower/enableDeviceClock API symbol is present (only log string enableDeviceClockGated() Exec Time); do not assume those APIs.",
        ],
        "kg0_gate_consequence": "Call-site shapes (provider parser fields, wrapper slots, AppleD5500 start provider calls, public IOService power-state calls) are anchored, but the POWER_ON state machine is NOT closed (power-state handler 0x6784b3c, this+0xa94 contract, parent provider methods, firmware/state checks). Treat provider gate calls as candidates only; v0.2 POWER_ON design remains blocked pending deeper static analysis and KG1/KG2 runtime validation.",
    }
