#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# -*- coding: utf-8 -*-
"""Offline golden-vector cross-check: Python reference protocol model vs C clean-room model.

WHAT THIS DOES (offline only; no device, no network, no audio, no firmware):
  1. Loads the Python reference protocol model (tools/reference/d5500_protocol_model.py)
     READ-ONLY in memory: the file is read as bytes, its SHA-256 is checked
     against the recorded hash, and its source is exec'd into a private
     module object.  No import machinery / bytecode cache is written next to
     the model file and the hash is re-checked after the run.
  2. Builds explicit 6-word / 7-word command-message vectors FROM THE P1.3
     MODEL OUTPUT (f34_golden_vectors(), build_command_message(),
     simulate_session()'s fixed w6=0x600df003 example, build_init_message(),
     classify_fw_message()).  Expected words are never derived from the C code.
  3. Runs the C protocol model (src/mock/cine_d5500_protocol.c through
     tests/mock/protocol_vector_cli.c) and compares its hex output
     VERBATIM (word string and little-endian bytes) with the P1.3 model:
     golden gate/matrix + simulate w6=0x600df003 + explicit edges + 64
     deterministic LCG vectors + Host-hints-style vectors + init/classify.
  4. Verifies the C-side provenance annotations: offsets/transforms
     P1.3-VERIFIED, firmware semantics of f10/f14/f18/f1c/f30/f34/f80 (and
     kind/type roles) UNCONFIRMED; prints the remaining unconfirmed fields.
  5. Additionally compares a small set of HARD-CODED literal report constants
     (copied from P1.3 evidence/tool_outputs/protocol_f34_golden.json, not
     computed at run time by any implementation) against both the P1.3 model
     and the C output.

SCOPE / COUNT INTERPRETATION (review finding F-mock-1):
  Every check here is an OFFLINE WIRE-FORMAT CROSS-CHECK only.  "151/151"
  (or the final count) means the C clean-room encoder reproduced the read-only
  P1.3 Python model bytes and the hard-coded report constants for the listed
  inputs; it is cross-implementation consistency of the Host->MTX wire format.
  It does NOT prove DEVA firmware acceptance, D5500 hardware feasibility,
  HEVC conformance, pixel correctness, or real-device progress.

Run:  python3 -I tools/d5500_protocol_offline.py
      python3 -I tools/d5500_protocol_offline.py --json
      python3 -I tools/d5500_protocol_offline.py --c-cli /path/to/protocol_vector_cli
      python3 -I tools/d5500_protocol_offline.py --p13-model /path/to/d5500_protocol_model.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

P2_ROOT = Path(__file__).resolve().parents[1]
P13_DEFAULT_MODEL = Path(__file__).resolve().parent / "reference" / "d5500_protocol_model.py"
# P1.3 A3 T0.3 model after the review revision (revision_record.md section 6.1).
P13_EXPECTED_SHA256 = "1084fc49a86235fea107178998388cf90b5ac6df2d256ce464f5dd104eb51ac5"

# P1.3 report facts used only for provenance/field-map expectations (docs/03).
EXPECTED_FIELDS: Dict[str, Tuple[int, int, int, int]] = {
    # name: (subcmd+NN, payload+MM, msg+KK (-1 = not on wire), wire bytes)
    "f10": (0x10, 0x04, 0x04, 2),
    "f14": (0x14, 0x08, 0x10, 4),
    "f18": (0x18, 0x0C, 0x06, 2),
    "f1c": (0x1C, 0x10, 0x08, 4),
    "f30": (0x30, 0x24, 0x14, 4),
    "f34": (0x34, 0x28, 0x18, 4),
    "type": (0x58, 0x4C, -1, 0),
    "f80": (0x80, 0x74, -1, 0),
}
EXPECTED_WORDS: Dict[str, Tuple[int, int, int, int]] = {
    # name: (index, msg byte offset, present in 6-word, present in 7-word)
    "w0": (0, 0x00, 1, 1),
    "w1": (1, 0x04, 1, 1),
    "w2": (2, 0x08, 1, 1),
    "w3": (3, 0x0C, 1, 1),
    "w4": (4, 0x10, 1, 1),
    "w5": (5, 0x14, 1, 1),
    "w6": (6, 0x18, 0, 1),
}
PROV = {
    "UNKNOWN": 0,
    "P1.3-VERIFIED": 1,
    "P1.3-INFERRED": 2,
    "EXTERNAL-PUBLIC": 3,
    "UNCONFIRMED": 4,
}
COMPLETION_DETAIL = {
    "normal_completion": 0,
    "completion_after_core_reset": 1,
    "fault_with_ep_pp_label": 2,
    "reattempt_singlepipe": 3,
}

# Remaining [U] / EXTERNAL-PUBLIC items that MUST NOT be read as verified facts.
# (P1.3 03a section 7 / revision_record section 5 / docs/03 section 4.2.)
UNCONFIRMED_FIELDS = [
    "f10/f14/f18/f1c/f30/f34/f80 firmware meaning (flags/units/w6 payload; "
    "'trans id'/'slice bytes' are model labels only) - semantics provenance UNCONFIRMED",
    "kind/message-type semantic roles (Orchard DECODE/DEBLOCK/RENDER_TARGET names are "
    "EXTERNAL-PUBLIC only; locally only numeric selection 3->0x87, 4->0x88, else->0x81)",
    "helper 0x67d0b70 return value x0 used by w3 and the semantic name of caller_byte (arg x3)",
    "runtime value of [core+0x25] on T8011 selecting 6-word vs 7-word messages",
    "kind 3 (0x87) real emitter in the HEVC DecodePicture path (synthetic coverage only)",
    "0x81 branch 0x1008 global side effect (not part of the wire bytes)",
    "40-byte firmware descriptor acceptance by DEVA firmware (layout/predicate VERIFIED only)",
    "DEVA .14/.10 firmware acceptance/execution, real timing/IRQ/watchdog and pixel output",
]


class Lcg:
    """Deterministic 32-bit LCG for reproducible extra vector coverage."""

    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFF

    def next(self) -> int:
        self.state = (self.state * 1664525 + 1013904223) & 0xFFFFFFFF
        return self.state


class SetupError(RuntimeError):
    pass


@dataclass
class Vector:
    case_id: str
    category: str
    sc: Dict[str, int]
    index: int
    fence: int
    channel: int
    x0: int
    caller: int
    word_form: int
    last: int
    write_back: int
    expected_words: List[int]
    source: str


@dataclass
class CheckStats:
    checked: int = 0
    passed: int = 0
    failures: List[str] = field(default_factory=list)
    categories: Dict[str, int] = field(default_factory=dict)

    def ok(self, category: str) -> None:
        self.checked += 1
        self.passed += 1
        self.categories[category] = self.categories.get(category, 0) + 1

    def fail(self, category: str, message: str) -> None:
        self.checked += 1
        self.categories[category] = self.categories.get(category, 0) + 1
        self.failures.append("[%s] %s" % (category, message))


def load_p13_model(path: Path) -> Tuple[Any, str]:
    """Execute the P1.3 model READ-ONLY in memory (no bytecode cache writes)."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SetupError("cannot read P1.3 model %s: %s" % (path, exc))
    before = hashlib.sha256(raw).hexdigest()
    if before != P13_EXPECTED_SHA256:
        raise SetupError(
            "P1.3 model SHA-256 mismatch: got %s expected %s (refusing to use an "
            "unverified model revision)" % (before, P13_EXPECTED_SHA256)
        )
    mod = types.ModuleType("p13_d5500_protocol_model_readonly")
    mod.__file__ = str(path)
    mod.__package__ = ""
    sys.modules[mod.__name__] = mod
    try:
        exec(compile(raw.decode("utf-8"), str(path), "exec"), mod.__dict__)
    except Exception as exc:  # noqa: BLE001 - setup error reported honestly
        raise SetupError("failed to exec P1.3 model in memory: %r" % (exc,))
    after = hashlib.sha256(path.read_bytes()).hexdigest()
    if after != before:
        raise SetupError("P1.3 model changed during read-only load (%s -> %s)" % (before, after))
    for attr in ("build_command_message", "f34_golden_vectors", "simulate_session",
                 "build_init_message", "classify_fw_message"):
        if not hasattr(mod, attr):
            raise SetupError("P1.3 model is missing expected function %s" % attr)
    return mod, before


def compile_c_cli(p2_root: Path, workdir: Path) -> Path:
    clang = shutil.which("clang") or "/usr/bin/clang"
    out = workdir / "protocol_vector_cli"
    cmd = [
        clang,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I", str(p2_root / "include"),
        "-I", str(p2_root / "include" / "cined5500"),
        str(p2_root / "src" / "mock" / "cine_d5500_protocol.c"),
        str(p2_root / "tests" / "mock" / "protocol_vector_cli.c"),
        "-o", str(out),
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise SetupError(
            "clang failed to build protocol_vector_cli (exit %d):\n%s%s"
            % (proc.returncode, proc.stdout, proc.stderr)
        )
    return out


def base_sc(**kw: int) -> Dict[str, int]:
    sc = {"type": 3, "f10": 0, "f14": 0, "f18": 0, "f1c": 0, "f30": 0, "f34": 0, "f80": 0}
    sc.update(kw)
    return sc


def vec_from_model(
    model: Any,
    case_id: str,
    category: str,
    sc: Dict[str, int],
    index: int,
    fence: int,
    channel: int,
    x0: int,
    caller: int,
    word_form: int,
    last: int,
    write_back: int,
    source: str,
    expected_words: Optional[List[int]] = None,
) -> Vector:
    """Expected words come from the P1.3 model only (or its stored golden)."""
    if expected_words is None:
        mw = model.build_command_message(
            dict(sc), index, fence, channel, x0, caller & 0xFF,
            core_b25=(word_form == 7), last=bool(last), write_back=bool(write_back),
        )
        expected_words = [int(w) & 0xFFFFFFFF for w in mw]
    else:
        expected_words = [int(w) & 0xFFFFFFFF for w in expected_words]
    errs = model.validate_message(expected_words)
    if errs:
        raise SetupError("P1.3 model produced invalid message for %s: %s" % (case_id, errs))
    return Vector(case_id, category, dict(sc), index, fence, channel, x0, caller & 0xFF,
                  word_form, last, write_back, expected_words, source)


def build_vectors(model: Any, stats: CheckStats) -> Tuple[List[Vector], List[Tuple[str, List[int]]], List[Tuple[str, Tuple[int, int, int]]]]:
    vectors: List[Vector] = []
    classify_cases: List[Tuple[str, List[int]]] = []
    init_cases: List[Tuple[str, Tuple[int, int, int]]] = []

    # ---- 1. P1.3 f34-golden gate (model output golden stored in P1.3) ----
    golden = model.f34_golden_vectors()
    gate_sc = base_sc(type=3, f10=0x0001, f14=0x1234, f18=0x0100, f1c=0xCAFEBABE,
                      f30=0x55667788, f34=0x99AABBCC, f80=0)
    for key, b25 in (("core_b25_true", True), ("core_b25_false", False)):
        entry = golden["f34_gate"][key]
        exp = [int(x, 16) for x in entry["words"]]
        if len(exp) != int(entry["nwords"]):
            stats.fail("golden_gate", "P1.3 golden %s nwords mismatch" % key)
        # Independent re-call of the P1.3 model confirms the stored golden.
        recheck = model.build_command_message(dict(gate_sc), 1, 0x123, 0, 0x123456789, 0x0A,
                                              core_b25=b25, last=False)
        if [int(x) for x in recheck] != exp:
            stats.fail("golden_gate", "P1.3 stored golden != build_command_message for %s" % key)
        vectors.append(vec_from_model(
            model, "gate_%s" % key, "golden_gate", gate_sc, 1, 0x123, 0, 0x123456789, 0x0A,
            7 if b25 else 6, 0, 1, "P1.3 f34_golden_vectors()['f34_gate']['%s']" % key, exp))

    # ---- 2. P1.3 f34-golden 12-entry matrix (kinds x last x 6/7 words) ----
    mat_base = base_sc(type=3, f10=0x0007, f14=0x7234, f18=0x1234, f1c=0x11223344,
                       f30=0xA5A50001, f34=0xBEEF0002, f80=0)
    for i, entry in enumerate(golden["matrix"]):
        kind = int(entry["kind_raw"])
        last = 1 if entry["last"] else 0
        b25 = bool(entry["core_b25"])
        exp = [int(x, 16) for x in entry["words"]]
        sc = dict(mat_base, type=kind)
        recheck = model.build_command_message(dict(sc), 1, 0xABC, 1, 0x12345600, 0x0A,
                                              core_b25=b25, last=bool(last), write_back=False)
        if [int(x) for x in recheck] != exp:
            stats.fail("golden_matrix", "P1.3 golden matrix[%d] != build_command_message" % i)
        if len(exp) != int(entry["nwords"]):
            stats.fail("golden_matrix", "P1.3 golden matrix[%d] nwords mismatch" % i)
        if "0x%02x" % ((exp[0] >> 8) & 0xFF) != entry["msg_type"]:
            stats.fail("golden_matrix", "P1.3 golden matrix[%d] msg_type mismatch" % i)
        cid = "matrix_%02d_k%d_last%d_w%d" % (i, kind, last, len(exp))
        vectors.append(vec_from_model(
            model, cid, "golden_matrix", sc, 1, 0xABC, 1, 0x12345600, 0x0A,
            7 if b25 else 6, last, 0, "P1.3 f34_golden_vectors()['matrix'][%d]" % i, exp))

    # ---- 3. P1.3 simulate_session fixed example incl. w6=0x600df003 ----
    sim_subcmds = [
        base_sc(type=3, f10=0x10, f14=0x200, f18=0x400, f1c=0x11, f30=0x20, f34=0x600DF001, f80=0),
        base_sc(type=4, f10=0x01, f14=0x300, f18=0x800, f1c=0x12, f30=0x21, f34=0x600DF002, f80=0),
        base_sc(type=1, f10=0x02, f14=0x400, f18=0x200, f1c=0x13, f30=0x22, f34=0x600DF003, f80=0),
    ]
    for i, sc in enumerate(sim_subcmds):
        last = 1 if i == len(sim_subcmds) - 1 else 0
        # model write_back defaults to True (0x81 path mutates its dict copy only)
        exp = model.build_command_message(dict(sc), i, 0x123, 0, 0x12345600, 0x0A,
                                          core_b25=True, last=bool(last))
        vectors.append(vec_from_model(
            model, "sim_%d_k%d_w7" % (i, sc["type"]), "golden_simulate_0x600df003", sc, i, 0x123,
            0, 0x12345600, 0x0A, 7, last, 1,
            "P1.3 simulate_session sub-command %d (f34=0x600df00%d)" % (i, i + 1),
            [int(w) for w in exp]))
    exp6 = model.build_command_message(dict(sim_subcmds[2]), 2, 0x123, 0, 0x12345600, 0x0A,
                                       core_b25=False, last=True)
    vectors.append(vec_from_model(
        model, "sim_2_k1_w6", "golden_simulate_0x600df003", sim_subcmds[2], 2, 0x123, 0,
        0x12345600, 0x0A, 6, 1, 1,
        "P1.3 simulate_session sub-command 2 6-word form (f34 not sent)",
        [int(w) for w in exp6]))
    sim_res = model.simulate_session()
    trace_text = "\n".join(sim_res.get("trace", []))
    if not sim_res.get("ok"):
        stats.fail("golden_simulate_0x600df003", "P1.3 simulate_session() reported ok=False")
    elif not all(("w6=0x600df00%d" % k) in trace_text for k in (1, 2, 3)):
        stats.fail("golden_simulate_0x600df003",
                   "P1.3 simulate_session trace lacks w6=0x600df001/002/003")
    else:
        stats.ok("p13_simulate_session_selfcheck")

    # ---- 4. explicit edge scenarios (expected via P1.3 build_command_message) ----
    edges = [
        ("edge_f34_zero_7w", base_sc(type=4, f10=1, f14=2, f18=0x10, f1c=3, f30=0xA1B2C3D4, f34=0),
         0, 0x55, 0, 0, 0, 7, 1, 0),
        ("edge_f34_max_7w", base_sc(type=4, f10=0, f14=0, f18=0, f1c=0, f30=0x0BADF00D, f34=0xFFFFFFFF),
         2, 0x55, 0, 0, 0, 7, 0, 0),
        ("edge_f34_max_6w", base_sc(type=4, f10=0, f14=0, f18=0, f1c=0, f30=0x0BADF00D, f34=0xFFFFFFFF),
         2, 0x55, 0, 0, 0, 6, 0, 0),
        ("edge_f34_80000000_7w", base_sc(type=4, f10=0, f14=0, f18=0, f1c=0, f30=0x0BADF00D, f34=0x80000000),
         2, 0x55, 0, 0, 0, 7, 0, 0),
        ("edge_f34_one_6w_omitted", base_sc(type=4, f10=0, f14=0, f18=0, f1c=0, f30=0x0BADF00D, f34=1),
         2, 0x55, 0, 0, 0, 6, 0, 0),
        ("edge_kind81_writeback_high_f10", base_sc(type=1, f10=0x12340002, f14=0, f18=0, f1c=0, f30=0, f34=0),
         0, 0, 0, 0, 0, 6, 1, 1),
        ("edge_kind81_nonlast_writeback", base_sc(type=1, f10=0x0002, f14=0, f18=0, f1c=0, f30=0, f34=0),
         0, 0, 0, 0, 0, 6, 0, 1),
        ("edge_kind81_pure_no_writeback", base_sc(type=1, f10=0x0002, f14=0, f18=0, f1c=0, f30=0, f34=0),
         0, 0, 0, 0, 0, 6, 1, 0),
        ("edge_f80_zero", base_sc(type=1, f10=2, f14=0x400, f18=0x200, f1c=0x13, f30=0x22, f34=0x600DF003, f80=0),
         2, 0x123, 0, 0x12345600, 0x0A, 7, 0, 0),
        ("edge_f80_one_dead_store", base_sc(type=1, f10=2, f14=0x400, f18=0x200, f1c=0x13, f30=0x22, f34=0x600DF003, f80=1),
         2, 0x123, 0, 0x12345600, 0x0A, 7, 0, 0),
        ("edge_ctx_ffffffff_caller_ff", base_sc(type=3, f10=1, f14=0x1234, f18=0x100, f1c=0xCAFEBABE, f30=0x55667788, f34=0x99AABBCC),
         1, 0x123, 0, 0xFFFFFFFFFFFFFFFF, 0xFF, 7, 0, 1),
        ("edge_ctx_zero_caller_ab", base_sc(type=4, f10=1, f14=0x1234, f18=0x100, f1c=0xCAFEBABE, f30=0x55667788, f34=0x99AABBCC),
         1, 0x123, 0, 0, 0xAB, 7, 0, 1),
        ("edge_ctx_100_caller_00", base_sc(type=1, f10=1, f14=0x1234, f18=0x100, f1c=0xCAFEBABE, f30=0x55667788, f34=0x99AABBCC),
         1, 0x123, 0, 0x100, 0x00, 7, 1, 1),
        ("edge_id16_fence_1234_idx7_ch1", base_sc(type=1, f10=0, f14=0, f18=0, f1c=0, f30=0, f34=0),
         7, 0x1234, 1, 0, 0, 6, 0, 0),
        ("edge_id16_channel_0x10001", base_sc(type=1, f10=0, f14=0, f18=0, f1c=0, f30=0, f34=0),
         0, 0, 0x10001, 0, 0, 6, 0, 0),
        ("edge_kind3_allones", base_sc(type=3, f10=0xFFFFFFFF, f14=0xFFFFFFFF, f18=0xFFFFFFFF,
                                       f1c=0xFFFFFFFF, f30=0xFFFFFFFF, f34=0xFFFFFFFF, f80=0xFF),
         1, 0xFFF, 0xFF, 0xFFFFFFFFFFFFFFFF, 0xFF, 7, 1, 1),
        ("edge_kind3_f14_6000", base_sc(type=3, f10=0, f14=0x6000, f18=0, f1c=0, f30=0, f34=0),
         0, 0, 0, 0, 0, 6, 0, 0),
        ("edge_kind4_flag16_allones", base_sc(type=4, f10=0xFFFFFFFF, f14=0xFFFFFFFF, f18=0xFFFFFFFF,
                                              f1c=0, f30=0, f34=0),
         0, 0, 0, 0, 0, 6, 1, 0),
        ("edge_kind4_raw_f14_4004", base_sc(type=4, f10=0, f14=0x4004, f18=0, f1c=0, f30=0, f34=0),
         0, 0, 0, 0, 0, 6, 1, 1),
        ("edge_f18_high_bits_shift2", base_sc(type=3, f10=0, f14=0, f18=0x12345678, f1c=0, f30=0, f34=0),
         0, 0, 0, 0, 0, 6, 0, 0),
        ("edge_f18_high_bits_shift3", base_sc(type=4, f10=0, f14=0, f18=0x12345678, f1c=0, f30=0, f34=0),
         0, 0, 0, 0, 0, 6, 0, 0),
        ("edge_channel_full_wrap", base_sc(type=1, f10=0, f14=0, f18=0, f1c=0, f30=0, f34=0),
         7, 0xFFF, 0xFFFF, 0, 0, 6, 0, 0),
    ]
    for (cid, sc, idx, fence, channel, x0, caller, wf, last, wb) in edges:
        vectors.append(vec_from_model(
            model, cid, "explicit_edges", sc, idx, fence, channel, x0, caller, wf, last, wb,
            "P1.3 build_command_message"))

    # ---- 5. init message vectors (model build_init_message) ----
    for (a, b, c) in [
        (0xDEADBEE0, 0x00030000, 0x00000007),
        (0x12345678, 0x00ABC000, 0x000001FF),
        (0x00000000, 0x00000000, 0x00000000),
        (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
        (0x00008005, 0x00001000, 0x00000080),
    ]:
        init_cases.append(("init_%08x_%08x_%08x" % (a, b, c), (a, b, c)))

    # ---- 6. firmware->host classification vectors (model classify_fw_message) ----
    comp = lambda flags, aux=0: [((0xC0 << 8) | 5), 0, flags & 0xFFFFFFFF, aux & 0xFFFFFFFF, 0]
    cl = [
        ("comp_normal", comp(0)),
        ("comp_ent_08000000", comp(0x08000000)),
        ("comp_pix_10000000_aux5", comp(0x10000000, 5)),
        ("comp_reset_10000000_aux0", comp(0x10000000, 0)),
        ("comp_reattempt_80000000", comp(0x80000000)),
        ("comp_both_18000000_aux0", comp(0x18000000, 0)),
        ("comp_both_18000000_aux9", comp(0x18000000, 9)),
        ("panic_c7", [(0xC7 << 8) | 6, 0, 0, 0xDEAD, 0x1234, 0]),
        ("contiguity_c6", [(0xC6 << 8) | 3, 0, 0]),
        ("linux_e0_unknown", [(0xE0 << 8) | 3, 0, 0]),
        ("unknown_99", [(0x99 << 8) | 3, 0, 0]),
        ("too_short_2w", [(0xC0 << 8) | 2, 0]),
        ("too_short_0w", []),
        ("init_80_unknown", [(0x80 << 8) | 5, 1, 2, 3, 4]),
    ]
    for eid in (0xD1, 0xD2, 0xD3, 0xD4, 0xE1, 0xE2, 0xE3, 0xE4):
        cl.append(("recognized_%02x" % eid, [(eid << 8) | 3, 0, 0]))
    classify_cases.extend(cl)

    # ---- 7. deterministic LCG vectors (64) - P1.3 model is the sole oracle ----
    rng = Lcg(0x0D5500C1)
    kind_choices = [0, 1, 2, 3, 4, 5, 7, 9, 0x58, 0xFF]
    for i in range(64):
        sc = base_sc(
            type=kind_choices[rng.next() % len(kind_choices)],
            f10=rng.next(), f14=rng.next(), f18=rng.next(), f1c=rng.next(),
            f30=rng.next(), f34=rng.next(), f80=rng.next(),
        )
        idx = rng.next() & 0xF
        fence = rng.next()
        channel = rng.next()
        x0 = (rng.next() << 32) | rng.next()
        caller = rng.next() & 0xFF
        word_form = 7 if (rng.next() & 1) else 6
        last = 1 if (rng.next() & 1) else 0
        wb = 1 if (rng.next() & 1) else 0
        vectors.append(vec_from_model(
            model, "lcg_%02d" % i, "model_lcg_64", sc, idx, fence, channel, x0, caller,
            word_form, last, wb, "P1.3 build_command_message (deterministic LCG vector %d)" % i))

    # ---- 8. Host-hints-style vectors (container_type=0 -> 0x81, default 7-word) ----
    for seq, fence, nsub in ((1, 0, 1), (0x1234, 0xABC, 2)):
        sc = base_sc(type=0, f1c=seq & 0xFFFFFFFF)
        vectors.append(vec_from_model(
            model, "host_hint_seq%x_nsub%d" % (seq, nsub), "host_hint_style", sc, 0, fence, 0, 0, 0,
            7, 1 if nsub <= 1 else 0, 0,
            "Host hints policy: container_type=0, core_b25_known=0(default 7-word), "
            "f1c=trans_id=sequence low32, is_last=(n_sub<=1)"))
    return vectors, classify_cases, init_cases


def run_c_vectors(c_cli: Path, vectors: List[Vector]) -> Dict[str, List[str]]:
    lines = []
    for v in vectors:
        sc = v.sc
        lines.append(" ".join([
            v.case_id,
            "%x" % (sc["type"] & 0xFFFFFFFF),
            "%x" % (sc["f10"] & 0xFFFFFFFF),
            "%x" % (sc["f14"] & 0xFFFFFFFF),
            "%x" % (sc["f18"] & 0xFFFFFFFF),
            "%x" % (sc["f1c"] & 0xFFFFFFFF),
            "%x" % (sc["f30"] & 0xFFFFFFFF),
            "%x" % (sc["f34"] & 0xFFFFFFFF),
            "%x" % (sc["f80"] & 0xFFFFFFFF),
            "%x" % v.index,
            "%x" % v.fence,
            "%x" % v.channel,
            "%x" % v.x0,
            "%x" % v.caller,
            "%x" % v.word_form,
            "%x" % v.last,
            "%x" % v.write_back,
        ]))
    proc = subprocess.run([str(c_cli), "--vectors"], input="\n".join(lines) + "\n",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise SetupError("protocol_vector_cli --vectors failed (exit %d): %s"
                         % (proc.returncode, proc.stderr))
    out: Dict[str, List[str]] = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            out[parts[0]] = parts
    return out


def compare_vectors(c_cli: Path, vectors: List[Vector], stats: CheckStats) -> None:
    actual = run_c_vectors(c_cli, vectors)
    for v in vectors:
        parts = actual.get(v.case_id)
        if parts is None:
            stats.fail(v.category, "%s: C CLI produced no output" % v.case_id)
            continue
        if len(parts) < 7 or parts[1] != "OK":
            stats.fail(v.category, "%s: C CLI error: %s" % (v.case_id, " ".join(parts)))
            continue
        exp_words = v.expected_words
        n = len(exp_words)
        exp_hex = " ".join("0x%08x" % w for w in exp_words)
        exp_le = struct.pack("<%dI" % n, *exp_words).hex()
        exp_type = (exp_words[0] >> 8) & 0xFF
        exp_nwords = n
        sc_type = v.sc["type"]
        if exp_type == 0x81 and v.write_back:
            exp_f10_after = (v.sc["f10"] | (0x4004 if v.last else 0x2000)) & 0xFFFFFFFF
        else:
            exp_f10_after = v.sc["f10"] & 0xFFFFFFFF
        exp_flags = ((1 if v.last else 0) | (2 if (exp_type == 0x81 and v.write_back) else 0)
                     | (4 if n == 7 else 0)) & 0xFFFFFFFF
        # sanity: expected type must follow the P1.3 kind selection rule
        if sc_type == 3 and exp_type != 0x87:
            stats.fail(v.category, "%s: model type sanity failed" % v.case_id)
        got_nwords = parts[2]
        got_type = parts[3]
        got_hex = " ".join(parts[4:4 + n])
        got_le = parts[4 + n]
        got_f10_after = parts[5 + n]
        got_flags = parts[6 + n]
        problems = []
        if got_nwords != str(exp_nwords):
            problems.append("nwords C=%s model=%d" % (got_nwords, exp_nwords))
        if int(got_type, 16) != exp_type:
            problems.append("msg_type C=%s model=0x%02x" % (got_type, exp_type))
        if got_hex != exp_hex:
            problems.append("hex C=[%s] model=[%s]" % (got_hex, exp_hex))
        if got_le != exp_le:
            problems.append("LE bytes C=%s model=%s" % (got_le, exp_le))
        if int(got_f10_after, 16) != exp_f10_after:
            problems.append("f10_after C=%s model=0x%08x" % (got_f10_after, exp_f10_after))
        if int(got_flags, 16) != exp_flags:
            problems.append("flags C=%s model=0x%x" % (got_flags, exp_flags))
        if problems:
            stats.fail(v.category, "%s (%s): %s" % (v.case_id, v.source, "; ".join(problems)))
        else:
            stats.ok(v.category)


# Hard-coded literal expectations copied from the P1.3 A3 report/output artifact
# (evidence/tool_outputs/protocol_f34_golden.json: f34_gate and matrix entries).
# They are intentionally NOT generated by the C model OR by the live P1.3 model
# call; both implementations are checked against these literals.
LITERAL_REPORT_GOLDEN = [
    (
        "literal_gate_core_b25_true",
        base_sc(type=3, f10=0x0001, f14=0x1234, f18=0x0100, f1c=0xCAFEBABE,
                f30=0x55667788, f34=0x99AABBCC, f80=0),
        1, 0x123, 0, 0x123456789, 0x0A, 7, 0, 1,
        [0x12328707, 0x00400001, 0xCAFEBABE, 0x0123450A, 0x00005234, 0x55667788, 0x99AABBCC],
        "P1.3 protocol_f34_golden.json f34_gate.core_b25_true",
    ),
    (
        "literal_gate_core_b25_false",
        base_sc(type=3, f10=0x0001, f14=0x1234, f18=0x0100, f1c=0xCAFEBABE,
                f30=0x55667788, f34=0x99AABBCC, f80=0),
        1, 0x123, 0, 0x123456789, 0x0A, 6, 0, 1,
        [0x12328706, 0x00400001, 0xCAFEBABE, 0x0123450A, 0x00005234, 0x55667788],
        "P1.3 protocol_f34_golden.json f34_gate.core_b25_false",
    ),
    (
        "literal_matrix_k3_last0_w7",
        base_sc(type=3, f10=0x0007, f14=0x7234, f18=0x1234, f1c=0x11223344,
                f30=0xA5A50001, f34=0xBEEF0002, f80=0),
        1, 0xABC, 1, 0x12345600, 0x0A, 7, 0, 0,
        [0xABC38707, 0x048D0007, 0x11223344, 0x0012340A, 0x00005234, 0xA5A50001, 0xBEEF0002],
        "P1.3 protocol_f34_golden.json matrix[1] (kind3,last=false,7w)",
    ),
    (
        "literal_matrix_k4_last1_w7",
        base_sc(type=4, f10=0x0007, f14=0x7234, f18=0x1234, f1c=0x11223344,
                f30=0xA5A50001, f34=0xBEEF0002, f80=0),
        1, 0xABC, 1, 0x12345600, 0x0A, 7, 1, 0,
        [0xABC38807, 0x02464007, 0x11223344, 0x0012340A, 0x00007234, 0xA5A50001, 0xBEEF0002],
        "P1.3 protocol_f34_golden.json matrix[7] (kind4,last=true,7w)",
    ),
    (
        "literal_matrix_k1_last0_w7",
        base_sc(type=1, f10=0x0007, f14=0x7234, f18=0x1234, f1c=0x11223344,
                f30=0xA5A50001, f34=0xBEEF0002, f80=0),
        1, 0xABC, 1, 0x12345600, 0x0A, 7, 0, 0,
        [0xABC38107, 0x048D2007, 0x11223344, 0x0012340A, 0x00007234, 0xA5A50001, 0xBEEF0002],
        "P1.3 protocol_f34_golden.json matrix[9] (kind1,last=false,7w)",
    ),
]


def check_literal_report_goldens(c_cli: Path, model: Any, stats: CheckStats) -> None:
    """Compare literals from the P1.3 report artifact with the P1.3 model and C."""
    vectors: List[Vector] = []
    for (cid, sc, idx, fence, channel, x0, caller, wf, last, wb, words, source) in \
            LITERAL_REPORT_GOLDEN:
        # 1) live P1.3 model must also reproduce the hard-coded report literal.
        m = model.build_command_message(dict(sc), idx, fence, channel, x0, caller,
                                        core_b25=(wf == 7), last=bool(last),
                                        write_back=bool(wb))
        if [int(x) & 0xFFFFFFFF for x in m] != words:
            stats.fail("report_literal", "%s: P1.3 model != hard-coded report literal" % cid)
        # 2) C clean-room encoder is compared verbatim with the same literal.
        vectors.append(Vector(cid, "report_literal", dict(sc), idx, fence, channel, x0,
                              caller & 0xFF, wf, last, wb, list(words), source))
    compare_vectors(c_cli, vectors, stats)


def check_init_vectors(c_cli: Path, model: Any, cases: List[Tuple[str, Tuple[int, int, int]]],
                       stats: CheckStats) -> None:
    lines = ["%s %x %x %x" % (cid, a, b, c) for cid, (a, b, c) in cases]
    proc = subprocess.run([str(c_cli), "--init"], input="\n".join(lines) + "\n",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        stats.fail("init_message", "C CLI --init failed: %s" % proc.stderr)
        return
    got = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            got[parts[0]] = parts
    for cid, (a, b, c) in cases:
        exp = model.build_init_message(a, b, c)
        exp_hex = " ".join("0x%08x" % w for w in exp)
        parts = got.get(cid)
        if parts is None or len(parts) < 7 or parts[1] != "OK":
            stats.fail("init_message", "%s: bad C output %s" % (cid, parts))
            continue
        actual_hex = " ".join(parts[2:7])
        if actual_hex != exp_hex:
            stats.fail("init_message", "%s: C=[%s] model=[%s]" % (cid, actual_hex, exp_hex))
        else:
            stats.ok("init_message")


def check_classify_vectors(c_cli: Path, model: Any, cases: List[Tuple[str, List[int]]],
                           stats: CheckStats) -> None:
    lines = []
    for cid, words in cases:
        lines.append(" ".join([cid, "%x" % len(words)] + ["%x" % (w & 0xFFFFFFFF) for w in words]))
    proc = subprocess.run([str(c_cli), "--classify"], input="\n".join(lines) + "\n",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        stats.fail("fw_classification", "C CLI --classify failed: %s" % proc.stderr)
        return
    got = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            got[parts[0]] = parts
    for cid, words in cases:
        r = model.classify_fw_message(words)
        exp_kind = r["kind"]
        exp_id = 0xFFFFFFFF if r["msg_id"] is None else int(r["msg_id"]) & 0xFFFFFFFF
        exp_res = int(r["result_code"]) & 0xFFFFFFFF
        if exp_kind == "completion":
            exp_detail = COMPLETION_DETAIL[r["detail"]]
            exp_flags = int(words[2]) & 0xFFFFFFFF
        else:
            exp_detail = 0xFFFFFFFF
            exp_flags = 0
        parts = got.get(cid)
        if parts is None or len(parts) < 7 or parts[1] != "OK":
            stats.fail("fw_classification", "%s: bad C output %s" % (cid, parts))
            continue
        problems = []
        if parts[2] != exp_kind:
            problems.append("class C=%s model=%s" % (parts[2], exp_kind))
        if int(parts[3], 16) != exp_id:
            problems.append("msg_id C=%s model=0x%08x" % (parts[3], exp_id))
        if int(parts[4], 16) != exp_res:
            problems.append("result C=%s model=0x%x" % (parts[4], exp_res))
        if int(parts[5], 16) != exp_detail:
            problems.append("detail C=%s model=0x%x" % (parts[5], exp_detail))
        if int(parts[6], 10) != exp_flags:
            problems.append("flags C=%s model=0x%x" % (parts[6], exp_flags))
        if problems:
            stats.fail("fw_classification", "%s: %s" % (cid, "; ".join(problems)))
        else:
            stats.ok("fw_classification")


def check_provenance(c_cli: Path, stats: CheckStats) -> None:
    proc = subprocess.run([str(c_cli), "--provenance"], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        stats.fail("provenance", "C CLI --provenance failed: %s" % proc.stderr)
        return
    prov_line = None
    fields: Dict[str, Dict[str, int]] = {}
    words: Dict[str, Dict[str, int]] = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "provenance":
            prov_line = line
        elif parts[0] == "field" and len(parts) >= 9:
            fields[parts[1]] = {kv.split("=")[0]: int(kv.split("=")[1], 0) for kv in parts[2:]}
        elif parts[0] == "word" and len(parts) >= 8:
            words[parts[1]] = {kv.split("=")[0]: int(kv.split("=")[1], 0) for kv in parts[2:]}
    if prov_line is None or "1=P1.3-VERIFIED" not in prov_line or "4=UNCONFIRMED" not in prov_line:
        stats.fail("provenance", "provenance names line missing/altered: %r" % prov_line)
    else:
        stats.ok("provenance_names")
    if set(fields) != set(EXPECTED_FIELDS):
        stats.fail("provenance", "field set mismatch: C=%s" % sorted(fields))
    for name, (subcmd, payload, msg, size) in EXPECTED_FIELDS.items():
        f = fields.get(name)
        if f is None:
            stats.fail("provenance", "missing field %s" % name)
            continue
        bad = []
        if f.get("subcmd") != subcmd:
            bad.append("subcmd=0x%x != 0x%x" % (f.get("subcmd", -1), subcmd))
        if f.get("payload") != payload:
            bad.append("payload=0x%x != 0x%x" % (f.get("payload", -1), payload))
        if f.get("msg") != msg:
            bad.append("msg=%d != %d" % (f.get("msg", -999), msg))
        if f.get("wire_size") != size:
            bad.append("wire_size=%d != %d" % (f.get("wire_size", -1), size))
        if f.get("offset_prov") != PROV["P1.3-VERIFIED"]:
            bad.append("offset_prov != P1.3-VERIFIED")
        if f.get("transform_prov") != PROV["P1.3-VERIFIED"]:
            bad.append("transform_prov != P1.3-VERIFIED")
        if f.get("semantics_prov") != PROV["UNCONFIRMED"]:
            bad.append("semantics_prov != UNCONFIRMED")
        if bad:
            stats.fail("provenance", "field %s: %s" % (name, "; ".join(bad)))
        else:
            stats.ok("provenance_field_" + name)
    if set(words) != set(EXPECTED_WORDS):
        stats.fail("provenance", "word set mismatch: C=%s" % sorted(words))
    for name, (idx, off, in6, in7) in EXPECTED_WORDS.items():
        w = words.get(name)
        if w is None:
            stats.fail("provenance", "missing word %s" % name)
            continue
        bad = []
        if w.get("index") != idx:
            bad.append("index=%s != %d" % (w.get("index"), idx))
        if w.get("offset") != off:
            bad.append("offset=0x%x != 0x%x" % (w.get("offset", -1), off))
        if w.get("in6") != in6:
            bad.append("in6=%s != %d" % (w.get("in6"), in6))
        if w.get("in7") != in7:
            bad.append("in7=%s != %d" % (w.get("in7"), in7))
        if w.get("layout_prov") != PROV["P1.3-VERIFIED"]:
            bad.append("layout_prov != P1.3-VERIFIED")
        if w.get("semantics_prov") != PROV["UNCONFIRMED"]:
            bad.append("semantics_prov != UNCONFIRMED")
        if bad:
            stats.fail("provenance", "word %s: %s" % (name, "; ".join(bad)))
        else:
            stats.ok("provenance_word_" + name)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--p13-model", default=str(P13_DEFAULT_MODEL),
                    help="read-only path to P1.3 d5500_protocol_model.py")
    ap.add_argument("--c-cli", default=None,
                    help="prebuilt protocol_vector_cli binary (default: compile into /tmp)")
    ap.add_argument("--json", action="store_true", help="emit JSON summary")
    args = ap.parse_args(argv)

    stats = CheckStats()
    workdir: Optional[Path] = None
    try:
        model_path = Path(args.p13_model)
        model, model_sha = load_p13_model(model_path)
        tmp_root = Path("/tmp/cine_hevc_p2")
        tmp_root.mkdir(parents=True, exist_ok=True)
        workdir = Path(tempfile.mkdtemp(prefix="protocol_offline_", dir=str(tmp_root)))
        if args.c_cli:
            c_cli = Path(args.c_cli)
            if not c_cli.is_file():
                raise SetupError("--c-cli not found: %s" % c_cli)
            cli_note = "prebuilt: %s" % c_cli
        else:
            c_cli = compile_c_cli(P2_ROOT, workdir)
            cli_note = "compiled: %s (clang -std=c11 -Wall -Wextra -Werror)" % c_cli

        vectors, classify_cases, init_cases = build_vectors(model, stats)
        compare_vectors(c_cli, vectors, stats)
        check_literal_report_goldens(c_cli, model, stats)
        check_init_vectors(c_cli, model, init_cases, stats)
        check_classify_vectors(c_cli, model, classify_cases, stats)
        check_provenance(c_cli, stats)

        # P1.3 model must remain byte-identical after the whole run.
        after_sha = hashlib.sha256(model_path.read_bytes()).hexdigest()
        if after_sha != model_sha:
            stats.fail("readonly_p13_model", "P1.3 model hash changed during run")
        else:
            stats.ok("readonly_p13_model")

        ok = not stats.failures and stats.checked == stats.passed
        result = {
            "ok": ok,
            "p13_model": str(model_path),
            "p13_model_sha256": model_sha,
            "p13_model_sha256_expected": P13_EXPECTED_SHA256,
            "p13_model_readonly_hash_unchanged": after_sha == model_sha,
            "c_cli": cli_note,
            "vectors": len(vectors),
            "categories": stats.categories,
            "checks_total": stats.checked,
            "checks_passed": stats.passed,
            "failures": stats.failures,
            "unconfirmed_fields": list(UNCONFIRMED_FIELDS),
            "scope": "offline_wire_format_cross_check_only",
            "interpretation": "C encoder == read-only P1.3 wire-format model + hard-coded "
                              "report literals; internal cross-implementation consistency of "
                              "the Host->MTX wire format only. NOT firmware acceptance, NOT "
                              "hardware feasibility, NOT HEVC conformance, NOT pixel "
                              "correctness, NOT a progress metric. All firmware semantics "
                              "remain UNCONFIRMED.",
            "note": "Offline wire-model cross-check only: does NOT prove DEVA firmware "
                    "acceptance, hardware execution or pixel correctness.",
        }
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print("D5500 protocol offline golden-vector cross-check "
                  "(READ-ONLY P1.3 model vs C clean-room model)")
            print("  P1.3 model : %s" % model_path)
            print("  P1.3 sha256: %s (expected %s) %s" % (
                model_sha, P13_EXPECTED_SHA256,
                "MATCH" if model_sha == P13_EXPECTED_SHA256 else "MISMATCH"))
            print("  C vector CLI: %s" % cli_note)
            for cat in sorted(stats.categories):
                total = stats.categories[cat]
                bad = sum(1 for f in stats.failures if f.startswith("[%s]" % cat))
                print("  [%s] %s: %d/%d checks" % ("PASS" if bad == 0 else "FAIL", cat,
                                                   total - bad, total))
            if stats.failures:
                print("  failures:")
                for f in stats.failures:
                    print("    - " + f)
            print("  unconfirmed (P1.3 [U]/EXTERNAL, NOT facts; C provenance semantics=UNCONFIRMED):")
            for item in UNCONFIRMED_FIELDS:
                print("    - " + item)
            print("  SCOPE: offline wire-format cross-check ONLY. %d/%d checks mean the C clean-room "
                  "encoder reproduced the read-only P1.3 Python model bytes and hard-coded report "
                  "literals for the listed inputs (cross-implementation consistency of Host->MTX "
                  "wire format)." % (stats.passed, stats.checked))
            print("         NOT DEVA firmware acceptance, NOT D5500 hardware feasibility, NOT HEVC "
                  "conformance, NOT pixel correctness, NOT a progress metric; all firmware field "
                  "semantics remain UNCONFIRMED.")
            print("  RESULT: %s (%d/%d checks; C hex compared verbatim with P1.3 model output)" % (
                "PASS" if ok else "FAIL", stats.passed, stats.checked))
            print("  note: offline wire-model check only; does NOT prove firmware acceptance, "
                  "hardware execution or pixel correctness.")
        return 0 if ok else 1
    except SetupError as exc:
        if args.json:
            print(json.dumps({"ok": False, "setup_error": str(exc)}, ensure_ascii=False, indent=2))
        else:
            print("SETUP ERROR: %s" % exc, file=sys.stderr)
        return 2
    finally:
        if workdir is not None and args.c_cli is None:
            shutil.rmtree(str(workdir), ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
