#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D5500/DEVA Host<->MTX protocol data model, validator and offline simulator.

Grounded in P1.1 verified disassembly of AppleD5500 (iOS 11.4.1, 165.5) and in
public TI/Imagination `img-vxe-vxd` (vxd-dec) sources (URLs in SOURCES below).
Apple and Linux constants are kept in SEPARATE namespaces on purpose: a Linux
constant is never treated as an Apple-verified constant.

P1.3 A3 T0.3 revision (see ../revision_record.md and
../03a-协议模型f34修订与反证测试报告.md):
  * 7-word command messages now carry f34 ([subcmd+0x34] = payload+0x28) in w6
    (msg+0x18); the old model left w6 = 0 and its NOTE claimed f34 needed an
    8th word.
  * kind 0x88 / 0x81 no longer OR last/more flags into w4 (msg+0x10): the
    disassembly writes raw f14 there and places the flag in w1[15:0] (msg+0x04).
  * the condition that selects 0x4004 is `w25 == 0` (LAST sub-command of a
    submission), not "first"; the parameter is now `last`.
  * the `f80 == 1` "+0xf" store to msg+0x0c is immediately overwritten by the
    caller byte at 0x6793b2c and has no wire effect.
  * the context/address word at msg+0x0c is ((val >> 8) & 0xffffff00) |
    caller_byte (the old model shifted the value the wrong way by 8 bits).
  * three coordinate systems are now named explicitly: subcmd header-relative
    (`subcmd+NN`, x23 in disasm), payload-relative (`payload+MM = subcmd+NN-0xc`)
    and wire message-relative (`msg+KK`, word w_i at msg+4*i).

No device access; pure offline Python 3 stdlib.  Run with:
    python3 -I d5500_protocol_model.py selfcheck
    python3 -I d5500_protocol_model.py compare-linux
    python3 -I d5500_protocol_model.py simulate
    python3 -I d5500_protocol_model.py descriptor --kext <path>
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Sequence, Tuple

SOURCES = {
    "apple_disasm": "P1.1 evidence: evidence/verification/ios11_kext_full.disasm.txt "
                    "(AppleD5500 165.5, SHA-256 ef9213d7...da1a) + P1.1 driver/firmware reports",
    "linux_fw_interface": "https://raw.githubusercontent.com/TexasInstruments/img-vxe-vxd/HEAD/decoder/fw_interface.h "
                          "(accessed 2026-12-16 via WebFetch; mirror of https://git.ti.com/cgit/multimedia/img-vxe-vxd/)",
    "linux_vxd_pvdec": "https://raw.githubusercontent.com/TexasInstruments/img-vxe-vxd/HEAD/decoder/vxd_pvdec.c (accessed 2026-12-16)",
    "linux_pvdec_regs": "https://raw.githubusercontent.com/TexasInstruments/img-vxe-vxd/HEAD/decoder/vxd_pvdec_regs.h (accessed 2026-12-16)",
    "linux_fw_msg": "https://raw.githubusercontent.com/TexasInstruments/img-vxe-vxd/HEAD/decoder/img_vdec_fw_msg.h (accessed 2026-12-16)",
    "linux_hevcfw": "https://raw.githubusercontent.com/TexasInstruments/img-vxe-vxd/HEAD/decoder/hevcfw_data.h "
                    "(via LKML patch 14/30 summary; accessed 2026-12-16)",
    "ti_sdk_doc": "https://github.com/texasinstruments/processor-sdk-doc/blob/master/source/linux/"
                  "Foundational_Components_Multimedia_D5520_VXE384.rst (accessed 2026-12-16)",
}

# ===========================================================================
# 1. Apple iOS 11.4.1 verify-derived namespace
# ===========================================================================
APPLE = {
    "version": "AppleD5500-165.5 / iOS 11.4.1 15G77 (verified from P1.1 disassembly)",
    # MMIO registers used by the Host<->MTX path (offsets from PVDEC register base)
    "registers": {
        "MTX_KICK_DOORBELL": 0x0088,   # SendMessage: write 1 (0x679fa08..0x679fa14)
        "MTX_START": 0x0200,           # LoadFirmwareAndStartCore: write 1 (0x679fe6c)
        "MTX_CTRL": 0x1000,            # RMW mask 0xfffefffe; bit0<-core[0xa0], bit16<-core[0x25] (0x679f554..0x679f578); legacy name "MMU control" obsolete (03a §8 E3)
        "VLR_BASE": 0x2000,            # comms window base; slots = 0x2000 + base + 4*idx
        "FW_STATUS": 0x2000,           # read after doorbell / fw buffer alloc
        "FW_MTXPC_OR_FAULT": 0x200C,   # read in ProcessFWMessages REATTEMPT_SINGLEPIPE path
        "FW_SIGNATURE": 0x2014,        # poll == 0xA5A5A5A5 (FirmwareReadyCheck 0x679f784)
        "TO_HOST_BUF_CFG": 0x2018,     # hi16 = slot base, lo16 = ring length (MTX->Host)
        "TO_HOST_RD_IDX": 0x201C,      # host read index (Fw2HostDequeue)
        "TO_HOST_WR_IDX": 0x2020,      # firmware write index (poll side)
        "TO_MTX_BUF_CFG": 0x2024,      # hi16 = slot base, lo16 = ring length (Host->MTX)
        "TO_MTX_RD_IDX": 0x2028,       # firmware read index
        "FW_FLAGS": 0x202C,            # InitMessageBuffers write (0x679f548)
        "TO_MTX_WR_IDX": 0x2030,       # host write index (SendMessage)
        "PIXEL_CLK_ENA_ALIAS": 0x4020, # postboot wrapper write 0x20000 (0x67929b10 path)
        "CORE_MAN_CLK_ENA": 0x0440,    # handshake helper 0x679fd18 / 0x6799500
        "HOST_INT_ENA": 0x0418,        # postboot wrapper write 0x100000 (0x679fa18)
        "PIPE_SELECT": 0x0460,         # per-pipe 0x460 = i+1 (0x679fd18, InitMessageBuffers)
        "CORE_PROC_DEBUG": 0x0500,     # CoreInit reads MTX memory geometry (0x679fa7c)
        "CORE_INT_STAT": 0x0410,       # FirmwareInterruptHandler reads (0x67a0080)
        "PIXEL_PIPE_REGS": (0x4060, 0x4068, 0x4070, 0x4078),
        "UNMATCHED_INIT_REGS": (0x3030, 0x3038),
    },
    "fw_ready_magic": 0xA5A5A5A5,
    "fw_flags_init_value": 0x01003000 | 0x60,  # 0x01003060 base OR of InitMessageBuffers
    "fw_flags_alt_value": 0x01000000 | 0x60,
    "home_ring_rules": {
        "host_to_fw_free_formula": "free = (rd - wr - 1) mod ring_len; require free >= len",
        "mtx_to_host_record_max_bytes": 0xF0,
        "max_records_per_call": 0x70,
        "msg_len_mask": 0x7F,
    },
    "message_header": {
        "byte0": "size in 32-bit words & 0x7F",
        "byte1": "message type id",
        "init_msg_word0": 0x00008005,  # len=5, type=0x80
    },
    # Host->MTX command message wire layout (submitCommandInternal 0x67935e8).
    # Offsets: subcmd = sub-command record header (x23); payload = subcmd+0x0C;
    # msg = outgoing message buffer at sp+0xa8 (word w_i at msg+4*i).
    "command_message": {
        "source_function": "submitCommandInternal 0x67935e8 (P1.1 ios11_kext_full.disasm.txt lines 2404-2819)",
        "msg_buffer_stack_base": 0xA8,
        "msg_buffer_zero_bytes": 0x80,
        "subcmd_header_bytes": 0x0C,
        "word_byte_offsets": {"w0": 0x00, "w1": 0x04, "w2": 0x08, "w3": 0x0C,
                              "w4": 0x10, "w5": 0x14, "w6": 0x18},
        "nwords": {"base": 6, "delta": 1,
                   "selector": "[core+0x25] != 0 -> 7 words else 6; core = [driver+0x2e58]",
                   "instructions": ["0x67938dc..0x67938ec", "0x6793964..0x6793974",
                                    "0x6793a24..0x6793a34"]},
        "kind_selection": {"3": 0x87, "4": 0x88, "other": 0x81},
        "size_shift": {"0x81": 2, "0x87": 2, "0x88": 3},
        "flag_constants": {"last_flag": 0x4004, "more_flag": 0x2000,
                           "kind3_flag32_mask": 0x6000, "kind3_flag32_or": 0x4000},
        "field_map_subcmd_payload_msg": {
            "f10": [0x10, 0x04, 0x04],   # u16; kind-specific OR; 0x81 writes back to subcmd+0x10
            "f14": [0x14, 0x08, 0x10],   # u32 w4; kind 3: (f14 & ~0x6000) | 0x4000; else raw
            "f18": [0x18, 0x0C, 0x06],   # u16 hi of w1 = (f18 >> 2 or >> 3) & 0xFFFF
            "f1c": [0x1C, 0x10, 0x08],   # u32 w2
            "f30": [0x30, 0x24, 0x14],   # u32 w5, both 6- and 7-word messages
            "f34": [0x34, 0x28, 0x18],   # u32 w6, 7-word messages only (core+0x25 != 0)
            "type": [0x58, 0x4C, None],  # kind selector
            "f80": [0x80, 0x74, None],   # 0x81-only read; +0xf store overwritten (no wire effect)
        },
        "ctx_word": "((helper([driver+0x2398]) >> 8) & 0xFFFFFF00) | (caller_byte & 0xFF); "
                    "low byte replaced at 0x6793a00 / 0x6793b2c",
        "flag_last_condition": "w25 == 0: w25 starts at [ctx+0x44]-1 (0x679382c/0x6793858) "
                               "and decrements per sub-command (0x6793b84) -> LAST sub-command",
        "write_back": "kind 0x81 writes (f10 | cond) back to [subcmd+0x10] at 0x6793b30..0x6793b3c",
        "unconfirmed": [
            "helper 0x67d0b70 (bl 0x67939f4 / 0x6793b0c) is outside the P1.1 disassembly dump "
            "(ends 0x67d0a40); return value treated as opaque 64-bit context value",
            "caller_byte is arg x3 (0x6793614 mov x27,x3); its semantic name is not locally verified",
            "f10/f14/f18/f1c/f30/f34/f80 firmware meanings are not verified",
        ],
    },
    "host_to_fw_types": {
        0x80: "INIT (InitMessageBuffers 5-word message)",
        0x81: "decode variant selected when subcmd[0x58] not in {3,4}",
        0x87: "decode variant selected when subcmd[0x58] == 3",
        0x88: "decode variant selected when subcmd[0x58] == 4",
    },
    "fw_to_host_types": {
        0xC0: "completion",
        0xC7: "FW_DEVA_PANIC",
        0xC6: "contiguity warning (1<<0 not in mask)",
    },
    "fw_error_range": (0xC6, 0xE4),        # inclusive; ProcessFWMessages sub #0xc6; cmp #0x1e
    "fw_error_mask": 0x78007800,           # 1<<(id-0xC6) & mask != 0 -> recognized error id
    "fw_recognized_error_ids": [0xD1, 0xD2, 0xD3, 0xD4, 0xE1, 0xE2, 0xE3, 0xE4],
    "result_codes": {"completed": 0x100, "panic": 0x8010, "unknown": 0x10},
    "completion_flag_bits": {
        0x18000000: "fault mask (completion after core reset / fault check)",
        0x08000000: "error detected ENT (Linux name FW_DEVA_ERROR_DETECTED_ENT)",
        0x10000000: "error detected PIX (Linux name FW_DEVA_ERROR_DETECTED_PIX)",
        0x00010000: "flag tested in panic detail path (Linux: FW_DEVA_VC1_SKIPPED_PICTURE)",
        0x80000000: "REATTEMPT_SINGLEPIPE -> read reg 0x200c",
    },
    "command_buffer": {
        "container_word0": 0x80000007,
        "container_magic_offset": 0x08,
        "container_magic": 0xABCDEFAB,
        "container_type_offset": 0x58,
        "container_types": (3, 4),
        "subcmd_hdr_size": 0x0C,
        "subcmd_magic": 0xABCDEFAB,
        "space_check": "write_off + payload_len + 0xC >= capacity -> 'No space in command buffer'",
        "slice_subcmd_opcode": 0x80000007,
        "slice_subcmd_len": 0x78,
    },
    "limits": {
        "VPS_SLOTS": 1,
        "VPS_BYTES": 0x278,
        "SPS_SLOTS": 16,
        "SPS_STRIDE": 0x4898,
        "PPS_SLOTS": 64,
        "PPS_STRIDE": 0x25C8,
        "RPS_PER_SPS": 65,
        "RPS_STRIDE": 0xAC,
        "HEVC_MAX_DPB": 16,
        "DPB_MAX_BUF_PLUS_BACK": 0x16,   # 22
        "MAX_SLICES": 0xF0,              # 240 (idx 0..0xef)
        "SURFACE_TABLE_POINTERS": 129,   # 0x408 / 8; index <= 0x80
        "RELEASE_QUEUE_DEPTH": 32,       # base+0x150 count > 0x1f rejected
        "CMD_POOL_DEPTH": 8,             # pool index mod 8 (0x90-byte descriptors)
        "CMD_CTX_DEPTH": 8,              # 0xb00 contexts, index mod 8
    },
}

# ===========================================================================
# 2. Linux TI/Imagination vxd-dec (img-vxe-vxd) namespace — foreign reference
# ===========================================================================
LINUX = {
    "version": "TexasInstruments/img-vxe-vxd (out-of-tree; LKML 2021-08-18 series 00/30..29/30) — NOT Apple",
    "comm_offsets_dw": {
        "FW_STATUS": 0x00, "TASK_STATUS": 0x04, "FW_ID": 0x08, "FW_MTXPC": 0x0C,
        "MSG_COUNTER": 0x10, "SIGNATURE": 0x14, "TO_HOST_BUF_SIZE_AND_OFFSET": 0x18,
        "TO_HOST_RD_INDEX": 0x1C, "TO_HOST_WRT_INDEX": 0x20,
        "TO_MTX_BUF_SIZE_AND_OFFSET": 0x24, "TO_MTX_RD_INDEX": 0x28,
        "FLAGS": 0x2C, "TO_MTX_WRT_INDEX": 0x30, "STATE_BUF_SIZE_AND_OFFSET": 0x34,
        "FW_MMU_REPORT": 0x38,
    },
    "block_offsets": {
        "MTX_CORE": 0x0000, "PVDEC_CORE": 0x0400, "VIDEO_BUS4_MMU": 0x1000,
        "VLR": 0x2000, "PVDEC_PIXEL": 0x4000, "MSVDX_VDMC": 0x6800,
        "DMAC": 0x6A00, "PVDEC_TEST": 0xFF00,
    },
    "named_registers": {
        "MTX_KICKI": 0x0088, "MTX_SOFT_RESET": 0x0200,
        "PVDEC_CORE_PVDEC_INT_STAT": 0x0410,
        "PVDEC_CORE_PVDEC_INT_CLEAR": 0x0414,
        "PVDEC_CORE_PVDEC_HOST_INT_ENA": 0x0418,
        "PVDEC_CORE_PVDEC_MAN_CLK_ENA": 0x0440,
        "PVDEC_CORE_PVDEC_HOST_PIPE_SELECT": 0x0460,
        "PVDEC_CORE_PROC_DEBUG": 0x0500,
        "PIXEL_MAN_CLK_ENA": 0x4020,
        "VIDEO_BUS4_MMU_BLOCK_BASE": 0x1000,  # Linux block base only; Apple 0x1000 is MTX_CTRL, NOT "MMU control" (03a §8 E3)
        "VLR_OFFSET": 0x2000,
    },
    "fw_ready_signature": 0xA5A5A5A5,
    "msg_size_mask": 0x7F,
    "msg_type_offset": 0x01,
    "trans_id_offset": 0x08,
    "msg_type_bases": {"HOSTMTX": 0x80, "MTXHOST": 0xC0, "PADDING": 0x00},
    "host_to_mtx_enum": {
        0x80: "FW_DEVA_INIT", 0x81: "FW_DEVA_DECODE_FE", 0x82: "FW_DEVA_RES_0",
        0x83: "FW_DEVA_RES_1", 0x84: "FW_DEVA_DECODE_BE", 0x85: "FW_DEVA_HOST_BE_OPP",
        0x86: "FW_DEVA_DEBLOCK", 0x87: "FW_DEVA_INTRA_OOLD", 0x88: "FW_DEVA_ENDFRAME",
        0x89: "FW_DEVA_PARSE", 0x8A: "FW_DEVA_PARSE_FRAGMENT", 0x8B: "FW_DEVA_BEGINFRAME",
    },
    "mtx_to_host_compat_enum": {
        0xC0: "FW_DEVA_COMPLETED", 0xC1: "FW_DEVA_PANIC", 0xC2: "FW_ASSERT",
        0xC3: "FW_PERF", 0xC4: "FW_VXD_EMPTY_COMPL", 0xC5: "FW_DEC_REQ_RECEIVED",
        0xC6: "FW_SO",
    },
    "mtx_to_host_noncompat_enum": {
        0xC0: "FW_DEVA_COMPLETED", 0xC1: "FW_DEVA_RES_2", 0xC2: "FW_DEVA_RES_3",
        0xC3: "FW_DEVA_RES_4", 0xC4: "FW_DEVA_RES_5", 0xC5: "FW_DEVA_RES_6",
        0xC6: "FW_DEVA_CONTIGUITY_WARNING", 0xC7: "FW_DEVA_PANIC",
        0xC8: "FW_DEVA_RES_7", 0xC9: "FW_DEVA_RES_8",
    },
    "signature_ids": {"FW_DEVA_SIGNATURES_LEGACY": 0xD0, "FW_DEVA_SIGNATURES_HEVC": 0xE0},
    "decode_flags": {
        0x00000001: "FW_DEVA_RENDER_IS_FIRST_SLICE", 0x00000004: "FW_DEVA_RENDER_IS_LAST_SLICE",
        0x00002000: "FW_DEVA_RENDER_NO_RESPONSE_MSG", 0x00004000: "FW_DEVA_RENDER_HOST_INT",
        0x00010000: "FW_DEVA_VC1_SKIPPED_PICTURE",
        0x08000000: "FW_DEVA_ERROR_DETECTED_ENT", 0x10000000: "FW_DEVA_ERROR_DETECTED_PIX",
        0x80000000: "REATTEMPT_SINGLEPIPE",
    },
    "hevc_limits": {
        "HEVC_MAX_VPS_COUNT": 16, "HEVC_MAX_SPS_COUNT": 16, "HEVC_MAX_PPS_COUNT": 64,
        "HEVCFW_MAX_NUM_REF_PICS": 16, "HEVCFW_MAX_NUM_ST_REF_PIC_SETS": 65,
        "HEVCFW_MAX_NUM_LT_REF_PICS": 32, "HEVCFW_MAX_NUM_SUBLAYERS": 7,
        "HEVCFW_MAX_TILE_COLS": 20, "HEVCFW_MAX_TILE_ROWS": 22, "HEVCFW_MAX_CHROMA_QP": 6,
        "HEVCFW_MAX_DPB_SIZE": 16,
    },
    "fw_msg_fields": {
        "GENMSG_MSG_SIZE": (0x0000, 0x7F), "GENMSG_MSG_TYPE": (0x0001, 0xFF),
        "GENMSG_TRANS_ID": (0x0008, 0xFFFFFFFF),
        "DECODE_MSG_ID": (0x0002, 0xFFFF), "DECODE_TRANS_ID": (0x0008, 0xFFFFFFFF),
        "DECODE_FLAGS": (0x000C, 0xFFFF), "DECODE_BUFFER_SIZE": (0x000E, 0xFFFF),
        "DECODE_CTRL_ALLOC_ADDR": (0x0010, 0xFFFFFFFF), "DECODE_OPERATING_MODE": (0x0018, 0xFFFFFFFF),
        "COMPLETED_ERROR_FLAGS": (0x000C, 0xFFFF), "PANIC_ERROR_INT": (0x000C, 0xFFFFFFFF),
    },
    "fw_defaults": {
        "FWFLAG_DISABLE_COREWDT_TIMERS": 0x01000000,
        "FWFLAG_DISABLE_AUTOCLOCKGATING": 0x00001000,
        "FWFLAG_DISABLE_IDLE_GPIO": 0x00002000,
        "FWFLAG_DISABLE_GENC_FLUSHING": 0x00800000,
        "FWFLAG_DISABLE_AUTONOMOUS_RESET": 0x00000040,
        "FWFLAG_FORCE_FS_FLOW": 0x00000004,
        "FW_DEVA_PADDING": 0x00,
        "HEVC_CFG_MAX_H_FOR_PIPE_WAIT": 0xFFFF,
    },
}


# ===========================================================================
# 3. Firmware descriptor (40 bytes) parse / pack
# ===========================================================================
@dataclass
class FirmwareDescriptor:
    version_ptr: int
    date_ptr: int
    min_mtx_mem: int
    fw_size: int
    fw_ptr: int
    flags: int
    fw_id: int

    FMT = "<QQIIQII"

    @classmethod
    def parse(cls, raw: bytes) -> "FirmwareDescriptor":
        if len(raw) != 40:
            raise ValueError("descriptor must be 40 bytes, got %d" % len(raw))
        return cls(*struct.unpack(cls.FMT, raw))

    def pack(self) -> bytes:
        return struct.pack(self.FMT, self.version_ptr, self.date_ptr, self.min_mtx_mem,
                           self.fw_size, self.fw_ptr, self.flags, self.fw_id)

    def check_consumed_flags(self) -> bool:
        # GetFirmwareDescriptor: requires (flags & 0x4000000)==0x4000000 and low bit clear;
        # then sets bit31 before returning.
        return (self.flags & 0x04000000) == 0x04000000 and (self.flags & 0x80000001) == 0

    def size_words(self) -> int:
        return self.fw_size >> 2


# ===========================================================================
# 4. Message framing / classification
# ===========================================================================
def frame_header(msg_type: int, words: Sequence[int]) -> int:
    """word0 = (type << 8) | (len & 0x7F). Used for 0x80/0x81/0x87/0x88 messages."""
    if not 0 <= len(words) <= 0x7F:
        raise ValueError("message length %d does not fit 7 bits" % len(words))
    return ((msg_type & 0xFF) << 8) | (len(words) & 0x7F)


def msg_type_of(words: Sequence[int]) -> int:
    return (words[0] >> 8) & 0xFF


def msg_len_of(words: Sequence[int]) -> int:
    return words[0] & 0x7F


def validate_message(words: Sequence[int]) -> List[str]:
    errs = []
    if not words:
        return ["empty message"]
    n = msg_len_of(words)
    if n != len(words):
        errs.append("word0 length field %d != actual words %d" % (n, len(words)))
    if not 1 <= n <= 0x70:
        errs.append("length %d outside 1..0x70" % n)
    return errs


def build_init_message(fw_addr_word: int, mmu_size_or_reg: int, core_70: int) -> List[int]:
    """5-word init message (InitMessageBuffers 0x679f6c4..0x679f70c).

    word0 = 0x00008005 (type 0x80, size 5 words)
    word1 = [[core+0x28]+0x10]  (caller supplies low 32 bits)
    word2 = ((core+0xbc) >> 12) & 0xFFFF | ((core+0x70 & 0xFF) << 16)
    word3 = 0xFFFF0000, word4 = 0
    """
    word2 = ((mmu_size_or_reg >> 12) & 0xFFFF) | ((core_70 & 0xFF) << 16)
    return [0x00008005, fw_addr_word & 0xFFFFFFFF, word2, 0xFFFF0000, 0]


def classify_fw_message(words: Sequence[int]) -> dict:
    """Replicates ProcessFWMessages (0x67a0080 second half) classification."""
    if len(words) < 3:
        return {"kind": "too_short", "msg_id": None, "result_code": APPLE["result_codes"]["unknown"]}
    msg_id = (words[0] >> 8) & 0xFF
    lo, hi = APPLE["fw_error_range"]
    if lo <= msg_id <= hi:  # id in 0xC6..0xE4
        bit = 1 << (msg_id - lo)
        if bit & APPLE["fw_error_mask"]:
            return {"kind": "recognized_error", "msg_id": msg_id,
                    "result_code": APPLE["result_codes"]["completed"]}
        if msg_id == 0xC6:
            return {"kind": "contiguity_warning", "msg_id": msg_id,
                    "result_code": APPLE["result_codes"]["unknown"]}
        if msg_id == 0xC7:
            return {"kind": "panic", "msg_id": msg_id,
                    "result_code": APPLE["result_codes"]["panic"]}
        return {"kind": "unknown", "msg_id": msg_id,
                "result_code": APPLE["result_codes"]["unknown"]}
    if msg_id == 0xC0:
        flags = words[2] if len(words) > 2 else 0
        word3 = words[3] if len(words) > 3 else 0
        # ProcessFWMessages logic (0x67a03c4..0x67a04a8):
        #   flags & 0x18000000 == 0           -> normal completion
        #   bit28 (0x10000000) set & word3==0 -> "Completion after core reset"
        #   else                              -> "Completion with %s fault" (EP/PP)
        #   bit31 (0x80000000)                -> read reg 0x200c, REATTEMPT_SINGLEPIPE
        if (flags & 0x18000000) == 0:
            detail_kind = "normal_completion"
        elif (flags & 0x10000000) and word3 == 0:
            detail_kind = "completion_after_core_reset"
        else:
            detail_kind = "fault_with_ep_pp_label"
        if flags & 0x80000000:
            detail_kind = "reattempt_singlepipe"
        return {"kind": "completion", "msg_id": msg_id, "flags": flags,
                "detail": detail_kind,
                "result_code": APPLE["result_codes"]["completed"]}
    return {"kind": "unknown", "msg_id": msg_id,
            "result_code": APPLE["result_codes"]["unknown"]}


def build_completion_message(flags: int = 0, status_word: int = 0, aux: int = 0) -> List[int]:
    """FW->Host completion record observed layout (0xC0):
    word0 = (0xC0 << 8) | len, word1 = [0], word2 = flags (0x18000000/... tests),
    word3 = aux.  Exact field semantics beyond flags are not verified."""
    return [(0xC0 << 8) | 5, status_word & 0xFFFFFFFF, flags & 0xFFFFFFFF, aux & 0xFFFFFFFF, 0]


def build_panic_message(error_int: int = 0, fence: int = 0) -> List[int]:
    return [(0xC7 << 8) | 6, 0, 0, error_int & 0xFFFFFFFF, fence & 0xFFFFFFFF, 0]


# ===========================================================================
# 5. Ring buffers (Host->MTX and MTX->Host) using VLR comms header
# ===========================================================================
def encode_buf_cfg(slot_base_dw: int, ring_len_dw: int) -> int:
    """Linux: offset in bits 16..31, size in bits 0..15 (Apple reads hi16=base, lo16=len)."""
    if not (0 <= slot_base_dw <= 0xFFFF and 1 <= ring_len_dw <= 0xFFFF):
        raise ValueError("buf cfg fields must fit 16 bits (len >= 1)")
    return ((slot_base_dw & 0xFFFF) << 16) | (ring_len_dw & 0xFFFF)


def decode_buf_cfg(cfg: int) -> Tuple[int, int]:
    return (cfg >> 16) & 0xFFFF, cfg & 0xFFFF


class FifoRing:
    """Circular FIFO in the VLR window (slots at 0x2000 + slot_base + 4*idx)."""

    def __init__(self, slot_base_dw: int, ring_len_dw: int):
        if ring_len_dw < 2:
            raise ValueError("ring length must be >= 2")
        self.slot_base_dw = slot_base_dw
        self.ring_len_dw = ring_len_dw
        self.slots: List[int] = [0] * ring_len_dw
        self.wr = 0
        self.rd = 0

    def slot_reg(self, idx: int) -> int:
        return 0x2000 + self.slot_base_dw + 4 * idx

    def check_ptrs(self) -> None:
        if not (0 <= self.wr < self.ring_len_dw and 0 <= self.rd < self.ring_len_dw):
            raise ValueError("ring pointer out of range: rd=%d wr=%d len=%d"
                             % (self.rd, self.wr, self.ring_len_dw))

    def free_slots(self) -> int:
        """Replicates Recv_be2c (0x679fdfc): if rd > wr: rd-wr-1 else rd-wr+len-1."""
        self.check_ptrs()
        return (self.rd - self.wr - 1) % self.ring_len_dw

    def write_message(self, words: Sequence[int], strict: bool = True) -> bool:
        """Replicates SendMessage: len = words[0]&0x7f, require free>=len, write at wr, wrap."""
        n = msg_len_of(words)
        if len(words) != n:
            raise ValueError("length word %d != words %d" % (n, len(words)))
        if self.free_slots() < n:
            return False
        idx = self.wr
        for w in words:
            self.slots[idx] = w & 0xFFFFFFFF
            idx += 1
            if idx == self.ring_len_dw:
                idx = 0
        self.wr = idx
        self.check_ptrs()
        return True

    def read_message(self, max_bytes: int = 0xF0) -> Optional[List[int]]:
        """Replicates Fw2HostDequeue: count=word0&0x7f; require count < max_bytes>>2."""
        self.check_ptrs()
        if self.rd == self.wr:
            return None
        word0 = self.slots[self.rd]
        n = word0 & 0x7F
        if (max_bytes >> 2) <= n:
            raise ValueError("received oversize fw->host msg (%d words)" % n)
        if n == 0:
            raise ValueError("zero-length record")
        out = [word0]
        idx = (self.rd + 1) % self.ring_len_dw
        for _ in range(n - 1):
            out.append(self.slots[idx])
            idx = (idx + 1) % self.ring_len_dw
        self.rd = idx
        return out


# ===========================================================================
# 6. Command buffer model (hevcCmdBuf / submitCommandInternal)
# ===========================================================================
class CommandBufferError(Exception):
    pass


class CommandBuffer:
    """Host command buffer with {u32 opcode, u32 len, u32 0xABCDEFAB} sub-commands.

    Mirrors 0x679ec3c (space check: off + len + 0xC >= capacity -> fail).
    """

    def __init__(self, capacity: int = 0x1000):
        self.capacity = capacity
        self.data = bytearray()
        self.write_offset = 0

    def append(self, opcode: int, payload: bytes) -> int:
        new_off = self.write_offset + len(payload) + 0xC
        if new_off >= self.capacity:
            raise CommandBufferError("No space in command buffer - need to flush first")
        if len(self.data) < new_off:
            self.data.extend(b"\x00" * (new_off - len(self.data)))
        struct.pack_into("<III", self.data, self.write_offset, opcode & 0xFFFFFFFF,
                         len(payload) & 0xFFFFFFFF, 0xABCDEFAB)
        start = self.write_offset + 0xC
        self.data[start:start + len(payload)] = payload
        self.write_offset = new_off
        return start

    def write_container_header(self, buf_type: int = 3) -> None:
        if buf_type not in (3, 4):
            raise ValueError("container type must be 3 or 4")
        if self.write_offset > 0:
            raise CommandBufferError("container header must be laid out before sub-commands")
        if len(self.data) < 0x60:
            self.data.extend(b"\x00" * (0x60 - len(self.data)))
        struct.pack_into("<I", self.data, 0x00, 0x80000007)
        struct.pack_into("<I", self.data, 0x08, 0xABCDEFAB)
        struct.pack_into("<I", self.data, 0x58, buf_type)
        self.write_offset = 0x60  # first sub-command follows the 0x60-byte container header

    def validate_container(self) -> List[int]:
        errs = []
        if len(self.data) < 0x60:
            return ["command buffer shorter than container header (0x60)"]
        w0 = struct.unpack_from("<I", self.data, 0x00)[0]
        magic = struct.unpack_from("<I", self.data, 0x08)[0]
        btype = struct.unpack_from("<I", self.data, 0x58)[0]
        if w0 != 0x80000007:
            errs.append("container word0 0x%08x != 0x80000007" % w0)
        if magic != 0xABCDEFAB:
            errs.append("container magic 0x%08x != 0xABCDEFAB" % magic)
        if btype not in (3, 4):
            errs.append("container type %d not in {3,4}" % btype)
        return errs

    def iter_subcommands(self, start_offset: int = 0x60, end_offset: Optional[int] = None):
        end = self.write_offset if end_offset is None else end_offset
        off = start_offset
        while off < end:
            if off + 0xC > len(self.data):
                raise CommandBufferError("truncated sub-command header at 0x%x" % off)
            opcode, length, magic = struct.unpack_from("<III", self.data, off)
            if magic != 0xABCDEFAB:
                raise CommandBufferError("bad sub-command magic 0x%08x at 0x%x" % (magic, off))
            if opcode != 0x80000007:
                raise CommandBufferError("unexpected sub-command opcode 0x%08x at 0x%x" % (opcode, off))
            payload = bytes(self.data[off + 0xC: off + 0xC + length])
            yield off, opcode, length, payload
            off = off + 0xC + length


# ===========================================================================
# 6b. Command-message coordinate systems (submitCommandInternal 0x67935e8)
# ===========================================================================
# subcmd+NN  : offset from the sub-command record header; x23 points at
#              {u32 opcode 0x80000007, u32 len, u32 magic 0xABCDEFAB}; payload starts
#              at subcmd+0x0C (0x6793b64: add x8, x23, #0xc; 0x6793b7c/0x6793b80 advance).
# payload+MM : MM = NN - 0x0C (same numbering the public Orchard driver uses for
#              VXD_PKT_* payload fields; external-public naming only).
# msg+KK     : byte offset in the outgoing wire message.  The buffer starts at sp+0xa8
#              (0x6793818 add x21, sp, #0xa8; memset 0x80 at 0x679381c..0x6793828);
#              word w_i is at msg+4*i; SendMessage 0x679f854 sends word0&0x7f words
#              (0x679f894 ldrb w9,[x20]; 0x679f898 and w22, w9, #0x7f).
SUBCMD_HEADER_BYTES = 0x0C
SUBCMD_PAYLOAD_BYTES = 0x78
MSG_STACK_BASE = 0xA8
MSG_FIELD_MAP = {
    # key -> (subcmd header-relative, payload-relative, msg byte offset, transmitted size)
    "f10": (0x10, 0x04, 0x04, 2),  # u16; kind-specific OR; 0x81 writes back to subcmd+0x10
    "f14": (0x14, 0x08, 0x10, 4),  # w4; kind 3: (f14 & ~0x6000) | 0x4000; else raw
    "f18": (0x18, 0x0C, 0x06, 2),  # w1 high u16 = (f18 >> 2 or >> 3) & 0xFFFF
    "f1c": (0x1C, 0x10, 0x08, 4),  # w2 trans id
    "f30": (0x30, 0x24, 0x14, 4),  # w5, 6- and 7-word messages
    "f34": (0x34, 0x28, 0x18, 4),  # w6, 7-word messages only (core+0x25 != 0)
    "type": (0x58, 0x4C, None, 4),  # 3 -> 0x87, 4 -> 0x88, other -> 0x81
    "f80": (0x80, 0x74, None, 1),  # 0x81-only read; +0xf store overwritten at 0x6793b2c
}


def build_command_message(subcmd: dict, subcmd_index: int, fence_id: int, channel: int,
                          phys_addr: int, caller_byte: int = 0, core_b25: bool = False,
                          last: bool = False, write_back: bool = True) -> List[int]:
    """Encode a 6/7-word Host->MTX command message as submitCommandInternal (0x67935e8).

    `subcmd` keys keep the legacy names fNN = raw u32/u8 value read at subcmd+0xNN
    (subcmd header-relative; payload-relative offset is NN - 0x0C):

      key   subcmd  payload  msg byte  word  disasm source / transform
      ----  ------  -------  --------  ----  -------------------------------------------
      f10   0x10    0x04     0x04 (u16) w1lo 0x6793950 / 0x67939dc / 0x6793afc
      f14   0x14    0x08     0x10 (u32) w4   0x67938d0 (kind3) / 0x67939d4 / 0x6793a94
      f18   0x18    0x0C     0x06 (u16) w1hi 0x6793940 / 0x67939c8 / 0x6793a88 (>>2; 0x88 >>3)
      f1c   0x1C    0x10     0x08 (u32) w2   0x6793938 / 0x67939c0 / 0x6793a80
      f30   0x30    0x24     0x14 (u32) w5   0x67939e8 / 0x6793a9c
      f34   0x34    0x28     0x18 (u32) w6   0x6793a10 / 0x6793ab0 (only if core+0x25 != 0)
      type  0x58    0x4C     -              0x67938bc (==4 -> 0x88; ==3 -> 0x87; else 0x81)
      f80   0x80    0x74     -              0x6793b18 (0x81 branch; its +0xf store is dead)

    Word layout (message header-relative):
      w0 msg+0x00: byte0 = nwords (6|7), byte1 = msg_type, u16 @0x02 = id16
      w1 msg+0x04: u16 @0x04 = flag16, u16 @0x06 = (f18 >> shift) & 0xFFFF
      w2 msg+0x08: f1c (trans id)
      w3 msg+0x0C: ((phys_addr >> 8) & 0xFFFFFF00) | (caller_byte & 0xFF)
      w4 msg+0x10: flag32 (raw f14; kind 3 only: (f14 & ~0x6000) | 0x4000)
      w5 msg+0x14: f30
      w6 msg+0x18: f34 (7 words only)

    Kind-dependent flags (disasm):
      * btype == 3 (0x87): flag16 = f10 & 0xFFFF (no OR);
        flag32 = (f14 & ~0x6000) | 0x4000.
      * btype == 4 (0x88): flag16 = (f10 | (0x4004 if last else 0)) & 0xFFFF;
        flag32 = f14.
      * otherwise (0x81): flag16 = (f10 | (0x4004 if last else 0x2000)) & 0xFFFF;
        flag32 = f14; when write_back is true, (f10 | cond) is also stored back
        into subcmd["f10"] (0x6793b30..0x6793b3c).

    `last` is the disasm `w25 == 0` condition (0x6793958 / 0x6793aec).  w25 is
    initialised to [ctx+0x44]-1 (0x679382c/0x6793858) and decremented per
    sub-command (0x6793b84), so the branch selects the LAST sub-command.  Legacy
    code called this parameter `first`, which was inverted (see revision_record).
    """
    btype = subcmd.get("type", 3)
    f10 = subcmd.get("f10", 0) & 0xFFFFFFFF
    f14 = subcmd.get("f14", 0) & 0xFFFFFFFF
    f18 = subcmd.get("f18", 0) & 0xFFFFFFFF
    f1c = subcmd.get("f1c", 0) & 0xFFFFFFFF
    f30 = subcmd.get("f30", 0) & 0xFFFFFFFF
    f34 = subcmd.get("f34", 0) & 0xFFFFFFFF
    if btype == 4:
        msg_type = 0x88
        shift = 3
        flag16_full = f10 | (0x4004 if last else 0)
        flag32_10 = f14
    elif btype == 3:
        msg_type = 0x87
        shift = 2
        flag16_full = f10
        flag32_10 = (f14 & ~0x6000 & 0xFFFFFFFF) | 0x4000
    else:
        msg_type = 0x81
        shift = 2
        flag16_full = f10 | (0x4004 if last else 0x2000)
        flag32_10 = f14
    nwords = 7 if core_b25 else 6
    id_hi = ((fence_id & 0xFFF) << 4) | ((subcmd_index * 2) & 0xE)
    id16 = (id_hi + (channel & 0xFFFFFFFF)) & 0xFFFF
    low_byte = caller_byte & 0xFF
    ctx_word = ((phys_addr >> 8) & 0xFFFFFF00) | low_byte
    buf = bytearray(nwords * 4)
    struct.pack_into("<H", buf, 0x00, (msg_type << 8) | nwords)
    struct.pack_into("<H", buf, 0x02, id16)
    struct.pack_into("<H", buf, 0x04, flag16_full & 0xFFFF)
    struct.pack_into("<H", buf, 0x06, (f18 >> shift) & 0xFFFF)
    struct.pack_into("<I", buf, 0x08, f1c)
    struct.pack_into("<I", buf, 0x0C, ctx_word)
    struct.pack_into("<I", buf, 0x10, flag32_10 & 0xFFFFFFFF)
    struct.pack_into("<I", buf, 0x14, f30)
    if nwords == 7:
        struct.pack_into("<I", buf, 0x18, f34)
    if msg_type == 0x81 and write_back:
        subcmd["f10"] = flag16_full & 0xFFFFFFFF
    return list(struct.unpack("<%dI" % nwords, bytes(buf)))


# ===========================================================================
# 7. Linux vs Apple comparison (classification)
# ===========================================================================
def compare_linux_vs_apple() -> List[dict]:
    A = APPLE["registers"]; L = LINUX["named_registers"]
    rows = []

    def add(item, apple, linux, cls, note):
        rows.append({"item": item, "apple": apple, "linux": linux, "class": cls, "note": note})

    add("VLR comms window", "0x2000..0x2030 (local verified; 0x2034/0x2038 are Linux compat-only, not observed on Apple)",
        "VLR_OFFSET=0x2000; common offsets 0x00..0x30 (0x34/0x38 defined only under VDEC_USE_PVDEC_COMPATIBILITY)",
        "actual_match",
        "Apple 0x2000..0x2030 fields match; 0x2034/0x2038 have no local Host/firmware evidence (literal #0x2038 = 0) and remain external reference only [U]")
    add("FW ready signature", "reg 0x2014 == 0xA5A5A5A5", "VLR+0x14 SIGNATURE (FW_READY_SIGNATURE 0xA5A5A5A5)",
        "actual_match", "same offset and magic value")
    add("TO_HOST buf cfg", "reg 0x2018 hi16=base lo16=len", "0x18 size[15:0]|offset[31:16]", "actual_match",
        "identical 16-bit packing")
    add("TO_MTX buf cfg", "reg 0x2024 hi16=base lo16=len", "0x24 size[15:0]|offset[31:16]", "actual_match",
        "identical 16-bit packing")
    add("Ring indices", "0x201c/0x2020 (MTX->Host), 0x2028/0x2030 (Host->MTX)",
        "TO_HOST_RD/WRT 0x1c/0x20, TO_MTX_RD/WRT 0x28/0x30", "actual_match",
        "same register roles for read/write indices")
    add("VLR FLAGS", "0x202c written in InitMessageBuffers", "FLAGS=0x2c", "actual_match",
        "Apple bit values 0x01000000/0x1000/0x2000/0x40.. numerical overlap with Linux FWFLAG names is suggestive but bit meaning not proven")
    add("Doorbell/kick", "reg 0x88 = 1 after FIFO write", "MTX_KICKI=0x0088 write 1", "actual_match",
        "same offset and action")
    add("MTX start/reset", "reg 0x200 = 1 in LoadFirmwareAndStartCore", "MTX_SOFT_RESET=0x0200", "actual_match",
        "same offset; Apple writes once as start trigger, Linux uses reset bit before upload")
    add("MTX_CTRL 0x1000 (legacy MMU label removed)",
        "MTX_CTRL: reg 0x1000 read/modify/write (mask 0xfffefffe; bit0<-core[0xa0], bit16<-core[0x25]) in postboot; 0x1008 is dual-purpose (known-state 0x10000000 / GART-dirty 0xf00|0xf0000)",
        "VIDEO_BUS4_MMU block base 0x1000",
        "actual_match", "offset coincides with Linux VIDEO_BUS4_MMU block base; local Apple behaviour is RMW MTX_CTRL per 03a §8 E3; the legacy MMU-control label for 0x1000 is obsolete (use MTX_CTRL; 0x1008 is MMU_CONTROL1/clock-select dual-purpose)")
    add("Core clk/pipe/int", "0x440, 0x460, 0x418, 0x410, 0x500",
        "PVDEC_CORE+0x40 MAN_CLK_ENA, +0x60 HOST_PIPE_SELECT, +0x18 HOST_INT_ENA, +0x10 INT_STAT, +0x100 PROC_DEBUG",
        "actual_match", "all five offsets coincide with PVDEC_CORE base 0x0400; Apple CoreInit uses 0x500 to size MTX memory, Linux pvdec_get_mtx_ram_size uses the same PROC_DEBUG register")
    add("Pixel clock", "0x4020 written in postboot", "PVDEC_PIXEL=0x4000 (+0x20 PIXEL_MAN_CLK_ENA)", "actual_match",
        "block base + offset match")
    add("Init msg type/header", "word0=0x00008005: byte0 len=5, byte1 type=0x80",
        "MSG_TYPE_START_PSR_HOSTMTX_MSG=0x80, FW_DEVA_INIT=0x80, DEVA_GENMSG MSG_SIZE byte0 &0x7f, MSG_TYPE byte1",
        "actual_match", "identical header encoding for the init message and 0x87/0x88/0x81 command messages")
    add("Completion type", "0xC0 completion", "FW_DEVA_COMPLETED=0xC0", "actual_match", "same id for completion")
    add("Free-space rule", "free = (rd - wr - 1) mod len; require free >= words",
        "wr_idx + msg_size < to_mtx_size; wrap/padding with FW_DEVA_PADDING frames", "architectural_similar",
        "same single-producer ring idea; Apple wraps and keeps one slot free, Linux emits padding messages")
    add("Command ids 0x81/0x87/0x88", "selected by subcmd[+0x58] in {3,4,other}; local roles only selection (not proven identical)",
        "0x81 DECODE_FE, 0x87 INTRA_OOLD, 0x88 ENDFRAME; external-public Orchard (newer kext) names 0x81=DECODE(picture), 0x87=DEBLOCK, 0x88=RENDER_TARGET [EP]",
        "architectural_similar",
        "numeric ids lie in the same Host->MTX id space; external Orchard names 0x81=DECODE / 0x87=DEBLOCK / 0x88=RENDER_TARGET are [EP] reference only (03a §8 E4); Apple's local selection/roles are not proven identical")
    add("HEVC limits SPS/PPS/RPS/DPB", "SPS 16, PPS 64, RPS 65, DPB 16 (local [V]); LT-REF-PIC 32 not locally derived [U]",
        "HEVC_MAX_SPS_COUNT 16, PPS 64, HEVCFW_MAX_NUM_ST_REF_PIC_SETS 65, MAX_NUM_REF_PICS 16 (LT_REF_PICS 32 is Linux-only external reference)",
        "actual_match",
        "Apple SPS/PPS/ST_RPS/DPB limits are locally verified and coincide with Linux; LT-REF-PIC 32 is NOT part of local match "
        "(local P1.1 only records the string name HEVC_MAX_SPS_LT_REF_PICS, no local numeric 32 derivation) [U]")
    add("VPS slots", "single VPS buffer 0x278 B (no slot array)", "HEVC_MAX_VPS_COUNT 16", "conflict",
        "Apple driver keeps one VPS; do NOT apply Linux 24/16 VPS slot numbers to Apple")
    add("FW->Host error ID space", "0xC6..0xE4 checked; mask 0x78007800; 0xC6=contiguity, 0xC7=panic; other ids in range -> unknown",
        "compat: 0xC1=panic, 0xC2=assert...0xC6=SO; 0xD0 LEGACY / 0xE0 HEVC signatures", "conflict",
        "0xE0 lands inside Apple's 0xC6..0xE4 range but is not in the error bitmask, so ProcessFWMessages treats it as an unknown message; Linux 0xE0 cannot be used as an Apple constant")
    add("Driver layering", "IOMalloc+IOMemoryDescriptor+memcpy, lazy boot from submitCommandInternal, IOKit command gate, IOSurface tables",
        "V4L2 mem2mem, DMAC channel 0 upload, workqueue, vb2/dmabuf", "reference_only",
        "same IP protocol, different OS driver architecture")
    return rows


# ===========================================================================
# 8. Deterministic offline session simulator
# ===========================================================================
def simulate_session() -> dict:
    trace: List[str] = []
    regs: Dict[int, int] = {}
    checks: List[Tuple[str, bool, str]] = []

    def chk(name: str, cond: bool, detail: str = "") -> None:
        checks.append((name, bool(cond), detail))

    desc = FirmwareDescriptor(
        version_ptr=0x1000, date_ptr=0x1040, min_mtx_mem=0xA1A0, fw_size=0x17E98,
        fw_ptr=0x2000, flags=0x04000000, fw_id=0x9C92D132,
    )
    chk("descriptor_roundtrip", FirmwareDescriptor.parse(desc.pack()) == desc)
    chk("descriptor_flags_ok", desc.check_consumed_flags())
    chk("descriptor_threshold_gt_min_mtx", 0x20000 > desc.min_mtx_mem, "example MTX size 0x20000")
    chk("descriptor_size_word_aligned", desc.fw_size % 4 == 0)

    # --- boot sequence (LoadFirmwareAndStartCore / postboot / InitMessageBuffers)
    regs[0x2014] = 0
    trace.append("write reg 0x2014 = 0 (clear ready signature)")
    regs[0x200] = 1
    trace.append("write reg 0x0200 = 1 (start/reset core)")
    regs[0x440] = 1
    trace.append("write reg 0x0440 handshake")
    regs[0x460] = 1
    trace.append("write reg 0x0460 = 1 (pipe select)")
    regs[0x4020] = 0x20000
    trace.append("write reg 0x4020 = 0x20000 (pixel clock enable)")
    regs[0x418] = 0x100000
    trace.append("write reg 0x0418 = 0x100000 (host interrupt enable)")
    core_flags = 0x01000000 | 0x3000 | 0x60
    regs[0x202C] = core_flags
    trace.append("write reg 0x202c flags = 0x%08x" % core_flags)
    regs[0x1000] = (regs.get(0x1000, 0) & 0xFFFEFFFE) | 1 | (1 << 16)
    trace.append("rmw reg 0x1000 MTX_CTRL (RMW mask 0xfffefffe) = 0x%08x" % regs[0x1000])

    # --- firmware becomes ready (simulated)
    regs[0x2014] = 0xA5A5A5A5
    trace.append("simulated firmware writes 0x2014 = 0xA5A5A5A5")
    for attempt in range(3):
        if regs.get(0x2014) == APPLE["fw_ready_magic"]:
            break
    chk("ready_poll_ok", regs.get(0x2014) == APPLE["fw_ready_magic"], "attempts=1")

    # --- FIFO configuration from firmware
    to_host_base, to_host_len = 0x40, 0x40
    to_mtx_base, to_mtx_len = 0x80, 0x40
    regs[0x2018] = encode_buf_cfg(to_host_base, to_host_len)
    regs[0x2024] = encode_buf_cfg(to_mtx_base, to_mtx_len)
    hb, hl = decode_buf_cfg(regs[0x2018]); mb, ml = decode_buf_cfg(regs[0x2024])
    chk("fifo_cfg_decode", (hb, hl, mb, ml) == (0x40, 0x40, 0x80, 0x40))

    h2m = FifoRing(mb, ml)
    m2h = FifoRing(hb, hl)
    chk("free_slots_initial", h2m.free_slots() == ml - 1, "one slot reserved: %d" % (ml - 1))

    init_words = build_init_message(0xDEADBEE0, 0x0003_0000, 0x00000007)
    chk("init_words_exact", init_words == [0x00008005, 0xDEADBEE0, 0x00070030, 0xFFFF0000, 0],
        str([hex(x) for x in init_words]))
    trace.append("init message words: " + " ".join("%08x" % w for w in init_words))
    chk("init_frame_header", frame_header(0x80, init_words) == init_words[0])
    chk("init_message_valid", not validate_message(init_words))
    chk("init_fits_ring", h2m.write_message(init_words))
    regs[0x2030] = h2m.wr
    regs[0x88] = 1
    trace.append("send init -> wr_idx=%d, doorbell 0x0088=1" % h2m.wr)

    # --- command buffer: container + 3 synthetic sub-commands (kind 3/4/1).
    # Payload offsets are PAYLOAD-relative (payload+MM = subcmd+NN-0x0C):
    #   payload+0x04 flags(f10), +0x08 w4(f14), +0x0C cmd_bytes(f18), +0x10 w2(f1c),
    #   +0x24 w5(f30), +0x28 w6(f34), +0x4C kind(type selector), +0x74 f80.
    # The dictionary keys passed to build_command_message keep subcmd header-relative
    # names (f10 = [subcmd+0x10] = payload+0x04, ..., f34 = [subcmd+0x34] = payload+0x28).
    cb = CommandBuffer(capacity=0x200)
    cb.write_container_header(buf_type=3)

    def _payload(kind, f10, f14, f18, f1c, f30, f34, f80=0):
        p = bytearray(SUBCMD_PAYLOAD_BYTES)
        struct.pack_into("<I", p, 0x04, f10)
        struct.pack_into("<I", p, 0x08, f14)
        struct.pack_into("<I", p, 0x0C, f18)
        struct.pack_into("<I", p, 0x10, f1c)
        struct.pack_into("<I", p, 0x24, f30)
        struct.pack_into("<I", p, 0x28, f34)
        struct.pack_into("<I", p, 0x4C, kind)
        struct.pack_into("<B", p, 0x74, f80)
        return bytes(p)

    p1 = _payload(3, 0x0010, 0x0200, 0x400, 0x11, 0x20, 0x600DF001)  # kind 3 -> 0x87
    p2 = _payload(4, 0x0001, 0x0300, 0x800, 0x12, 0x21, 0x600DF002)  # kind 4 -> 0x88
    p3 = _payload(1, 0x0002, 0x0400, 0x200, 0x13, 0x22, 0x600DF003)  # kind 1 -> 0x81 (last)
    cb.append(0x80000007, p1)
    cb.append(0x80000007, p2)
    cb.append(0x80000007, p3)
    # walk end offset is container + subcommands
    chk("container_header_valid", not cb.validate_container(), str(cb.validate_container()))
    subcmds = []
    for off, opcode, length, payload in cb.iter_subcommands(start_offset=0x60):
        subcmds.append({"off": off, "len": length,
                        "type": struct.unpack_from("<I", payload, 0x4C)[0],
                        "f10": struct.unpack_from("<I", payload, 0x04)[0],
                        "f14": struct.unpack_from("<I", payload, 0x08)[0],
                        "f18": struct.unpack_from("<I", payload, 0x0C)[0],
                        "f1c": struct.unpack_from("<I", payload, 0x10)[0],
                        "f30": struct.unpack_from("<I", payload, 0x24)[0],
                        "f34": struct.unpack_from("<I", payload, 0x28)[0],
                        "f80": payload[0x74]})
    chk("subcmd_walk_count", len(subcmds) == 3, "3 sub-commands of 0x78 bytes")
    expected_types = [0x87, 0x88, 0x81]
    ctx_expected = ((0x12345600 >> 8) & 0xFFFFFF00) | 0x0A
    msgs = []
    for i, sc in enumerate(subcmds):
        last = (i == len(subcmds) - 1)
        f34_expected = sc["f34"]
        f30_expected = sc["f30"]
        m = build_command_message(sc, i, fence_id=0x123, channel=0, phys_addr=0x12345600,
                                  caller_byte=0x0A, core_b25=True, last=last)
        msgs.append(m)
        errs = validate_message(m)
        chk("cmd_msg_%d_framing" % i, not errs, "%d words type=0x%02x" % (len(m), msg_type_of(m)))
        chk("cmd_msg_%d_type" % i, msg_type_of(m) == expected_types[i], "type=0x%02x" % msg_type_of(m))
        chk("cmd_msg_%d_7words" % i, len(m) == 7 and msg_len_of(m) == 7, "%d words" % len(m))
        chk("cmd_msg_%d_w6_is_f34" % i, m[6] == f34_expected, "w6=0x%08x f34=0x%08x" % (m[6], f34_expected))
        chk("cmd_msg_%d_w5_is_f30" % i, m[5] == f30_expected, "w5=0x%08x" % m[5])
        chk("cmd_msg_%d_ctx_word" % i, m[3] == ctx_expected, "w3=0x%08x" % m[3])
        ok = h2m.write_message(m)
        chk("cmd_msg_%d_fits_ring" % i, ok)
        regs[0x2030] = h2m.wr
        trace.append("send cmd[%d] type=0x%02x words=%d w3=0x%08x w5=0x%08x w6=0x%08x -> wr_idx=%d"
                     % (i, msg_type_of(m), len(m), m[3], m[5], m[6], h2m.wr))
    chk("cmd_msg_types_covered", sorted(set(msg_type_of(m) for m in msgs)) == [0x81, 0x87, 0x88])
    chk("cmd_msg_0_kind3_flag16", (msgs[0][1] & 0xFFFF) == 0x0010)
    chk("cmd_msg_0_kind3_flag32", msgs[0][4] == ((0x0200 & ~0x6000) | 0x4000), "w4=0x%08x" % msgs[0][4])
    chk("cmd_msg_1_kind4_flag16_nonlast", (msgs[1][1] & 0xFFFF) == 0x0001, "flag16=0x%04x" % (msgs[1][1] & 0xFFFF))
    chk("cmd_msg_1_kind4_flag32_raw", msgs[1][4] == 0x0300, "w4=0x%08x" % msgs[1][4])
    chk("cmd_msg_2_kind81_flag16_last", (msgs[2][1] & 0xFFFF) == (0x0002 | 0x4004),
        "flag16=0x%04x" % (msgs[2][1] & 0xFFFF))
    chk("cmd_msg_2_kind81_flag32_raw", msgs[2][4] == 0x0400, "w4=0x%08x" % msgs[2][4])
    chk("cmd_msg_2_kind81_writeback", subcmds[2]["f10"] == (0x0002 | 0x4004),
        "subcmd f10=0x%08x" % subcmds[2]["f10"])
    chk("ring_occupancy", (h2m.wr - 0) % ml == 5 + 7 + 7 + 7, "wr=%d" % h2m.wr)

    # --- firmware side drains host->MTX ring (slots have no framing dequeue on MTX side;
    #     host tracks fw read index reg 0x2028)
    regs[0x2028] = h2m.wr
    trace.append("simulated firmware consumed ring: rd_idx=%d" % regs[0x2028])
    chk("ring_empty_after_fw_read", ((regs[0x2028] - regs[0x2030] - 1) % ml) == ml - 1)

    # --- free-space edge: fill ring until write fails
    ring2 = FifoRing(0x80, 8)  # usable 7 words
    chk("ring2_free7", ring2.free_slots() == 7)
    six = [(0x81 << 8) | 6, 0, 0, 0, 0, 0]
    chk("ring2_write6", ring2.write_message(six))
    chk("ring2_free1", ring2.free_slots() == 1, "free=%d" % ring2.free_slots())
    chk("ring2_reject2", not ring2.write_message(six), "only 1 slot free, need 6")
    # wrap test
    ring3 = FifoRing(0x90, 8)
    chk("ring3_write5_a", ring3.write_message([(0x80 << 8) | 5, 1, 2, 3, 4]))
    chk("ring3_free2", ring3.free_slots() == 2, "wr=5 -> free=%d" % ring3.free_slots())
    chk("ring3_read_a", ring3.read_message() == [(0x80 << 8) | 5, 1, 2, 3, 4])
    chk("ring3_after_read", ring3.rd == 5 and ring3.wr == 5 and ring3.free_slots() == 7,
        "empty ring free=%d" % ring3.free_slots())
    chk("ring3_write_wrap", ring3.write_message([(0x88 << 8) | 3, 9, 8]))  # wraps 5->6->7->0
    chk("ring3_wr_wrapped", ring3.wr == 0, "wr=%d" % ring3.wr)
    chk("ring3_read_wrapped", ring3.read_message() == [(0x88 << 8) | 3, 9, 8])

    # --- firmware -> host completions / errors
    comp = build_completion_message(flags=0)
    chk("completion_write", m2h.write_message(comp))
    regs[0x2020] = m2h.wr
    got = m2h.read_message()
    chk("completion_read_back", got == comp)
    regs[0x201C] = m2h.rd
    cls = classify_fw_message(got)
    chk("completion_classified", cls["kind"] == "completion" and cls["result_code"] == 0x100, str(cls))

    comp_err = build_completion_message(flags=0x08000000)
    cls2 = classify_fw_message(comp_err)
    chk("completion_fault_classified",
        cls2["kind"] == "completion" and cls2.get("detail") == "fault_with_ep_pp_label", str(cls2))
    cls2b = classify_fw_message(build_completion_message(flags=0x10000000, aux=0))
    chk("completion_after_reset_branch",
        cls2b.get("detail") == "completion_after_core_reset", str(cls2b))
    cls2c = classify_fw_message(build_completion_message(flags=0x80000000))
    chk("completion_reattempt_branch",
        cls2c.get("detail") == "reattempt_singlepipe", str(cls2c))
    panic = build_panic_message(error_int=0xDEAD, fence=0x1234)
    cls3 = classify_fw_message(panic)
    chk("panic_classified", cls3["kind"] == "panic" and cls3["result_code"] == 0x8010, str(cls3))
    for err_id in APPLE["fw_recognized_error_ids"]:
        c = classify_fw_message([(err_id << 8) | 3, 0, 0])
        chk("error_0x%02x_recognized" % err_id, c["kind"] == "recognized_error", str(c["kind"]))
    c6 = classify_fw_message([(0xC6 << 8) | 3, 0, 0])
    chk("contiguity_0xc6", c6["kind"] == "contiguity_warning", str(c6))
    ce0 = classify_fw_message([(0xE0 << 8) | 3, 0, 0])
    chk("linux_0xe0_is_unknown_on_apple", ce0["kind"] == "unknown" and ce0["result_code"] == 0x10, str(ce0))
    c99 = classify_fw_message([(0x99 << 8) | 3, 0, 0])
    chk("unknown_0x99", c99["kind"] == "unknown", str(c99))

    # --- submission header validation negatives
    bad = CommandBuffer(capacity=0x100); bad.write_container_header(3); bad.append(0x80000007, b"\x00" * 4)
    struct.pack_into("<I", bad.data, 0x08, 0x12345678)
    chk("bad_magic_detected", any("magic" in e for e in bad.validate_container()), str(bad.validate_container()))
    small = CommandBuffer(capacity=0x100)
    try:
        small.append(0x80000007, b"\x00" * 0x100)
        chk("no_space_raised", False)
    except CommandBufferError:
        chk("no_space_raised", True, "capacity check matches 0x679ec3c")

    failed = [c for c in checks if not c[1]]
    return {
        "trace": trace,
        "checks_total": len(checks),
        "checks_failed": len(failed),
        "failures": [{"name": n, "detail": d} for n, ok, d in checks if not ok],
        "ok": not failed,
    }


def f34_golden_vectors() -> dict:
    """Deterministic golden vectors for the P1.3 A3 T0.3 f34/7-word revision.

    NOTE: this is MODEL OUTPUT stored as a regression golden.  The independent,
    disassembly-derived expectations live in tools/tests/test_protocol_model.py
    (anchors 0x6793a10/0x6793a14/0x6793ab0/0x6793ab4 etc.), not here.
    """
    base = {"f10": 0x0007, "f14": 0x7234, "f18": 0x1234, "f1c": 0x11223344,
            "f30": 0xA5A50001, "f34": 0xBEEF0002, "f80": 0}
    matrix = []
    for raw_kind, msg_type in ((3, 0x87), (4, 0x88), (1, 0x81)):
        for last in (False, True):
            for core_b25 in (False, True):
                sc = dict(base, type=raw_kind)
                w = build_command_message(sc, 1, 0xABC, 1, 0x12345600, 0x0A,
                                          core_b25=core_b25, last=last, write_back=False)
                matrix.append({
                    "kind_raw": raw_kind, "msg_type": "0x%02x" % msg_type,
                    "last": last, "core_b25": core_b25, "nwords": len(w),
                    "words": ["0x%08x" % x for x in w],
                })
    gate_sc = {"type": 3, "f10": 0x0001, "f14": 0x1234, "f18": 0x100,
               "f1c": 0xCAFEBABE, "f30": 0x55667788, "f34": 0x99AABBCC, "f80": 0}
    w7 = build_command_message(dict(gate_sc), 1, 0x123, 0, 0x1_2345_6789, 0x0A,
                               core_b25=True, last=False)
    w6 = build_command_message(dict(gate_sc), 1, 0x123, 0, 0x1_2345_6789, 0x0A,
                               core_b25=False, last=False)
    return {
        "schema": "d5500-f34-golden-v1",
        "note": "model-output regression golden; disassembly-derived expectations are in "
                "tools/tests/test_protocol_model.py (P1.3 A3 T0.3)",
        "f34_gate": {
            "core_b25_true": {"nwords": len(w7), "words": ["0x%08x" % x for x in w7]},
            "core_b25_false": {"nwords": len(w6), "words": ["0x%08x" % x for x in w6]},
        },
        "matrix": matrix,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("selfcheck", parents=[common], help="run protocol model self-checks / simulator")
    sub.add_parser("compare-linux", parents=[common], help="print Linux vs Apple protocol comparison table")
    sub.add_parser("simulate", parents=[common], help="print deterministic simulator trace + checks")
    sub.add_parser("constants", parents=[common], help="print Apple & Linux namespaces")
    sub.add_parser("f34-golden", parents=[common],
                   help="print deterministic 6/7-word f34 golden vectors (JSON)")
    p_desc = sub.add_parser("descriptor", parents=[common],
                            help="parse a 40-byte descriptor from a kext (Mach-O VA)")
    p_desc.add_argument("--kext")
    p_desc.add_argument("--va", default="0xfffffff006f1c3c0")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    args.json = getattr(args, "json", False)

    if args.cmd in (None, "selfcheck", "simulate"):
        res = simulate_session()
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if args.cmd == "simulate":
                for line in res["trace"]:
                    print("  " + line)
            print("protocol simulator: %d checks, %d failures -> %s"
                  % (res["checks_total"], res["checks_failed"], "PASS" if res["ok"] else "FAIL"))
        return 0 if res["ok"] else 1
    if args.cmd == "compare-linux":
        rows = compare_linux_vs_apple()
        if args.json:
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        else:
            for r in rows:
                print("[%s] %s\n    Apple: %s\n    Linux: %s\n    note : %s"
                      % (r["class"], r["item"], r["apple"], r["linux"], r["note"]))
        return 0
    if args.cmd == "constants":
        print(json.dumps({"APPLE": APPLE, "LINUX": LINUX, "SOURCES": SOURCES},
                         ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "f34-golden":
        print(json.dumps(f34_golden_vectors(), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "descriptor":
        if not args.kext:
            ap.error("--kext required")
        sys.path.insert(0, __file__.rsplit("/", 1)[0])
        from apple_host_model import MachOImage, parse_fw_descriptor
        desc = parse_fw_descriptor(MachOImage(args.kext), int(args.va, 16))
        print(json.dumps(desc, ensure_ascii=False, indent=2))
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
