#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Normal HEVC (H.265) Annex-B parameter-set / slice / DPB analyzer (Python stdlib).

Pure software analysis of COMPLIANT HEVC bitstreams.  It does not decode pixels
and it never touches any device or driver.  It is designed for offline research
on the AppleD5500 iOS 11.4.1 HEVC Host limits: 1 VPS slot (0x278 B), 16 SPS
slots (0x4898 B), 64 PPS slots (0x25c8 B), 65 short-term RPS per SPS (0xac B
each), HEVC_MAX_DPB = 16, 22 DPB surfaces, up to 240 slices per picture.

Supported input: Annex-B byte stream (00 00 01 / 00 00 00 01 start codes) or
length-prefixed NAL stream (--nal-length 1|2|4, the format the Apple Host
driver consumes).

Subcommands:
    parse   --input FILE [--json] [--nal-length N]
    compare [--trace-file FFMPEG_TRACE ...]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from typing import Dict, List, Optional, Tuple

APPLE_LIMITS = {
    "VPS_SLOTS": 1,
    "VPS_BYTES": 0x278,
    "SPS_SLOTS": 16,
    "SPS_STRIDE": 0x4898,
    "PPS_SLOTS": 64,
    "PPS_STRIDE": 0x25C8,
    "RPS_PER_SPS": 65,
    "RPS_STRIDE": 0xAC,
    "HEVC_MAX_DPB": 16,
    "DPB_MAX_BUF_PLUS_BACK": 22,
    "MAX_SLICES_PER_PICTURE": 240,
}

NAL_TYPE_NAMES = {
    0: "TRAIL_N", 1: "TRAIL_R", 2: "TSA_N", 3: "TSA_R", 4: "STSA_N", 5: "STSA_R",
    6: "RADL_N", 7: "RADL_R", 8: "RASL_N", 9: "RASL_R",
    16: "BLA_W_LP", 17: "BLA_W_RADL", 18: "BLA_N_LP", 19: "IDR_W_RADL", 20: "IDR_N_LP",
    21: "CRA_NUT", 32: "VPS", 33: "SPS", 34: "PPS", 35: "AUD", 36: "EOS",
    37: "EOB", 38: "FD", 39: "PREFIX_SEI", 40: "SUFFIX_SEI",
}
PROFILE_NAMES = {1: "Main", 2: "Main10", 3: "MainStillPicture", 4: "FormatRangeExtensions"}
SLICE_TYPE_NAMES = {0: "B", 1: "P", 2: "I"}


class BitstreamError(Exception):
    pass


class BitReader:
    def __init__(self, data: bytes):
        self.data = data
        self.bitpos = 0
        self.nbits = len(data) * 8

    def u(self, n: int) -> int:
        if n == 0:
            return 0
        if self.bitpos + n > self.nbits:
            raise BitstreamError("read past end of RBSP (need %d at bit %d)" % (n, self.bitpos))
        v = 0
        for _ in range(n):
            byte = self.data[self.bitpos >> 3]
            bit = (byte >> (7 - (self.bitpos & 7))) & 1
            v = (v << 1) | bit
            self.bitpos += 1
        return v

    def flag(self) -> int:
        return self.u(1)

    def ue(self) -> int:
        zeros = 0
        while self.u(1) == 0:
            zeros += 1
            if zeros > 31:
                raise BitstreamError("exp-Golomb leading zeros > 31")
        if zeros == 0:
            return 0
        return (1 << zeros) - 1 + self.u(zeros)

    def se(self) -> int:
        v = self.ue()
        return (v + 1) // 2 if (v & 1) else -(v // 2)

    def skip(self, n: int) -> None:
        if n == 0:
            return
        if self.bitpos + n > self.nbits:
            raise BitstreamError("skip past end of RBSP")
        self.bitpos += n


def remove_emulation_prevention(rbsp_escaped: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in rbsp_escaped:
        if zeros >= 2 and b == 0x03:
            zeros = 0
            continue  # skip emulation_prevention_three_byte
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def split_annexb(data: bytes) -> List[bytes]:
    nals = []
    i = 0
    n = len(data)
    starts = []
    while i + 2 < n:
        if data[i] == 0 and data[i + 1] == 0:
            if data[i + 2] == 1:
                starts.append((i, 3))
                i += 3
                continue
            if i + 3 < n and data[i + 2] == 0 and data[i + 3] == 1:
                starts.append((i, 4))
                i += 4
                continue
        i += 1
    if not starts:
        raise BitstreamError("no Annex-B start code found")
    for idx, (pos, sc_len) in enumerate(starts):
        begin = pos + sc_len
        end = starts[idx + 1][0] if idx + 1 < len(starts) else n
        # strip trailing zero bytes belonging to next start code
        while end > begin and data[end - 1] == 0 and idx + 1 < len(starts):
            end -= 1
        if end > begin:
            nals.append(data[begin:end])
    return nals


def split_length_prefixed(data: bytes, nal_length: int) -> List[bytes]:
    if nal_length not in (1, 2, 4):
        raise ValueError("NAL length size must be 1, 2 or 4")
    out = []
    off = 0
    while off < len(data):
        if off + nal_length > len(data):
            raise BitstreamError("truncated NAL length field at %d" % off)
        if nal_length == 1:
            ln = data[off]
        elif nal_length == 2:
            ln = struct.unpack_from(">H", data, off)[0]
        else:
            ln = struct.unpack_from(">I", data, off)[0]
        off += nal_length
        if off + ln > len(data):
            raise BitstreamError("NAL length %d exceeds buffer at %d" % (ln, off))
        out.append(data[off:off + ln])
        off += ln
    return out


def annexb_to_length_prefixed(nals: List[bytes], nal_length: int) -> bytes:
    if nal_length not in (1, 2, 4):
        raise ValueError("NAL length size must be 1, 2 or 4")
    out = bytearray()
    for nal in nals:
        if nal_length == 1:
            if len(nal) > 0xFF:
                raise ValueError("NAL too large for 1-byte length")
            out.append(len(nal))
        elif nal_length == 2:
            out += struct.pack(">H", len(nal))
        else:
            out += struct.pack(">I", len(nal))
        out += nal
    return bytes(out)


def parse_nal_header(nal: bytes) -> dict:
    if len(nal) < 2:
        raise BitstreamError("NAL shorter than 2-byte header")
    b0, b1 = nal[0], nal[1]
    return {
        "forbidden_zero_bit": (b0 >> 7) & 1,
        "nal_unit_type": (b0 >> 1) & 0x3F,
        "nuh_layer_id": ((b0 & 1) << 5) | ((b1 >> 3) & 0x1F),
        "nuh_temporal_id_plus1": b1 & 0x07,
    }


def profile_tier_level(br: BitReader, profile_present: int, max_sub_layers_minus1: int) -> dict:
    out = {}
    if profile_present:
        out["general_profile_space"] = br.u(2)
        out["general_tier_flag"] = br.u(1)
        out["general_profile_idc"] = br.u(5)
        compat = br.u(32)
        out["general_profile_compatibility_flags"] = compat
        prog = br.flag(); inter = br.flag(); nonpacked = br.flag(); frameonly = br.flag()
        constraint = br.u(44)  # 44 constraint bits (includes inbld/reserved bit)
        out.update({
            "general_progressive_source_flag": prog,
            "general_interlaced_source_flag": inter,
            "general_non_packed_constraint_flag": nonpacked,
            "general_frame_only_constraint_flag": frameonly,
            "general_constraint_bits_hex": "%012x" % constraint,
        })
    out["general_level_idc"] = br.u(8)
    sub_layer = []
    if max_sub_layers_minus1 > 0:
        pflags = []; lflags = []
        for _ in range(1, max_sub_layers_minus1 + 1):
            pflags.append(br.flag()); lflags.append(br.flag())
        if max_sub_layers_minus1 < 7:
            for _ in range(max_sub_layers_minus1 + 1, 8):
                br.skip(2)
        for i in range(1, max_sub_layers_minus1 + 1):
            if pflags[i - 1]:
                br.skip(2 + 1 + 5 + 32 + 4 + 44)
            lvl = br.u(8) if lflags[i - 1] else None
            sub_layer.append({"sublayer": i, "profile_present": pflags[i - 1],
                              "level_present": lflags[i - 1], "level_idc": lvl})
    out["sub_layers"] = sub_layer
    return out


def parse_vps(rbsp: bytes) -> dict:
    br = BitReader(rbsp)
    v = {}
    v["vps_video_parameter_set_id"] = br.u(4)
    v["vps_base_layer_internal_flag"] = br.flag()
    v["vps_base_layer_available_flag"] = br.flag()
    v["vps_max_layers_minus1"] = br.u(6)
    v["vps_max_sub_layers_minus1"] = br.u(3)
    v["vps_temporal_id_nesting_flag"] = br.flag()
    if br.u(16) != 0xFFFF:
        raise BitstreamError("VPS reserved 0xffff mismatch")
    v["ptl"] = profile_tier_level(br, 1, v["vps_max_sub_layers_minus1"])
    v["vps_sub_layer_ordering_info_present_flag"] = br.flag()
    v["vps_max_layer_id"] = br.u(6)
    v["vps_num_layer_sets_minus1"] = br.ue()
    return v


def scaling_list_data(br: BitReader) -> None:
    for size_id in range(4):
        matrix_count = 2 if size_id == 3 else 6
        for _matrix_id in range(matrix_count):
            pred = br.flag()
            if not pred:
                br.ue()  # scaling_list_pred_matrix_id_delta
            else:
                if size_id > 1:
                    br.se()  # scaling_list_dc_coeff_minus8
                coef_num = min(64, 1 << (4 + (size_id << 1)))
                for _ in range(coef_num):
                    br.se()


def st_ref_pic_set(br: BitReader, st_rps_idx: int, num_st_rps: int, prev_sets: List[dict]) -> dict:
    """Parse one short_term_ref_pic_set (H.265 7.3.7) and track NumDeltaPocs."""
    rps = {"st_rps_idx": st_rps_idx, "inter_ref_pic_set_prediction_flag": 0}
    inter = 0
    if st_rps_idx != 0:
        inter = br.flag()
        rps["inter_ref_pic_set_prediction_flag"] = inter
    if inter:
        ref_idx = st_rps_idx - 1
        if st_rps_idx == num_st_rps:
            delta_idx_minus1 = br.ue()
            ref_idx = st_rps_idx - (delta_idx_minus1 + 1)
        delta_rps_sign = br.flag()
        abs_delta_rps_minus1 = br.ue()
        delta_rps = (1 - 2 * delta_rps_sign) * (abs_delta_rps_minus1 + 1)
        ref = prev_sets[ref_idx]
        num_delta_pocs_ref = ref["NumDeltaPocs"]
        used = []; use_delta = []
        for _j in range(num_delta_pocs_ref + 1):
            u = br.flag()
            used.append(u)
            use_delta.append(1 if u else br.flag())
        # Derivation of NumNegativePics / NumPositivePics / delta POCs (spec 7.4.8)
        num_neg = 0; num_pos = 0
        for j in range(num_delta_pocs_ref + 1):
            if j == num_delta_pocs_ref:
                if use_delta[j]:
                    pass
            elif use_delta[j]:
                if ref["delta_poc_s0"][j] < 0:
                    num_neg += 1
                else:
                    num_pos += 1
        num_delta_pocs = num_neg + num_pos
        rps.update({"ref_rps_idx": ref_idx, "delta_rps": delta_rps,
                    "num_negative_pics": num_neg, "num_positive_pics": num_pos,
                    "NumDeltaPocs": num_delta_pocs, "derived_counts": True})
        return rps
    num_neg = br.ue()
    num_pos = br.ue()
    neg = []; pos = []
    for _ in range(num_neg):
        neg.append({"delta_poc_sps_minus1": br.ue(), "used": br.flag()})
    for _ in range(num_pos):
        pos.append({"delta_poc_sps_minus1": br.ue(), "used": br.flag()})
    # reconstruct signed delta POCs for inter-RPS derivation
    d0 = []; poc = 0
    for e in neg:
        poc -= e["delta_poc_sps_minus1"] + 1
        d0.append(poc)
    d1 = []; poc = 0
    for e in pos:
        poc += e["delta_poc_sps_minus1"] + 1
        d1.append(poc)
    rps.update({"num_negative_pics": num_neg, "num_positive_pics": num_pos,
                "negative_pics": neg, "positive_pics": pos,
                "NumDeltaPocs": num_neg + num_pos,
                "delta_poc_s0": d0, "delta_poc_s1": d1})
    return rps


def parse_sps(rbsp: bytes) -> dict:
    br = BitReader(rbsp)
    s = {}
    s["sps_video_parameter_set_id"] = br.u(4)
    s["sps_max_sub_layers_minus1"] = br.u(3)
    s["sps_temporal_id_nesting_flag"] = br.flag()
    s["ptl"] = profile_tier_level(br, 1, s["sps_max_sub_layers_minus1"])
    s["sps_seq_parameter_set_id"] = br.ue()
    s["chroma_format_idc"] = br.ue()
    if s["chroma_format_idc"] == 3:
        s["separate_colour_plane_flag"] = br.flag()
    s["pic_width_in_luma_samples"] = br.ue()
    s["pic_height_in_luma_samples"] = br.ue()
    s["conformance_window_flag"] = br.flag()
    if s["conformance_window_flag"]:
        s["conf_win_left_offset"] = br.ue()
        s["conf_win_right_offset"] = br.ue()
        s["conf_win_top_offset"] = br.ue()
        s["conf_win_bottom_offset"] = br.ue()
    s["bit_depth_luma_minus8"] = br.ue()
    s["bit_depth_chroma_minus8"] = br.ue()
    s["log2_max_pic_order_cnt_lsb_minus4"] = br.ue()
    ordering_all = br.flag()
    s["sps_sub_layer_ordering_info_present_flag"] = ordering_all
    max_sub = s["sps_max_sub_layers_minus1"]
    start = 0 if ordering_all else max_sub
    ordering = []
    for _i in range(start, max_sub + 1):
        ordering.append({
            "sps_max_dec_pic_buffering_minus1": br.ue(),
            "sps_max_num_reorder_pics": br.ue(),
            "sps_max_latency_increase_plus1": br.ue(),
        })
    s["ordering"] = ordering
    s["log2_min_luma_coding_block_size_minus3"] = br.ue()
    s["log2_diff_max_min_luma_coding_block_size"] = br.ue()
    s["log2_min_transform_block_size_minus2"] = br.ue()
    s["log2_diff_max_min_transform_block_size"] = br.ue()
    s["max_transform_hierarchy_depth_inter"] = br.ue()
    s["max_transform_hierarchy_depth_intra"] = br.ue()
    s["scaling_list_enabled_flag"] = br.flag()
    if s["scaling_list_enabled_flag"]:
        if br.flag():
            scaling_list_data(br)
    s["amp_enabled_flag"] = br.flag()
    s["sample_adaptive_offset_enabled_flag"] = br.flag()
    s["pcm_enabled_flag"] = br.flag()
    if s["pcm_enabled_flag"]:
        br.skip(4 + 4)
        br.ue(); br.ue(); br.flag()
    num_rps = br.ue()
    s["num_short_term_ref_pic_sets"] = num_rps
    rps_list = []
    for i in range(num_rps):
        rps_list.append(st_ref_pic_set(br, i, num_rps, rps_list))
    s["short_term_ref_pic_sets"] = rps_list
    s["long_term_ref_pics_present_flag"] = br.flag()
    if s["long_term_ref_pics_present_flag"]:
        num_lt = br.ue()
        s["num_long_term_ref_pics_sps"] = num_lt
        log2_poc = s["log2_max_pic_order_cnt_lsb_minus4"] + 4
        for _ in range(num_lt):
            br.skip(log2_poc + 1)
    s["sps_temporal_mvp_enabled_flag"] = br.flag()
    s["strong_intra_smoothing_enabled_flag"] = br.flag()
    s["vui_parameters_present_flag"] = br.flag()
    s["bitpos_after_sps_core"] = br.bitpos
    return s


def parse_pps(rbsp: bytes) -> dict:
    br = BitReader(rbsp)
    p = {}
    p["pps_pic_parameter_set_id"] = br.ue()
    p["pps_seq_parameter_set_id"] = br.ue()
    p["dependent_slice_segments_enabled_flag"] = br.flag()
    p["output_flag_present_flag"] = br.flag()
    p["num_extra_slice_header_bits"] = br.u(3)
    p["sign_data_hiding_enabled_flag"] = br.flag()
    p["cabac_init_present_flag"] = br.flag()
    p["num_ref_idx_l0_default_active_minus1"] = br.ue()
    p["num_ref_idx_l1_default_active_minus1"] = br.ue()
    p["init_qp_minus26"] = br.se()
    p["constrained_intra_pred_flag"] = br.flag()
    p["transform_skip_enabled_flag"] = br.flag()
    p["cu_qp_delta_enabled_flag"] = br.flag()
    if p["cu_qp_delta_enabled_flag"]:
        p["diff_cu_qp_delta_depth"] = br.ue()
    p["pps_cb_qp_offset"] = br.se()
    p["pps_cr_qp_offset"] = br.se()
    p["pps_slice_chroma_qp_offsets_present_flag"] = br.flag()
    p["weighted_pred_flag"] = br.flag()
    p["weighted_bipred_flag"] = br.flag()
    p["transquant_bypass_enabled_flag"] = br.flag()
    p["tiles_enabled_flag"] = br.flag()
    p["entropy_coding_sync_enabled_flag"] = br.flag()
    if p["tiles_enabled_flag"]:
        cols = br.ue(); rows = br.ue()
        p["num_tile_columns_minus1"] = cols
        p["num_tile_rows_minus1"] = rows
        p["uniform_spacing_flag"] = br.flag()
        if not p["uniform_spacing_flag"]:
            p["column_width_minus1"] = [br.ue() for _ in range(cols)]
            p["row_height_minus1"] = [br.ue() for _ in range(rows)]
        p["loop_filter_across_tiles_enabled_flag"] = br.flag()
    p["pps_loop_filter_across_slices_enabled_flag"] = br.flag()
    p["deblocking_filter_control_present_flag"] = br.flag()
    if p["deblocking_filter_control_present_flag"]:
        p["deblocking_filter_override_enabled_flag"] = br.flag()
        p["pps_deblocking_filter_disabled_flag"] = br.flag()
        if not p["pps_deblocking_filter_disabled_flag"]:
            p["pps_beta_offset_div2"] = br.se()
            p["pps_tc_offset_div2"] = br.se()
    p["pps_scaling_list_data_present_flag"] = br.flag()
    if p["pps_scaling_list_data_present_flag"]:
        scaling_list_data(br)
    p["lists_modification_present_flag"] = br.flag()
    p["log2_parallel_merge_level_minus2"] = br.ue()
    p["slice_segment_header_extension_present_flag"] = br.flag()
    p["pps_extension_present_flag"] = br.flag()
    return p


def ceil_log2(x: int) -> int:
    return max(0, (x - 1).bit_length()) if x > 1 else 0


def parse_slice_header_payload(rbsp: bytes, nal_type: int, sps: dict, pps: dict) -> dict:
    """Parse the leading fields of a VCL slice header (enough for AU/POC/slice type)."""
    br = BitReader(rbsp)
    out = {"nal_type": nal_type}
    out["first_slice_segment_in_pic_flag"] = br.flag()
    if 16 <= nal_type <= 23:
        out["no_output_of_prior_pics_flag"] = br.flag()
    out["slice_pic_parameter_set_id"] = br.ue()
    if not out["first_slice_segment_in_pic_flag"]:
        if pps.get("dependent_slice_segments_enabled_flag"):
            out["dependent_slice_segment_flag"] = br.flag()
        ctb_size = 1 << (sps["log2_min_luma_coding_block_size_minus3"] + 3 +
                         sps["log2_diff_max_min_luma_coding_block_size"])
        pic_size_in_ctbs = ((sps["pic_width_in_luma_samples"] + ctb_size - 1) // ctb_size) * \
                           ((sps["pic_height_in_luma_samples"] + ctb_size - 1) // ctb_size)
        out["slice_segment_address"] = br.u(ceil_log2(pic_size_in_ctbs))
        if out.get("dependent_slice_segment_flag"):
            return out
    for _ in range(pps.get("num_extra_slice_header_bits", 0)):
        br.flag()
    out["slice_type"] = br.ue()
    if pps.get("output_flag_present_flag"):
        br.flag()
    if sps.get("separate_colour_plane_flag"):
        br.skip(2)
    is_idr = nal_type in (19, 20)
    out["is_idr"] = is_idr
    if not is_idr:
        log2_poc = sps["log2_max_pic_order_cnt_lsb_minus4"] + 4
        out["slice_pic_order_cnt_lsb"] = br.u(log2_poc)
        if sps["num_short_term_ref_pic_sets"] > 0:
            out["short_term_ref_pic_set_sps_flag"] = br.flag()
            if not out["short_term_ref_pic_set_sps_flag"]:
                # explicit RPS is repeated in slice header; parsing is not needed for summary
                out["explicit_slice_rps"] = True
            else:
                if sps["num_short_term_ref_pic_sets"] > 1:
                    out["short_term_ref_pic_set_idx"] = br.u(ceil_log2(sps["num_short_term_ref_pic_sets"]))
        else:
            out["short_term_ref_pic_set_sps_flag"] = 0
            out["explicit_slice_rps"] = True
    return out


def analyze_stream(data: bytes, nal_length: Optional[int] = None) -> dict:
    if nal_length is None:
        nals = split_annexb(data)
        input_format = "annexb"
    else:
        nals = split_length_prefixed(data, nal_length)
        input_format = "length_prefixed_%d" % nal_length
    records = []
    vps_map: Dict[int, dict] = {}
    sps_map: Dict[int, dict] = {}
    pps_map: Dict[int, dict] = {}
    for idx, nal in enumerate(nals):
        hdr = parse_nal_header(nal)
        ntype = hdr["nal_unit_type"]
        rec = {"index": idx, "size": len(nal), "type": ntype,
               "type_name": NAL_TYPE_NAMES.get(ntype, "RESERVED_%d" % ntype),
               "layer_id": hdr["nuh_layer_id"], "temporal_id_plus1": hdr["nuh_temporal_id_plus1"]}
        if ntype in (32, 33, 34) or ntype < 32:
            rbsp = remove_emulation_prevention(nal[2:])
            try:
                if ntype == 32:
                    v = parse_vps(rbsp); rec["vps"] = v
                    vps_map[v["vps_video_parameter_set_id"]] = v
                elif ntype == 33:
                    s = parse_sps(rbsp); rec["sps"] = s
                    sps_map[s["sps_seq_parameter_set_id"]] = s
                elif ntype == 34:
                    p = parse_pps(rbsp); rec["pps"] = p
                    pps_map[p["pps_pic_parameter_set_id"]] = p
                else:
                    rec["hdr_only"] = True
            except BitstreamError as exc:
                rec["parse_error"] = str(exc)
        records.append(rec)

    # second pass: slice headers with tables
    pictures = []
    for rec in records:
        ntype = rec["type"]
        if ntype < 32:
            nal = nals[rec["index"]]
            rbsp = remove_emulation_prevention(nal[2:])
            try:
                # peek pps id (first bit + optional IRAP flag then ue)
                br = BitReader(rbsp)
                first = br.flag()
                if 16 <= ntype <= 23:
                    br.flag()
                pps_id = br.ue()
                pps = pps_map.get(pps_id)
                if pps is None:
                    rec["slice_error"] = "PPS id %d not present before slice" % pps_id
                    continue
                sps = sps_map.get(pps["pps_seq_parameter_set_id"])
                if sps is None:
                    rec["slice_error"] = "SPS id %d not present" % pps["pps_seq_parameter_set_id"]
                    continue
                sh = parse_slice_header_payload(rbsp, ntype, sps, pps)
                rec["slice"] = sh
                if sh.get("first_slice_segment_in_pic_flag"):
                    pictures.append({
                        "au_index": len(pictures),
                        "first_nal_index": rec["index"],
                        "first_nal_type": ntype,
                        "first_nal_type_name": rec["type_name"],
                        "first_slice_type": sh.get("slice_type"),
                        "slice_type_name": SLICE_TYPE_NAMES.get(sh.get("slice_type"), "?"),
                        "slice_pic_order_cnt_lsb": sh.get("slice_pic_order_cnt_lsb"),
                        "slices": 1,
                        "pps_id": sh.get("slice_pic_parameter_set_id"),
                        "is_idr": sh.get("is_idr", False),
                    })
                elif pictures:
                    pictures[-1]["slices"] += 1
            except BitstreamError as exc:
                rec["slice_error"] = str(exc)

    # SPS summary + Apple limit checks
    sps_summaries = []
    checks = []
    for sid, s in sorted(sps_map.items()):
        dpb = s["ordering"][-1]["sps_max_dec_pic_buffering_minus1"] + 1
        reorder = s["ordering"][-1]["sps_max_num_reorder_pics"]
        ctb_log2 = s["log2_min_luma_coding_block_size_minus3"] + 3 + \
            s["log2_diff_max_min_luma_coding_block_size"]
        crop_w = s["pic_width_in_luma_samples"]
        crop_h = s["pic_height_in_luma_samples"]
        if s.get("conformance_window_flag"):
            sub_w = 2 if s["chroma_format_idc"] in (1, 2) else 1
            sub_h = 2 if s["chroma_format_idc"] == 1 else 1
            crop_w -= sub_w * (s.get("conf_win_left_offset", 0) + s.get("conf_win_right_offset", 0))
            crop_h -= sub_h * (s.get("conf_win_top_offset", 0) + s.get("conf_win_bottom_offset", 0))
        rps_counts = [(r["num_negative_pics"], r["num_positive_pics"], r["NumDeltaPocs"])
                      for r in s["short_term_ref_pic_sets"]]
        max_neg = max([r[0] for r in rps_counts], default=0)
        max_pos = max([r[1] for r in rps_counts], default=0)
        max_delta = max([r[2] for r in rps_counts], default=0)
        ptl = s["ptl"]
        summary = {
            "sps_id": sid,
            "profile_space": ptl.get("general_profile_space"),
            "tier_flag": ptl.get("general_tier_flag"),
            "profile_idc": ptl.get("general_profile_idc"),
            "profile_name": PROFILE_NAMES.get(ptl.get("general_profile_idc"), "Other"),
            "level_idc": ptl.get("general_level_idc"),
            "level": round(ptl.get("general_level_idc", 0) / 30.0, 2),
            "sps_max_sub_layers_minus1": s["sps_max_sub_layers_minus1"],
            "chroma_format_idc": s["chroma_format_idc"],
            "bit_depth_luma": s["bit_depth_luma_minus8"] + 8,
            "bit_depth_chroma": s["bit_depth_chroma_minus8"] + 8,
            "pic_width_in_luma_samples": s["pic_width_in_luma_samples"],
            "pic_height_in_luma_samples": s["pic_height_in_luma_samples"],
            "coded_width": crop_w, "coded_height": crop_h,
            "conformance_window_flag": s["conformance_window_flag"],
            "log2_ctb_size": ctb_log2,
            "ctb_grid": ((s["pic_width_in_luma_samples"] + (1 << ctb_log2) - 1) >> ctb_log2,
                         (s["pic_height_in_luma_samples"] + (1 << ctb_log2) - 1) >> ctb_log2),
            "log2_max_pic_order_cnt_lsb": s["log2_max_pic_order_cnt_lsb_minus4"] + 4,
            "sps_max_dec_pic_buffering_minus1": s["ordering"][-1]["sps_max_dec_pic_buffering_minus1"],
            "dpb_size": dpb,
            "sps_max_num_reorder_pics": reorder,
            "sps_max_latency_increase_plus1": s["ordering"][-1]["sps_max_latency_increase_plus1"],
            "num_short_term_ref_pic_sets": s["num_short_term_ref_pic_sets"],
            "rps_summary": [
                {"idx": r["st_rps_idx"], "neg": r["num_negative_pics"], "pos": r["num_positive_pics"],
                 "NumDeltaPocs": r["NumDeltaPocs"],
                 "inter_pred": r["inter_ref_pic_set_prediction_flag"]}
                for r in s["short_term_ref_pic_sets"]
            ],
            "max_rps_negative": max_neg, "max_rps_positive": max_pos, "max_rps_delta_pocs": max_delta,
            "sps_temporal_mvp_enabled_flag": s["sps_temporal_mvp_enabled_flag"],
            "strong_intra_smoothing_enabled_flag": s["strong_intra_smoothing_enabled_flag"],
            "vui_parameters_present_flag": s["vui_parameters_present_flag"],
        }
        sps_summaries.append(summary)
        checks.extend([
            {"check": "sps_id < SPS_SLOTS(16)", "pass": sid < APPLE_LIMITS["SPS_SLOTS"], "value": sid},
            {"check": "num_short_term_ref_pic_sets <= 65", "pass": s["num_short_term_ref_pic_sets"] <= 65,
             "value": s["num_short_term_ref_pic_sets"]},
            {"check": "DPB size <= HEVC_MAX_DPB(16)", "pass": dpb <= APPLE_LIMITS["HEVC_MAX_DPB"], "value": dpb},
            {"check": "dpb + 2 back buffers <= 22 surfaces", "pass": dpb + 2 <= APPLE_LIMITS["DPB_MAX_BUF_PLUS_BACK"],
             "value": dpb + 2},
            {"check": "RPS negative pics < 16", "pass": max_neg <= APPLE_LIMITS["HEVC_MAX_DPB"], "value": max_neg},
            {"check": "RPS positive pics < 16", "pass": max_pos <= APPLE_LIMITS["HEVC_MAX_DPB"], "value": max_pos},
            {"check": "RPS NumDeltaPocs < 16", "pass": max_delta <= APPLE_LIMITS["HEVC_MAX_DPB"], "value": max_delta},
        ])
    for pid in sorted(pps_map):
        checks.append({"check": "pps_id < PPS_SLOTS(64)", "pass": pid < APPLE_LIMITS["PPS_SLOTS"], "value": pid})
    checks.append({"check": "VPS count <= VPS_SLOTS(1)", "pass": len(vps_map) <= APPLE_LIMITS["VPS_SLOTS"],
                   "value": len(vps_map)})
    max_slices = max([p["slices"] for p in pictures], default=0)
    checks.append({"check": "slices per picture <= 240", "pass": max_slices <= APPLE_LIMITS["MAX_SLICES_PER_PICTURE"],
                   "value": max_slices})

    type_counts: Dict[str, int] = {}
    for rec in records:
        type_counts[rec["type_name"]] = type_counts.get(rec["type_name"], 0) + 1
    return {
        "input_format": input_format,
        "input_size": len(data),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "nal_count": len(nals),
        "nal_type_counts": type_counts,
        "vps": {str(k): v for k, v in vps_map.items()},
        "sps": sps_summaries,
        "pps": {str(k): v for k, v in pps_map.items()},
        "pictures": pictures,
        "picture_count": len(pictures),
        "apple_limits_check": checks,
        "apple_limits_all_pass": all(c["pass"] for c in checks),
        "nals": records,
    }


def print_text(res: dict) -> None:
    print("HEVC stream analysis (pure software parameter-set / slice / DPB analyzer)")
    print("  input: %s, %d bytes, sha256=%s" % (res["input_format"], res["input_size"], res["input_sha256"]))
    print("  NAL units: %d  types: %s" % (res["nal_count"], ", ".join(
        "%s=%d" % (k, v) for k, v in sorted(res["nal_type_counts"].items()))))
    for vid, v in res["vps"].items():
        ptl = v["ptl"]
        print("  VPS id=%s: max_layers_minus1=%d max_sub_layers_minus1=%d profile_idc=%d level_idc=%d "
              "num_layer_sets_minus1=%d" % (vid, v["vps_max_layers_minus1"], v["vps_max_sub_layers_minus1"],
                                            ptl["general_profile_idc"], ptl["general_level_idc"],
                                            v["vps_num_layer_sets_minus1"]))
    for s in res["sps"]:
        print("  SPS id=%d: %s profile_idc=%d level_idc=%d (%.1f) %dx%d (coded %dx%d) chroma=%d "
              "bitdepth=%d/%d log2_ctb=%d ctb_grid=%dx%d" % (
                  s["sps_id"], s["profile_name"], s["profile_idc"], s["level_idc"], s["level"],
                  s["pic_width_in_luma_samples"], s["pic_height_in_luma_samples"],
                  s["coded_width"], s["coded_height"], s["chroma_format_idc"],
                  s["bit_depth_luma"], s["bit_depth_chroma"], s["log2_ctb_size"],
                  s["ctb_grid"][0], s["ctb_grid"][1]))
        print("           DPB: sps_max_dec_pic_buffering_minus1=%d -> dpb_size=%d, max_num_reorder=%d, "
              "latency_plus1=%d, num_st_rps=%d, log2_poc_lsb=%d" % (
                  s["sps_max_dec_pic_buffering_minus1"], s["dpb_size"], s["sps_max_num_reorder_pics"],
                  s["sps_max_latency_increase_plus1"], s["num_short_term_ref_pic_sets"],
                  s["log2_max_pic_order_cnt_lsb"]))
        for r in s["rps_summary"]:
            print("           RPS[%d]: neg=%d pos=%d NumDeltaPocs=%d inter_pred=%d" % (
                r["idx"], r["neg"], r["pos"], r["NumDeltaPocs"], r["inter_pred"]))
    for pid, p in res["pps"].items():
        print("  PPS id=%s: sps_id=%d tiles=%d entropy_sync=%d dependent_slices=%d extra_slice_bits=%d "
              "weighted_pred=%d weighted_bipred=%d init_qp_minus26=%d" % (
                  pid, p["pps_seq_parameter_set_id"], p["tiles_enabled_flag"],
                  p["entropy_coding_sync_enabled_flag"], p["dependent_slice_segments_enabled_flag"],
                  p["num_extra_slice_header_bits"], p["weighted_pred_flag"], p["weighted_bipred_flag"],
                  p["init_qp_minus26"]))
    print("  pictures (access units): %d" % res["picture_count"])
    for p in res["pictures"]:
        print("    AU %d: nal=%s slice_type=%s(%d) slices=%d poc_lsb=%s idr=%s" % (
            p["au_index"], p["first_nal_type_name"], p["slice_type_name"], p["first_slice_type"],
            p["slices"], p["slice_pic_order_cnt_lsb"], p["is_idr"]))
    print("  Apple iOS 11.4.1 CHEVCDecoder host-limit checks (%s):" %
          ("all pass" if res["apple_limits_all_pass"] else "violations present"))
    for c in res["apple_limits_check"]:
        print("    [%s] %s (value=%s)" % ("PASS" if c["pass"] else "FAIL", c["check"], c["value"]))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    p_parse = sub.add_parser("parse", help="parse an Annex-B or length-prefixed HEVC stream")
    p_parse.add_argument("--input", required=True)
    p_parse.add_argument("--json", action="store_true")
    p_parse.add_argument("--nal-length", type=int, default=None, choices=[1, 2, 4],
                         help="input is a length-prefixed NAL stream with this prefix size")
    p_cmp = sub.add_parser("selftest", help="internal unit checks")
    args = ap.parse_args(argv)

    if args.cmd == "selftest":
        return run_selftest()
    if args.cmd != "parse":
        ap.print_help()
        return 2
    with open(args.input, "rb") as fh:
        data = fh.read()
    res = analyze_stream(data, args.nal_length)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print_text(res)
    return 0 if res["apple_limits_all_pass"] else 1


def run_selftest() -> int:
    checks = 0
    assert remove_emulation_prevention(b"\x00\x00\x03\x01") == b"\x00\x00\x01"
    assert remove_emulation_prevention(b"\x00\x00\x03\x00") == b"\x00\x00\x00"
    checks += 2
    br = BitReader(bytes([0b1010_0110, 0b1000_0000]))
    assert br.u(1) == 1 and br.u(3) == 2 and br.flag() == 0
    assert br.ue() == 0  # next bit is '1'
    checks += 2
    assert BitReader(bytes([0b0100_0000])).ue() == 1   # '010' -> zeros=1, suffix 0
    assert BitReader(bytes([0b0010_0100])).se() == 2   # ue=3 -> se=2
    assert BitReader(bytes([0b0010_0100])).ue() == 3
    checks += 3
    nals = [bytes([0x40, 0x01, 0x0C]), bytes([0x42, 0x01, 0x01])]
    lp = annexb_to_length_prefixed(nals, 4)
    assert split_length_prefixed(lp, 4) == nals
    checks += 1
    annexb = b"\x00\x00\x00\x01" + nals[0] + b"\x00\x00\x01" + nals[1]
    assert split_annexb(annexb) == nals
    checks += 1
    hdr = parse_nal_header(bytes([0x40, 0x01]))
    assert hdr["nal_unit_type"] == 32 and hdr["nuh_layer_id"] == 0 and hdr["nuh_temporal_id_plus1"] == 1
    checks += 1
    print("hevc_ps_analyzer selftest: %d checks, 0 failures -> PASS" % checks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
