/* SPDX-License-Identifier: MIT */
/*
 * chevc_ps.c -- ITU-T H.265 parameter-set and slice-segment-header parsers.
 *
 * Implemented per H.265 (HEVC) 2013 syntax:
 *   7.3.3   profile_tier_level( )
 *   7.3.4   scaling_list_data( )
 *   7.3.2.1 video_parameter_set_rbsp( )
 *   7.3.2.2.1 seq_parameter_set_rbsp( )
 *   7.3.2.3.1 pic_parameter_set_rbsp( )
 *   7.3.6.1 slice_segment_header( ) + 7.3.7 st_ref_pic_set( ) + 7.3.7.1 pred_weight_table( )
 *   7.4.8   RPS derivation (explicit and inter-RPS predicted)
 *
 * All reads are bounds-checked; any truncation yields
 * CHEVC_ERR_INVALID_BITSTREAM.  No malformed-stream exploitation logic is
 * present: the parser only rejects out-of-range syntax.
 */
#include <string.h>

#include "chevc_internal.h"

#define PSC_U(br, n, dst) do { if (chevc_br_u((br), (n), &(dst)) != 0) return CHEVC_ERR_INVALID_BITSTREAM; } while (0)
#define PSC_FLAG(br, dst) do { if (chevc_br_flag((br), &(dst)) != 0) return CHEVC_ERR_INVALID_BITSTREAM; } while (0)
#define PSC_UE(br, dst) do { if (chevc_br_ue((br), &(dst)) != 0) return CHEVC_ERR_INVALID_BITSTREAM; } while (0)
#define PSC_SE(br, dst) do { if (chevc_br_se((br), &(dst)) != 0) return CHEVC_ERR_INVALID_BITSTREAM; } while (0)
#define PSC_SKIP(br, n) do { if (chevc_br_skip((br), (n)) != 0) return CHEVC_ERR_INVALID_BITSTREAM; } while (0)

/* ------------------------------------------------------------------------- */
/* 7.3.3 profile_tier_level( )                                               */
/* ------------------------------------------------------------------------- */

static chevc_status parse_ptl(chevc_bitreader *br, uint32_t profile_present,
                              uint32_t max_sub_layers_minus1, chevc_ptl_info *out)
{
    uint32_t i;
    uint32_t v = 0;

    if (profile_present) {
        uint32_t flags4 = 0;
        uint64_t acc;
        uint32_t chunk;

        PSC_U(br, 2, v);
        out->general_profile_space = (uint8_t)v;
        PSC_FLAG(br, v);
        out->general_tier_flag = (uint8_t)v;
        PSC_U(br, 5, v);
        out->general_profile_idc = (uint8_t)v;
        PSC_U(br, 32, v);
        out->general_profile_compatibility_flags = v;

        PSC_FLAG(br, v);
        out->general_progressive_source_flag = (uint8_t)v;
        flags4 = (flags4 << 1) | (v & 1u);
        PSC_FLAG(br, v);
        out->general_interlaced_source_flag = (uint8_t)v;
        flags4 = (flags4 << 1) | (v & 1u);
        PSC_FLAG(br, v);
        out->general_non_packed_constraint_flag = (uint8_t)v;
        flags4 = (flags4 << 1) | (v & 1u);
        PSC_FLAG(br, v);
        out->general_frame_only_constraint_flag = (uint8_t)v;
        flags4 = (flags4 << 1) | (v & 1u);

        /* 44 constraint bits -> together with the 4 flags: 48 bits */
        acc = (uint64_t)flags4;
        for (i = 0; i < 6u; i++) {
            chunk = (i == 5u) ? 4u : 8u;
            PSC_U(br, chunk, v);
            acc = (acc << chunk) | (uint64_t)v;
        }
        for (i = 0; i < 6u; i++)
            out->general_constraint_bits[i] = (uint8_t)((acc >> (8u * (5u - i))) & 0xFFu);
    }
    PSC_U(br, 8, v);
    out->general_level_idc = (uint8_t)v;

    {
        uint32_t sub_profile_present[8];
        uint32_t sub_level_present[8];
        memset(sub_profile_present, 0, sizeof(sub_profile_present));
        memset(sub_level_present, 0, sizeof(sub_level_present));
        for (i = 0; i < max_sub_layers_minus1; i++) {
            PSC_FLAG(br, sub_profile_present[i]);
            PSC_FLAG(br, sub_level_present[i]);
        }
        if (max_sub_layers_minus1 > 0u) {
            for (i = max_sub_layers_minus1; i < 8u; i++)
                PSC_SKIP(br, 2);
        }
        for (i = 0; i < max_sub_layers_minus1; i++) {
            if (sub_profile_present[i])
                PSC_SKIP(br, 2 + 1 + 5 + 32 + 4 + 44);
            if (sub_level_present[i])
                PSC_SKIP(br, 8);
        }
    }
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* 7.3.4 scaling_list_data( ) (parsed and discarded)                         */
/* ------------------------------------------------------------------------- */

static chevc_status parse_scaling_list_data(chevc_bitreader *br)
{
    uint32_t size_id;
    uint32_t matrix_id;
    uint32_t tmp;
    int32_t stmp;

    for (size_id = 0; size_id < 4u; size_id++) {
        uint32_t step = (size_id == 3u) ? 3u : 1u;

        for (matrix_id = 0; matrix_id < 6u; matrix_id += step) {
            uint32_t pred = 0;
            PSC_FLAG(br, pred);
            if (!pred) {
                PSC_UE(br, tmp);
            } else {
                uint32_t coef_num;
                uint32_t k;

                if (size_id > 1u) {
                    PSC_SE(br, stmp);
                    if (stmp < -128 || stmp > 127)
                        return CHEVC_ERR_INVALID_BITSTREAM;
                }
                coef_num = 1u << (4u + (size_id << 1));
                if (coef_num > 64u)
                    coef_num = 64u;
                for (k = 0; k < coef_num; k++) {
                    PSC_SE(br, stmp);
                    if (stmp < -128 || stmp > 127)
                        return CHEVC_ERR_INVALID_BITSTREAM;
                }
            }
        }
    }
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* 7.3.7 + 7.4.8 st_ref_pic_set( )                                           */
/* ------------------------------------------------------------------------- */

static chevc_status st_ref_pic_set(chevc_bitreader *br, uint32_t st_rps_idx, uint32_t num_st_rps,
                                   const chevc_rps *prev_sets, chevc_rps *out)
{
    uint32_t inter = 0;
    uint32_t j;

    memset(out, 0, sizeof(*out));

    if (st_rps_idx != 0u) {
        PSC_FLAG(br, inter);
    }
    out->inter_ref_pic_set_prediction_flag = (uint8_t)inter;

    if (inter) {
        uint32_t delta_idx_minus1 = 0;
        uint32_t ref_idx;
        const chevc_rps *ref;
        uint32_t delta_rps_sign = 0;
        uint32_t abs_delta_rps_minus1 = 0;
        int32_t delta_rps;
        uint32_t num_delta_pocs_ref;
        uint8_t used_by_curr[2u * CHEVC_MAX_RPS_PICS + 2u];
        uint8_t use_delta[2u * CHEVC_MAX_RPS_PICS + 2u];
        int32_t d0[CHEVC_MAX_RPS_PICS * 2u + 2u];
        int32_t d1[CHEVC_MAX_RPS_PICS * 2u + 2u];
        uint8_t u0[CHEVC_MAX_RPS_PICS * 2u + 2u];
        uint8_t u1[CHEVC_MAX_RPS_PICS * 2u + 2u];
        uint32_t n_neg = 0;
        uint32_t n_pos = 0;
        uint32_t num_neg_ref;
        uint32_t num_pos_ref;

        if (prev_sets == NULL)
            return CHEVC_ERR_INVALID_BITSTREAM;
        if (st_rps_idx == num_st_rps) {
            /* explicit slice-header RPS: delta_idx_minus1 present */
            PSC_UE(br, delta_idx_minus1);
            if (delta_idx_minus1 + 1u > st_rps_idx)
                return CHEVC_ERR_INVALID_BITSTREAM;
            ref_idx = st_rps_idx - (delta_idx_minus1 + 1u);
        } else {
            if (st_rps_idx == 0u)
                return CHEVC_ERR_INVALID_BITSTREAM;
            ref_idx = st_rps_idx - 1u;
        }
        if (ref_idx >= st_rps_idx)
            return CHEVC_ERR_INVALID_BITSTREAM;
        ref = &prev_sets[ref_idx];
        num_neg_ref = ref->num_negative_pics;
        num_pos_ref = ref->num_positive_pics;
        if (num_neg_ref > CHEVC_MAX_RPS_PICS || num_pos_ref > CHEVC_MAX_RPS_PICS)
            return CHEVC_ERR_INVALID_BITSTREAM;
        num_delta_pocs_ref = num_neg_ref + num_pos_ref;

        PSC_FLAG(br, delta_rps_sign);
        PSC_UE(br, abs_delta_rps_minus1);
        if (abs_delta_rps_minus1 > 32767u)
            return CHEVC_ERR_INVALID_BITSTREAM;
        delta_rps = (delta_rps_sign != 0u ? -1 : 1) * (int32_t)(abs_delta_rps_minus1 + 1u);

        for (j = 0; j <= num_delta_pocs_ref; j++) {
            uint32_t u = 0;
            PSC_FLAG(br, u);
            used_by_curr[j] = (uint8_t)u;
            if (!u) {
                uint32_t ud = 0;
                PSC_FLAG(br, ud);
                use_delta[j] = (uint8_t)ud;
            } else {
                use_delta[j] = 1u;
            }
        }

        /* Negatives: positive list first (reversed), then deltaRps, then negative list */
        for (j = num_pos_ref; j > 0u; j--) {
            uint32_t pj = j - 1u;
            int32_t d_poc = ref->positive[pj].delta_poc + delta_rps;
            uint32_t idx = num_neg_ref + pj;

            if (d_poc < 0 && use_delta[idx]) {
                if (n_neg >= CHEVC_MAX_RPS_PICS * 2u + 2u)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                d0[n_neg] = d_poc;
                u0[n_neg] = used_by_curr[idx];
                n_neg++;
            }
        }
        if (delta_rps < 0 && use_delta[num_delta_pocs_ref]) {
            if (n_neg >= CHEVC_MAX_RPS_PICS * 2u + 2u)
                return CHEVC_ERR_INVALID_BITSTREAM;
            d0[n_neg] = delta_rps;
            u0[n_neg] = used_by_curr[num_delta_pocs_ref];
            n_neg++;
        }
        for (j = 0; j < num_neg_ref; j++) {
            int32_t d_poc = ref->negative[j].delta_poc + delta_rps;

            if (d_poc < 0 && use_delta[j]) {
                if (n_neg >= CHEVC_MAX_RPS_PICS * 2u + 2u)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                d0[n_neg] = d_poc;
                u0[n_neg] = used_by_curr[j];
                n_neg++;
            }
        }

        /* Positives: negative list first (reversed), then deltaRps, then positive list */
        for (j = num_neg_ref; j > 0u; j--) {
            uint32_t nj = j - 1u;
            int32_t d_poc = ref->negative[nj].delta_poc + delta_rps;

            if (d_poc > 0 && use_delta[nj]) {
                if (n_pos >= CHEVC_MAX_RPS_PICS * 2u + 2u)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                d1[n_pos] = d_poc;
                u1[n_pos] = used_by_curr[nj];
                n_pos++;
            }
        }
        if (delta_rps > 0 && use_delta[num_delta_pocs_ref]) {
            if (n_pos >= CHEVC_MAX_RPS_PICS * 2u + 2u)
                return CHEVC_ERR_INVALID_BITSTREAM;
            d1[n_pos] = delta_rps;
            u1[n_pos] = used_by_curr[num_delta_pocs_ref];
            n_pos++;
        }
        for (j = 0; j < num_pos_ref; j++) {
            int32_t d_poc = ref->positive[j].delta_poc + delta_rps;
            uint32_t idx = num_neg_ref + j;

            if (d_poc > 0 && use_delta[idx]) {
                if (n_pos >= CHEVC_MAX_RPS_PICS * 2u + 2u)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                d1[n_pos] = d_poc;
                u1[n_pos] = used_by_curr[idx];
                n_pos++;
            }
        }

        if (n_neg > CHEVC_MAX_RPS_PICS || n_pos > CHEVC_MAX_RPS_PICS)
            return CHEVC_ERR_LIMIT_EXCEEDED;
        for (j = 0; j < n_neg; j++) {
            out->negative[j].delta_poc = d0[j];
            out->negative[j].used_by_curr_pic = u0[j];
        }
        for (j = 0; j < n_pos; j++) {
            out->positive[j].delta_poc = d1[j];
            out->positive[j].used_by_curr_pic = u1[j];
        }
        out->num_negative_pics = n_neg;
        out->num_positive_pics = n_pos;
        out->num_delta_pocs = n_neg + n_pos;
        return CHEVC_OK;
    }

    /* Explicit (non-predicted) RPS */
    {
        uint32_t num_neg = 0;
        uint32_t num_pos = 0;
        int32_t prev = 0;
        uint32_t minus1 = 0;
        uint32_t used = 0;

        PSC_UE(br, num_neg);
        PSC_UE(br, num_pos);
        if (num_neg > CHEVC_MAX_RPS_PICS || num_pos > CHEVC_MAX_RPS_PICS)
            return CHEVC_ERR_LIMIT_EXCEEDED;
        for (j = 0; j < num_neg; j++) {
            PSC_UE(br, minus1);
            PSC_FLAG(br, used);
            if (minus1 > 32767u)
                return CHEVC_ERR_INVALID_BITSTREAM;
            prev = prev - (int32_t)(minus1 + 1u);
            out->negative[j].delta_poc = prev;
            out->negative[j].used_by_curr_pic = (uint8_t)used;
        }
        prev = 0;
        for (j = 0; j < num_pos; j++) {
            PSC_UE(br, minus1);
            PSC_FLAG(br, used);
            if (minus1 > 32767u)
                return CHEVC_ERR_INVALID_BITSTREAM;
            prev = prev + (int32_t)(minus1 + 1u);
            out->positive[j].delta_poc = prev;
            out->positive[j].used_by_curr_pic = (uint8_t)used;
        }
        out->num_negative_pics = num_neg;
        out->num_positive_pics = num_pos;
        out->num_delta_pocs = num_neg + num_pos;
    }
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* 7.3.2.1 video_parameter_set_rbsp( )                                       */
/* ------------------------------------------------------------------------- */

chevc_status chevc_ps_parse_vps(const uint8_t *rbsp, size_t len, chevc_vps_info *out_info)
{
    chevc_bitreader br;
    chevc_br_init(&br, rbsp, len);
    memset(out_info, 0, sizeof(*out_info));
    out_info->struct_size = (uint32_t)sizeof(*out_info);

    {
        uint32_t v = 0;
        uint32_t max_sub = 0;
        uint32_t ordering_flag = 0;
        uint32_t start;
        uint32_t i;
        uint32_t layer_sets = 0;

        PSC_U(&br, 4, v);
        out_info->vps_id = v;
        PSC_FLAG(&br, v);
        out_info->vps_base_layer_internal_flag = (uint8_t)v;
        PSC_FLAG(&br, v);
        out_info->vps_base_layer_available_flag = (uint8_t)v;
        PSC_U(&br, 6, v);
        out_info->vps_max_layers_minus1 = (uint8_t)v;
        PSC_U(&br, 3, max_sub);
        if (max_sub > 6u)
            return CHEVC_ERR_INVALID_BITSTREAM;
        out_info->vps_max_sub_layers_minus1 = (uint8_t)max_sub;
        PSC_FLAG(&br, v);
        out_info->vps_temporal_id_nesting_flag = (uint8_t)v;
        PSC_U(&br, 16, v);
        if (v != 0xFFFFu)
            return CHEVC_ERR_INVALID_BITSTREAM;
        {
            chevc_status st = parse_ptl(&br, 1u, max_sub, &out_info->ptl);
            if (st != CHEVC_OK)
                return st;
        }
        PSC_FLAG(&br, ordering_flag);
        out_info->vps_sub_layer_ordering_info_present_flag = (uint8_t)ordering_flag;
        start = ordering_flag ? 0u : max_sub;
        for (i = start; i <= max_sub; i++) {
            uint32_t dpb = 0, reorder = 0, latency = 0;
            PSC_UE(&br, dpb);
            PSC_UE(&br, reorder);
            PSC_UE(&br, latency);
            if (dpb > 15u || reorder > 16u || latency > 1024u)
                return CHEVC_ERR_INVALID_BITSTREAM;
        }
        PSC_U(&br, 6, v);
        out_info->vps_max_layer_id = (uint8_t)v;
        PSC_UE(&br, layer_sets);
        if (layer_sets > 1023u)
            return CHEVC_ERR_INVALID_BITSTREAM;
        out_info->vps_num_layer_sets_minus1 = layer_sets;
        if (layer_sets > 0u) {
            uint32_t i2;
            for (i2 = 1; i2 <= layer_sets; i2++)
                PSC_SKIP(&br, (uint32_t)out_info->vps_max_layer_id + 1u);
        }
    }
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* 7.3.2.2.1 seq_parameter_set_rbsp( )                                       */
/* ------------------------------------------------------------------------- */

chevc_status chevc_ps_parse_sps(const uint8_t *rbsp, size_t len, chevc_sps_slot *slot)
{
    chevc_bitreader br;
    chevc_sps_info *s = &slot->info;
    uint32_t v = 0;
    uint32_t max_sub = 0;
    uint32_t chroma = 0;
    uint32_t separate = 0;
    uint32_t width = 0, height = 0;
    uint32_t crop_flag = 0;
    uint32_t crop_l = 0, crop_r = 0, crop_t = 0, crop_b = 0;
    uint32_t bd_luma_minus8 = 0, bd_chroma_minus8 = 0;
    uint32_t log2_poc_minus4 = 0;
    uint32_t ordering_flag = 0;
    uint32_t last_dpb_minus1 = 0, last_reorder = 0, last_latency = 0;
    uint32_t log2_min_cb = 0, log2_diff_cb = 0;
    uint32_t log2_min_tb = 0, log2_diff_tb = 0;
    uint32_t max_th_inter = 0, max_th_intra = 0;
    uint32_t num_st_rps = 0;
    uint32_t i;
    uint32_t log2_ctb;
    uint32_t ctb_size;

    memset(slot, 0, sizeof(*slot));
    s->struct_size = (uint32_t)sizeof(*s);
    chevc_br_init(&br, rbsp, len);

    PSC_U(&br, 4, v);
    s->vps_id = v;
    PSC_U(&br, 3, max_sub);
    if (max_sub > 6u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    s->sps_max_sub_layers_minus1 = (uint8_t)max_sub;
    PSC_FLAG(&br, v);
    s->sps_temporal_id_nesting_flag = (uint8_t)v;
    {
        chevc_status st = parse_ptl(&br, 1u, max_sub, &s->ptl);
        if (st != CHEVC_OK)
            return st;
    }
    PSC_UE(&br, v);
    if (v >= CHEVC_MAX_SPS_SLOTS)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    s->sps_id = v;
    PSC_UE(&br, chroma);
    if (chroma > 3u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    s->chroma_format_idc = (uint8_t)chroma;
    if (chroma == 3u) {
        PSC_FLAG(&br, separate);
        s->separate_colour_plane_flag = (uint8_t)separate;
    }
    PSC_UE(&br, width);
    PSC_UE(&br, height);
    if (width == 0u || height == 0u || width > (1u << 20) || height > (1u << 20))
        return CHEVC_ERR_INVALID_BITSTREAM;
    s->pic_width_in_luma_samples = width;
    s->pic_height_in_luma_samples = height;
    PSC_FLAG(&br, crop_flag);
    s->conformance_window_flag = (uint8_t)crop_flag;
    if (crop_flag) {
        PSC_UE(&br, crop_l);
        PSC_UE(&br, crop_r);
        PSC_UE(&br, crop_t);
        PSC_UE(&br, crop_b);
        if (crop_l > 65536u || crop_r > 65536u || crop_t > 65536u || crop_b > 65536u)
            return CHEVC_ERR_INVALID_BITSTREAM;
    }
    {
        uint32_t sub_w = (chroma == 1u || chroma == 2u) ? 2u : 1u;
        uint32_t sub_h = (chroma == 1u) ? 2u : 1u;
        uint64_t cw = (uint64_t)crop_l + crop_r;
        uint64_t ch = (uint64_t)crop_t + crop_b;
        uint64_t crop_w = cw * sub_w;
        uint64_t crop_h = ch * sub_h;

        if (crop_w >= width || crop_h >= height)
            return CHEVC_ERR_INVALID_BITSTREAM;
        /* coded_width/coded_height are the conformance-cropped visible size. */
        s->coded_width = width - (uint32_t)crop_w;
        s->coded_height = height - (uint32_t)crop_h;
        s->conf_win_left_offset = crop_l;
        s->conf_win_right_offset = crop_r;
        s->conf_win_top_offset = crop_t;
        s->conf_win_bottom_offset = crop_b;
        s->sub_width_c = (uint8_t)sub_w;
        s->sub_height_c = (uint8_t)sub_h;
    }
    PSC_UE(&br, bd_luma_minus8);
    PSC_UE(&br, bd_chroma_minus8);
    if (bd_luma_minus8 > 8u || bd_chroma_minus8 > 8u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    s->bit_depth_luma_minus8 = (uint8_t)bd_luma_minus8;
    s->bit_depth_chroma_minus8 = (uint8_t)bd_chroma_minus8;

    PSC_UE(&br, log2_poc_minus4);
    if (log2_poc_minus4 > 12u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    s->log2_max_pic_order_cnt_lsb = (uint8_t)(log2_poc_minus4 + 4u);

    PSC_FLAG(&br, ordering_flag);
    {
        uint32_t start = ordering_flag ? 0u : max_sub;
        for (i = start; i <= max_sub; i++) {
            PSC_UE(&br, last_dpb_minus1);
            PSC_UE(&br, last_reorder);
            PSC_UE(&br, last_latency);
            if (last_dpb_minus1 > 15u || last_reorder > 16u || last_latency > 0x7FFFFFFFu)
                return CHEVC_ERR_INVALID_BITSTREAM;
        }
    }
    s->sps_max_dec_pic_buffering_minus1 = (uint8_t)last_dpb_minus1;
    s->sps_max_num_reorder_pics = (uint8_t)last_reorder;
    s->dpb_size = last_dpb_minus1 + 1u;
    s->max_latency_increase_plus1 = last_latency;

    PSC_UE(&br, log2_min_cb);
    PSC_UE(&br, log2_diff_cb);
    PSC_UE(&br, log2_min_tb);
    PSC_UE(&br, log2_diff_tb);
    PSC_UE(&br, max_th_inter);
    PSC_UE(&br, max_th_intra);
    if (log2_min_cb > 3u || log2_diff_cb > 3u || log2_min_tb > 3u || log2_diff_tb > 4u ||
        max_th_inter > 5u || max_th_intra > 5u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    log2_ctb = 3u + log2_min_cb + log2_diff_cb;
    if (log2_ctb < 4u || log2_ctb > 6u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    s->log2_min_luma_coding_block_size_minus3 = (uint8_t)log2_min_cb;
    s->log2_diff_max_min_luma_coding_block_size = (uint8_t)log2_diff_cb;
    s->log2_ctb_size = (uint8_t)log2_ctb;
    ctb_size = 1u << log2_ctb;
    s->ctb_width = (width + ctb_size - 1u) / ctb_size;
    s->ctb_height = (height + ctb_size - 1u) / ctb_size;
    if (s->ctb_width == 0u || s->ctb_height == 0u ||
        (uint64_t)s->ctb_width * (uint64_t)s->ctb_height > (1u << 22))
        return CHEVC_ERR_INVALID_BITSTREAM;

    {
        uint32_t scaling_list_enabled = 0;
        PSC_FLAG(&br, scaling_list_enabled);
        if (scaling_list_enabled) {
            uint32_t present = 0;
            PSC_FLAG(&br, present);
            if (present) {
                chevc_status st = parse_scaling_list_data(&br);
                if (st != CHEVC_OK)
                    return st;
            }
        }
    }
    PSC_FLAG(&br, v); /* amp_enabled_flag */
    PSC_FLAG(&br, v); /* sample_adaptive_offset_enabled_flag */
    {
        uint32_t sao = v;
        uint32_t pcm = 0;
        slot->sao_enabled_flag = (uint8_t)sao;
        PSC_FLAG(&br, pcm);
        if (pcm) {
            PSC_SKIP(&br, 4 + 4);
            PSC_UE(&br, v); /* log2_min_pcm_luma_coding_block_size_minus3 */
            PSC_UE(&br, v); /* log2_diff_max_min_pcm_luma_coding_block_size */
            PSC_FLAG(&br, v); /* pcm_loop_filter_disabled_flag */
        }
    }

    PSC_UE(&br, num_st_rps);
    if (num_st_rps > 64u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    if (num_st_rps > CHEVC_MAX_ST_RPS)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    s->num_short_term_ref_pic_sets = (uint8_t)num_st_rps;
    slot->num_st_rps = num_st_rps;
    for (i = 0; i < num_st_rps; i++) {
        chevc_status st = st_ref_pic_set(&br, i, num_st_rps, slot->st_rps, &slot->st_rps[i]);
        if (st != CHEVC_OK)
            return st;
        if (slot->st_rps[i].num_negative_pics > slot->max_rps_neg)
            slot->max_rps_neg = slot->st_rps[i].num_negative_pics;
        if (slot->st_rps[i].num_positive_pics > slot->max_rps_pos)
            slot->max_rps_pos = slot->st_rps[i].num_positive_pics;
        if (slot->st_rps[i].num_delta_pocs > slot->max_rps_delta)
            slot->max_rps_delta = slot->st_rps[i].num_delta_pocs;
    }

    {
        uint32_t lt_present = 0;
        PSC_FLAG(&br, lt_present);
        s->long_term_ref_pics_present_flag = (uint8_t)lt_present;
        if (lt_present) {
            uint32_t num_lt = 0;
            PSC_UE(&br, num_lt);
            if (num_lt > CHEVC_MAX_LT_REF_PICS_SPS)
                return CHEVC_ERR_INVALID_BITSTREAM;
            slot->num_lt_ref_pics_sps = num_lt;
            for (i = 0; i < num_lt; i++) {
                uint32_t poc_lsb = 0;
                uint32_t used = 0;
                PSC_U(&br, (uint32_t)s->log2_max_pic_order_cnt_lsb, poc_lsb);
                PSC_FLAG(&br, used);
                slot->lt_ref_pic_poc_lsb_sps[i] = poc_lsb;
                slot->lt_used_by_curr_pic_sps[i] = (uint8_t)used;
            }
        }
    }
    PSC_FLAG(&br, v);
    s->sps_temporal_mvp_enabled_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    s->strong_intra_smoothing_enabled_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    s->vui_parameters_present_flag = (uint8_t)v;
    (void)separate;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* 7.3.2.3.1 pic_parameter_set_rbsp( )                                       */
/* ------------------------------------------------------------------------- */

chevc_status chevc_ps_parse_pps(const uint8_t *rbsp, size_t len,
                                chevc_pps_info *out_info, chevc_pps_ext *out_ext)
{
    chevc_bitreader br;
    uint32_t v = 0;
    int32_t sv = 0;

    memset(out_info, 0, sizeof(*out_info));
    memset(out_ext, 0, sizeof(*out_ext));
    out_info->struct_size = (uint32_t)sizeof(*out_info);
    chevc_br_init(&br, rbsp, len);

    PSC_UE(&br, v);
    if (v >= CHEVC_MAX_PPS_SLOTS)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    out_info->pps_id = v;
    PSC_UE(&br, v);
    if (v >= CHEVC_MAX_SPS_SLOTS)
        return CHEVC_ERR_INVALID_BITSTREAM;
    out_info->sps_id = v;

    PSC_FLAG(&br, v);
    out_info->dependent_slice_segments_enabled_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_info->output_flag_present_flag = (uint8_t)v;
    PSC_U(&br, 3, v);
    out_info->num_extra_slice_header_bits = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_ext->sign_data_hiding_enabled_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_info->cabac_init_present_flag = (uint8_t)v;
    PSC_UE(&br, v);
    if (v > 14u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    out_info->num_ref_idx_l0_default_active_minus1 = (uint8_t)v;
    PSC_UE(&br, v);
    if (v > 14u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    out_info->num_ref_idx_l1_default_active_minus1 = (uint8_t)v;
    PSC_SE(&br, sv);
    if (sv < -63 || sv > 63)
        return CHEVC_ERR_INVALID_BITSTREAM;
    out_info->init_qp_minus26 = (int16_t)sv;
    PSC_FLAG(&br, v);
    out_ext->constrained_intra_pred_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_ext->transform_skip_enabled_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_ext->cu_qp_delta_enabled_flag = (uint8_t)v;
    if (v) {
        PSC_UE(&br, v);
        if (v > 7u)
            return CHEVC_ERR_INVALID_BITSTREAM;
        out_ext->diff_cu_qp_delta_depth = (uint8_t)v;
    }
    PSC_SE(&br, sv);
    if (sv < -12 || sv > 12)
        return CHEVC_ERR_INVALID_BITSTREAM;
    out_ext->pps_cb_qp_offset = (int8_t)sv;
    PSC_SE(&br, sv);
    if (sv < -12 || sv > 12)
        return CHEVC_ERR_INVALID_BITSTREAM;
    out_ext->pps_cr_qp_offset = (int8_t)sv;
    PSC_FLAG(&br, v);
    out_ext->pps_slice_chroma_qp_offsets_present_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_info->weighted_pred_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_info->weighted_bipred_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_ext->transquant_bypass_enabled_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_info->tiles_enabled_flag = (uint8_t)v;
    {
        uint32_t tiles = v;
        PSC_FLAG(&br, v);
        out_info->entropy_coding_sync_enabled_flag = (uint8_t)v;
        if (tiles) {
            uint32_t cols_m1 = 0, rows_m1 = 0, uniform = 0, i;
            PSC_UE(&br, cols_m1);
            PSC_UE(&br, rows_m1);
            if (cols_m1 >= CHEVC_HARD_MAX_TILE_DIM || rows_m1 >= CHEVC_HARD_MAX_TILE_DIM)
                return CHEVC_ERR_INVALID_BITSTREAM;
            out_info->num_tile_columns_minus1 = (uint16_t)cols_m1;
            out_info->num_tile_rows_minus1 = (uint16_t)rows_m1;
            PSC_FLAG(&br, uniform);
            out_info->uniform_spacing_flag = (uint8_t)uniform;
            if (!uniform) {
                for (i = 0; i < cols_m1; i++) {
                    PSC_UE(&br, v);
                    if (v > (1u << 20))
                        return CHEVC_ERR_INVALID_BITSTREAM;
                }
                for (i = 0; i < rows_m1; i++) {
                    PSC_UE(&br, v);
                    if (v > (1u << 20))
                        return CHEVC_ERR_INVALID_BITSTREAM;
                }
            }
            PSC_FLAG(&br, v);
            out_ext->loop_filter_across_tiles_enabled_flag = (uint8_t)v;
        }
    }
    PSC_FLAG(&br, v);
    out_info->loop_filter_across_slices_enabled_flag = (uint8_t)v;
    {
        uint32_t deblock_present = 0;
        PSC_FLAG(&br, deblock_present);
        out_info->deblocking_filter_control_present_flag = (uint8_t)deblock_present;
        if (deblock_present) {
            uint32_t override_enabled = 0;
            uint32_t disabled = 0;
            PSC_FLAG(&br, override_enabled);
            out_ext->deblocking_filter_override_enabled_flag = (uint8_t)override_enabled;
            PSC_FLAG(&br, disabled);
            out_ext->pps_deblocking_filter_disabled_flag = (uint8_t)disabled;
            if (!disabled) {
                PSC_SE(&br, sv);
                if (sv < -6 || sv > 6)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                out_ext->pps_beta_offset_div2 = (int8_t)sv;
                PSC_SE(&br, sv);
                if (sv < -6 || sv > 6)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                out_ext->pps_tc_offset_div2 = (int8_t)sv;
            }
        }
    }
    {
        uint32_t scaling_present = 0;
        PSC_FLAG(&br, scaling_present);
        out_ext->pps_scaling_list_data_present_flag = (uint8_t)scaling_present;
        if (scaling_present) {
            chevc_status st = parse_scaling_list_data(&br);
            if (st != CHEVC_OK)
                return st;
        }
    }
    PSC_FLAG(&br, v);
    out_ext->lists_modification_present_flag = (uint8_t)v;
    PSC_UE(&br, v);
    if (v > 7u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    out_ext->log2_parallel_merge_level_minus2 = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_info->slice_segment_header_extension_present_flag = (uint8_t)v;
    PSC_FLAG(&br, v);
    out_ext->pps_extension_present_flag = (uint8_t)v;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* 7.3.7.1 pred_weight_table( )                                              */
/* ------------------------------------------------------------------------- */

static chevc_status parse_pred_weight_table(chevc_bitreader *br, uint32_t slice_type,
                                            uint32_t l0_minus1, uint32_t l1_minus1,
                                            uint32_t chroma_format_idc, uint32_t separate_colour_plane,
                                            chevc_slice_header_ext *ext)
{
    uint32_t chroma_array_type = separate_colour_plane ? 0u : chroma_format_idc;
    uint32_t v = 0;
    int32_t sv = 0;
    uint32_t n0 = l0_minus1 + 1u;
    uint32_t n1 = (slice_type == 0u) ? (l1_minus1 + 1u) : 0u;
    uint32_t i;
    uint32_t flags_l0[16];
    uint32_t flags_c0[16];
    uint32_t flags_l1[16];
    uint32_t flags_c1[16];

    memset(flags_l0, 0, sizeof(flags_l0));
    memset(flags_c0, 0, sizeof(flags_c0));
    memset(flags_l1, 0, sizeof(flags_l1));
    memset(flags_c1, 0, sizeof(flags_c1));
    if (n0 > 16u || n1 > 16u)
        return CHEVC_ERR_INVALID_BITSTREAM;

    PSC_UE(br, v);
    if (v > 7u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    ext->luma_log2_weight_denom = (int16_t)v;
    if (chroma_array_type != 0u) {
        PSC_SE(br, sv);
        if (sv < -7 || sv > 7)
            return CHEVC_ERR_INVALID_BITSTREAM;
        ext->delta_chroma_log2_weight_denom = (int16_t)sv;
    }
    for (i = 0; i < n0; i++)
        PSC_FLAG(br, flags_l0[i]);
    if (chroma_array_type != 0u)
        for (i = 0; i < n0; i++)
            PSC_FLAG(br, flags_c0[i]);
    for (i = 0; i < n0; i++) {
        if (flags_l0[i]) {
            PSC_SE(br, sv);
            if (sv < -128 || sv > 127)
                return CHEVC_ERR_INVALID_BITSTREAM;
            PSC_SE(br, sv);
            if (sv < -128 || sv > 127)
                return CHEVC_ERR_INVALID_BITSTREAM;
        }
        if (chroma_array_type != 0u && flags_c0[i]) {
            uint32_t j;
            for (j = 0; j < 2u; j++) {
                PSC_SE(br, sv);
                if (sv < -128 || sv > 127)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                PSC_SE(br, sv);
                if (sv < -128 || sv > 127)
                    return CHEVC_ERR_INVALID_BITSTREAM;
            }
        }
    }
    if (slice_type == 0u) {
        for (i = 0; i < n1; i++)
            PSC_FLAG(br, flags_l1[i]);
        if (chroma_array_type != 0u)
            for (i = 0; i < n1; i++)
                PSC_FLAG(br, flags_c1[i]);
        for (i = 0; i < n1; i++) {
            if (flags_l1[i]) {
                PSC_SE(br, sv);
                if (sv < -128 || sv > 127)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                PSC_SE(br, sv);
                if (sv < -128 || sv > 127)
                    return CHEVC_ERR_INVALID_BITSTREAM;
            }
            if (chroma_array_type != 0u && flags_c1[i]) {
                uint32_t j;
                for (j = 0; j < 2u; j++) {
                    PSC_SE(br, sv);
                    if (sv < -128 || sv > 127)
                        return CHEVC_ERR_INVALID_BITSTREAM;
                    PSC_SE(br, sv);
                    if (sv < -128 || sv > 127)
                        return CHEVC_ERR_INVALID_BITSTREAM;
                }
            }
        }
    }
    (void)v;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* 7.3.6.1 slice_segment_header( )                                           */
/* ------------------------------------------------------------------------- */

chevc_status chevc_ps_parse_slice(const struct chevc_parser *parser,
                                  const chevc_nal_header *hdr,
                                  const uint8_t *rbsp, size_t rbsp_size,
                                  chevc_slice_info *info, chevc_slice_header_ext *ext,
                                  int *out_poc_lsb_present,
                                  uint32_t *out_active_sps_id, uint32_t *out_active_pps_id)
{
    chevc_bitreader br;
    const chevc_pps_slot *pps;
    const chevc_sps_slot *sps;
    uint32_t nt;
    int32_t sv = 0;
    uint32_t first = 0;
    uint32_t pps_id = 0;
    uint32_t sps_id;
    uint32_t slice_type = 2;
    uint32_t used_curr_count = 0;
    uint32_t lt_used_total = 0;
    uint32_t log2_poc;
    uint32_t num_ref_l0;
    uint32_t num_ref_l1;

    if (parser == NULL || hdr == NULL || info == NULL || ext == NULL ||
        out_poc_lsb_present == NULL || out_active_sps_id == NULL || out_active_pps_id == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_poc_lsb_present = 0;
    memset(info, 0, sizeof(*info));
    memset(ext, 0, sizeof(*ext));
    info->struct_size = (uint32_t)sizeof(*info);
    ext->struct_size = (uint32_t)sizeof(*ext);

    chevc_br_init(&br, rbsp, rbsp_size);
    nt = hdr->nal_unit_type;
    info->nal_unit_type = hdr->nal_unit_type;
    info->nuh_temporal_id_plus1 = hdr->nuh_temporal_id_plus1;
    info->is_idr = (nt == 19u || nt == 20u) ? 1u : 0u;
    info->is_irap = (nt >= 16u && nt <= 23u) ? 1u : 0u;
    info->is_bla = (nt >= 16u && nt <= 18u) ? 1u : 0u;
    info->is_cra = (nt == 21u) ? 1u : 0u;
    info->is_rasl = (nt == 8u || nt == 9u) ? 1u : 0u;
    info->is_radl = (nt == 6u || nt == 7u) ? 1u : 0u;

    PSC_FLAG(&br, first);
    info->first_slice_segment_in_pic_flag = (uint8_t)first;
    if (info->is_irap) {
        uint32_t no_out = 0;
        PSC_FLAG(&br, no_out);
        info->no_output_of_prior_pics_flag = (uint8_t)no_out;
    }
    PSC_UE(&br, pps_id);
    if (pps_id >= CHEVC_MAX_PPS_SLOTS)
        return CHEVC_ERR_INVALID_BITSTREAM;
    info->pps_id = pps_id;
    pps = &parser->pps[pps_id];
    if (!pps->valid)
        return CHEVC_ERR_INVALID_BITSTREAM;
    sps_id = pps->info.sps_id;
    if (sps_id >= CHEVC_MAX_SPS_SLOTS)
        return CHEVC_ERR_INVALID_BITSTREAM;
    sps = &parser->sps[sps_id];
    if (!sps->valid)
        return CHEVC_ERR_INVALID_BITSTREAM;
    *out_active_sps_id = sps_id;
    *out_active_pps_id = pps_id;

    ext->pic_output_flag = 1;
    ext->slice_deblocking_filter_disabled_flag = pps->ext.pps_deblocking_filter_disabled_flag;
    if (pps->ext.deblocking_filter_override_enabled_flag == 0u)
        ext->deblocking_filter_override_flag = 0;

    if (!first) {
        if (pps->info.dependent_slice_segments_enabled_flag) {
            uint32_t dep = 0;
            PSC_FLAG(&br, dep);
            info->dependent_slice_segment_flag = (uint8_t)dep;
        }
        {
            uint64_t pic_ctbs = (uint64_t)sps->info.ctb_width * (uint64_t)sps->info.ctb_height;
            uint32_t addr_bits;
            uint32_t addr = 0;
            if (pic_ctbs > 0xFFFFFFFFull)
                return CHEVC_ERR_INVALID_BITSTREAM;
            addr_bits = chevc_ceil_log2((uint32_t)pic_ctbs);
            if (addr_bits > 0u) {
                PSC_U(&br, addr_bits, addr);
                info->slice_segment_address = addr;
            }
        }
    }

    if (!info->dependent_slice_segment_flag) {
        const chevc_rps *resolved = NULL;
        uint32_t i;

        for (i = 0; i < pps->info.num_extra_slice_header_bits; i++) {
            uint32_t rsv = 0;
            PSC_FLAG(&br, rsv);
        }
        PSC_UE(&br, slice_type);
        if (slice_type > 2u)
            return CHEVC_ERR_INVALID_BITSTREAM;
        info->slice_type = (uint8_t)slice_type;
        if (pps->info.output_flag_present_flag) {
            uint32_t pof = 0;
            PSC_FLAG(&br, pof);
            ext->pic_output_flag = (uint8_t)pof;
        }
        if (sps->info.separate_colour_plane_flag) {
            uint32_t cp = 0;
            PSC_U(&br, 2, cp);
            ext->colour_plane_id = (uint8_t)cp;
        }
        log2_poc = sps->info.log2_max_pic_order_cnt_lsb;

        if (!info->is_idr) {
            uint32_t poc_lsb = 0;
            uint32_t st_sps_flag = 0;

            PSC_U(&br, log2_poc, poc_lsb);
            info->slice_pic_order_cnt_lsb = poc_lsb;
            *out_poc_lsb_present = 1;
            PSC_FLAG(&br, st_sps_flag);
            info->short_term_ref_pic_set_sps_flag = (uint8_t)st_sps_flag;
            if (!st_sps_flag) {
                chevc_status st;
                info->explicit_slice_rps = 1;
                st = st_ref_pic_set(&br, sps->num_st_rps, sps->num_st_rps, sps->st_rps,
                                    &info->explicit_rps);
                if (st != CHEVC_OK)
                    return st;
                resolved = &info->explicit_rps;
            } else {
                uint32_t idx = 0;
                if (sps->num_st_rps == 0u)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                if (sps->num_st_rps > 1u) {
                    uint32_t bits = chevc_ceil_log2(sps->num_st_rps);
                    PSC_U(&br, bits, idx);
                }
                if (idx >= sps->num_st_rps)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                info->short_term_ref_pic_set_idx = idx;
                resolved = &sps->st_rps[idx];
            }
            for (i = 0; i < resolved->num_negative_pics; i++)
                if (resolved->negative[i].used_by_curr_pic)
                    used_curr_count++;
            for (i = 0; i < resolved->num_positive_pics; i++)
                if (resolved->positive[i].used_by_curr_pic)
                    used_curr_count++;

            if (sps->info.long_term_ref_pics_present_flag) {
                uint32_t num_lt_sps = 0;
                uint32_t num_lt_pics = 0;

                if (sps->num_lt_ref_pics_sps > 0u) {
                    PSC_UE(&br, num_lt_sps);
                    if (num_lt_sps > sps->num_lt_ref_pics_sps)
                        return CHEVC_ERR_INVALID_BITSTREAM;
                }
                PSC_UE(&br, num_lt_pics);
                if (num_lt_pics > 32u || num_lt_sps + num_lt_pics > 64u)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                ext->num_long_term_sps = num_lt_sps;
                ext->num_long_term_pics = num_lt_pics;
                ext->long_term_ref_present = 1;
                for (i = 0; i < num_lt_sps + num_lt_pics; i++) {
                    uint32_t used = 0;
                    if (i < num_lt_sps) {
                        uint32_t lt_idx = 0;
                        if (sps->num_lt_ref_pics_sps > 1u) {
                            uint32_t bits = chevc_ceil_log2(sps->num_lt_ref_pics_sps);
                            PSC_U(&br, bits, lt_idx);
                        }
                        if (lt_idx >= sps->num_lt_ref_pics_sps)
                            return CHEVC_ERR_INVALID_BITSTREAM;
                        used = sps->lt_used_by_curr_pic_sps[lt_idx];
                    } else {
                        uint32_t lt_poc_lsb = 0;
                        PSC_U(&br, log2_poc, lt_poc_lsb);
                        PSC_FLAG(&br, used);
                    }
                    {
                        uint32_t msb_present = 0;
                        PSC_FLAG(&br, msb_present);
                        if (msb_present) {
                            uint32_t cycle = 0;
                            PSC_UE(&br, cycle);
                            if (cycle > 65535u)
                                return CHEVC_ERR_INVALID_BITSTREAM;
                        }
                    }
                    if (used)
                        lt_used_total++;
                }
            }
            if (sps->info.sps_temporal_mvp_enabled_flag) {
                uint32_t tmvp = 0;
                PSC_FLAG(&br, tmvp);
                ext->slice_temporal_mvp_enabled_flag = (uint8_t)tmvp;
            }
        }
        if (sps->sao_enabled_flag) {
            uint32_t f = 0;
            PSC_FLAG(&br, f);
            ext->slice_sao_luma_flag = (uint8_t)f;
            if (sps->info.chroma_format_idc != 0u) {
                PSC_FLAG(&br, f);
                ext->slice_sao_chroma_flag = (uint8_t)f;
            }
        }
        num_ref_l0 = pps->info.num_ref_idx_l0_default_active_minus1;
        num_ref_l1 = pps->info.num_ref_idx_l1_default_active_minus1;
        ext->num_ref_idx_l0_active_minus1 = (uint8_t)num_ref_l0;
        ext->num_ref_idx_l1_active_minus1 = (uint8_t)num_ref_l1;
        if (slice_type != 2u) {
            uint32_t override = 0;
            PSC_FLAG(&br, override);
            ext->num_ref_idx_active_override_flag = (uint8_t)override;
            if (override) {
                PSC_UE(&br, num_ref_l0);
                if (num_ref_l0 > 14u)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                ext->num_ref_idx_l0_active_minus1 = (uint8_t)num_ref_l0;
                if (slice_type == 0u) {
                    PSC_UE(&br, num_ref_l1);
                    if (num_ref_l1 > 14u)
                        return CHEVC_ERR_INVALID_BITSTREAM;
                    ext->num_ref_idx_l1_active_minus1 = (uint8_t)num_ref_l1;
                }
            }
            {
                uint32_t total_curr = used_curr_count + lt_used_total;
                if (pps->ext.lists_modification_present_flag && total_curr > 1u) {
                    uint32_t bits = chevc_ceil_log2(total_curr);
                    uint32_t mod = 0;
                    uint32_t i2;
                    PSC_FLAG(&br, mod);
                    if (mod) {
                        for (i2 = 0; i2 <= num_ref_l0; i2++) {
                            uint32_t e = 0;
                            PSC_U(&br, bits, e);
                        }
                    }
                    if (slice_type == 0u) {
                        PSC_FLAG(&br, mod);
                        if (mod) {
                            for (i2 = 0; i2 <= num_ref_l1; i2++) {
                                uint32_t e = 0;
                                PSC_U(&br, bits, e);
                            }
                        }
                    }
                }
            }
            if (slice_type == 0u) {
                uint32_t mvd = 0;
                PSC_FLAG(&br, mvd);
                ext->mvd_l1_zero_flag = (uint8_t)mvd;
            }
            if (pps->info.cabac_init_present_flag) {
                uint32_t c = 0;
                PSC_FLAG(&br, c);
                ext->cabac_init_flag = (uint8_t)c;
            }
            if (ext->slice_temporal_mvp_enabled_flag) {
                uint32_t col_l0 = 1;
                uint32_t col_ref = 0;
                if (slice_type == 0u) {
                    PSC_FLAG(&br, col_l0);
                }
                ext->collocated_from_l0_flag = (uint8_t)col_l0;
                if ((col_l0 && num_ref_l0 > 0u) || (!col_l0 && num_ref_l1 > 0u)) {
                    PSC_UE(&br, col_ref);
                    if (col_l0) {
                        if (col_ref > num_ref_l0)
                            return CHEVC_ERR_INVALID_BITSTREAM;
                    } else {
                        if (col_ref > num_ref_l1)
                            return CHEVC_ERR_INVALID_BITSTREAM;
                    }
                }
                ext->collocated_ref_idx = col_ref;
            }
            if ((pps->info.weighted_pred_flag && slice_type == 1u) ||
                (pps->info.weighted_bipred_flag && slice_type == 0u)) {
                chevc_status st = parse_pred_weight_table(&br, slice_type, num_ref_l0, num_ref_l1,
                                                          sps->info.chroma_format_idc,
                                                          sps->info.separate_colour_plane_flag, ext);
                if (st != CHEVC_OK)
                    return st;
            }
            {
                uint32_t five = 0;
                PSC_UE(&br, five);
                if (five > 4u)
                    return CHEVC_ERR_INVALID_BITSTREAM;
                ext->five_minus_max_num_merge_cand = five;
            }
        }
        PSC_SE(&br, sv);
        if (sv < -128 || sv > 127)
            return CHEVC_ERR_INVALID_BITSTREAM;
        ext->slice_qp_delta = (int16_t)sv;
        if (pps->ext.pps_slice_chroma_qp_offsets_present_flag) {
            PSC_SE(&br, sv);
            if (sv < -12 || sv > 12)
                return CHEVC_ERR_INVALID_BITSTREAM;
            ext->slice_cb_qp_offset = (int16_t)sv;
            PSC_SE(&br, sv);
            if (sv < -12 || sv > 12)
                return CHEVC_ERR_INVALID_BITSTREAM;
            ext->slice_cr_qp_offset = (int16_t)sv;
        }
        if (pps->info.deblocking_filter_control_present_flag) {
            if (pps->ext.deblocking_filter_override_enabled_flag) {
                uint32_t ov = 0;
                PSC_FLAG(&br, ov);
                ext->deblocking_filter_override_flag = (uint8_t)ov;
            }
            if (ext->deblocking_filter_override_flag) {
                uint32_t dis = 0;
                PSC_FLAG(&br, dis);
                ext->slice_deblocking_filter_disabled_flag = (uint8_t)dis;
                if (!dis) {
                    PSC_SE(&br, sv);
                    if (sv < -6 || sv > 6)
                        return CHEVC_ERR_INVALID_BITSTREAM;
                    ext->slice_beta_offset_div2 = (int16_t)sv;
                    PSC_SE(&br, sv);
                    if (sv < -6 || sv > 6)
                        return CHEVC_ERR_INVALID_BITSTREAM;
                    ext->slice_tc_offset_div2 = (int16_t)sv;
                }
            }
        } else {
            ext->slice_deblocking_filter_disabled_flag = 0;
        }
        if (pps->info.loop_filter_across_slices_enabled_flag &&
            (ext->slice_sao_luma_flag || ext->slice_sao_chroma_flag ||
             !ext->slice_deblocking_filter_disabled_flag)) {
            uint32_t lf = 0;
            PSC_FLAG(&br, lf);
            ext->slice_loop_filter_across_slices_enabled_flag = (uint8_t)lf;
        }
    } else {
        /* Dependent slice segment: no slice_type / RPS / SAO / QP syntax. */
        info->slice_type = 0xFFu;
        (void)slice_type;
    }

    if (pps->info.tiles_enabled_flag || pps->info.entropy_coding_sync_enabled_flag) {
        uint32_t nep = 0;
        PSC_UE(&br, nep);
        if (nep > CHEVC_HARD_MAX_ENTRY_POINTS)
            return CHEVC_ERR_LIMIT_EXCEEDED;
        ext->num_entry_point_offsets = nep;
        if (nep > 0u) {
            uint32_t offset_len_minus1 = 0;
            uint32_t i;
            PSC_UE(&br, offset_len_minus1);
            if (offset_len_minus1 > 31u)
                return CHEVC_ERR_INVALID_BITSTREAM;
            for (i = 0; i < nep; i++) {
                uint32_t eo = 0;
                PSC_U(&br, offset_len_minus1 + 1u, eo);
            }
        }
    }
    if (pps->info.slice_segment_header_extension_present_flag) {
        uint32_t ext_len = 0;
        uint32_t i;
        PSC_UE(&br, ext_len);
        if (ext_len > 1024u)
            return CHEVC_ERR_INVALID_BITSTREAM;
        for (i = 0; i < ext_len; i++) {
            uint32_t b = 0;
            PSC_U(&br, 8, b);
        }
    }
    /* byte_alignment( ): alignment_bit_equal_to_one followed by zero bits */
    {
        uint32_t align_one = 0;
        PSC_FLAG(&br, align_one);
        if (align_one != 1u)
            return CHEVC_ERR_INVALID_BITSTREAM;
        while ((br.bitpos & 7u) != 0u) {
            uint32_t z = 0;
            PSC_FLAG(&br, z);
            if (z != 0u)
                return CHEVC_ERR_INVALID_BITSTREAM;
        }
    }
    ext->slice_header_bytes = (uint32_t)chevc_br_bytes_consumed(&br);
    return CHEVC_OK;
}
