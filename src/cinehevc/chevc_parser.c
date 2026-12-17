/* SPDX-License-Identifier: MIT */
/*
 * chevc_parser.c -- Host bitstream parser: Annex B / length-prefixed NAL
 * framing, parameter-set store, slice handling, access-unit assembly and
 * stream information.  Pure user-space code; no backend or device access.
 */
#include <stdlib.h>
#include <string.h>

#include "chevc_internal.h"

/* ------------------------------------------------------------------------- */
/* Limits normalisation                                                      */
/* ------------------------------------------------------------------------- */

chevc_status chevc_limits_normalize(const chevc_limits *in, chevc_limits *out)
{
    chevc_limits d = chevc_limits_default();

    if (out == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (in == NULL || in->struct_size == 0u) {
        *out = d;
        return CHEVC_OK;
    }
    if (in->struct_size != (uint32_t)sizeof(chevc_limits))
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out = *in;
    out->struct_size = (uint32_t)sizeof(chevc_limits);

    if (out->max_vps_slots == 0u || out->max_vps_slots > CHEVC_MAX_VPS_SLOTS)
        out->max_vps_slots = CHEVC_MAX_VPS_SLOTS;
    if (out->max_sps_slots == 0u || out->max_sps_slots > CHEVC_MAX_SPS_SLOTS)
        out->max_sps_slots = CHEVC_MAX_SPS_SLOTS;
    if (out->max_pps_slots == 0u || out->max_pps_slots > CHEVC_MAX_PPS_SLOTS)
        out->max_pps_slots = CHEVC_MAX_PPS_SLOTS;
    if (out->max_st_rps_per_sps == 0u || out->max_st_rps_per_sps > CHEVC_MAX_ST_RPS)
        out->max_st_rps_per_sps = CHEVC_MAX_ST_RPS;
    if (out->max_rps_pics == 0u || out->max_rps_pics > CHEVC_MAX_RPS_PICS)
        out->max_rps_pics = CHEVC_MAX_RPS_PICS;
    if (out->max_dpb_pictures == 0u || out->max_dpb_pictures > CHEVC_MAX_DPB_PICTURES)
        out->max_dpb_pictures = CHEVC_MAX_DPB_PICTURES;
    if (out->max_surfaces == 0u || out->max_surfaces > CHEVC_MAX_SURFACES)
        out->max_surfaces = CHEVC_MAX_SURFACES;
    if (out->max_slices_per_picture == 0u || out->max_slices_per_picture > CHEVC_HARD_MAX_SLICES_PER_AU)
        out->max_slices_per_picture = CHEVC_MAX_SLICES_PER_PICTURE;
    if (out->max_bit_depth == 0u)
        out->max_bit_depth = d.max_bit_depth;
    if (out->max_bit_depth < 8u)
        out->max_bit_depth = 8u;
    if (out->max_bit_depth > 16u)
        out->max_bit_depth = 16u;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* AU storage helpers                                                        */
/* ------------------------------------------------------------------------- */

static void au_data_init(chevc_au_data *a)
{
    memset(a, 0, sizeof(*a));
}

void chevc_au_data_free(chevc_au_data *a)
{
    uint32_t i;

    if (a == NULL)
        return;
    for (i = 0; i < a->nal_count; i++)
        free((void *)a->nals[i].data);
    free(a->nals);
    free(a->slices);
    free(a->exts);
    memset(a, 0, sizeof(*a));
}

static chevc_status au_reserve_nals(chevc_au_data *a, uint32_t need)
{
    uint32_t cap;
    chevc_nal_ref *nb;

    if (need <= a->nal_cap)
        return CHEVC_OK;
    if (need > CHEVC_HARD_MAX_NALS_PER_AU)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    cap = a->nal_cap ? a->nal_cap : 8u;
    while (cap < need)
        cap *= 2u;
    if (cap > CHEVC_HARD_MAX_NALS_PER_AU)
        cap = CHEVC_HARD_MAX_NALS_PER_AU;
    nb = (chevc_nal_ref *)realloc(a->nals, (size_t)cap * sizeof(*nb));
    if (nb == NULL)
        return CHEVC_ERR_NO_MEMORY;
    a->nals = nb;
    a->nal_cap = cap;
    return CHEVC_OK;
}

static chevc_status au_add_nal(chevc_au_data *a, const uint8_t *data, uint32_t size,
                               const chevc_nal_header *h)
{
    uint8_t *copy;
    chevc_status st;

    if (a->nal_count >= CHEVC_HARD_MAX_NALS_PER_AU)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    if ((uint64_t)a->byte_size + (uint64_t)size > CHEVC_HARD_MAX_AU_BYTES)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    st = au_reserve_nals(a, a->nal_count + 1u);
    if (st != CHEVC_OK)
        return st;
    copy = (uint8_t *)malloc(size ? (size_t)size : 1u);
    if (copy == NULL)
        return CHEVC_ERR_NO_MEMORY;
    if (size != 0u)
        memcpy(copy, data, (size_t)size);
    a->nals[a->nal_count].data = copy;
    a->nals[a->nal_count].size = size;
    a->nals[a->nal_count].nal_unit_type = h->nal_unit_type;
    a->nals[a->nal_count].nuh_layer_id = h->nuh_layer_id;
    a->nals[a->nal_count].nuh_temporal_id_plus1 = h->nuh_temporal_id_plus1;
    a->nals[a->nal_count].forbidden_zero_bit = h->forbidden_zero_bit;
    a->nal_count++;
    a->byte_size += size;
    return CHEVC_OK;
}

static chevc_status au_add_slice(chevc_au_data *a, const chevc_slice_info *info,
                                 const chevc_slice_header_ext *ext)
{
    if (a->slice_count >= CHEVC_HARD_MAX_SLICES_PER_AU)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    if (a->slice_count == a->slice_cap) {
        uint32_t cap = a->slice_cap ? a->slice_cap * 2u : 8u;
        chevc_slice_info *ns;
        chevc_slice_header_ext *ne;

        if (cap > CHEVC_HARD_MAX_SLICES_PER_AU)
            cap = CHEVC_HARD_MAX_SLICES_PER_AU;
        ns = (chevc_slice_info *)realloc(a->slices, (size_t)cap * sizeof(*ns));
        if (ns == NULL)
            return CHEVC_ERR_NO_MEMORY;
        a->slices = ns;
        ne = (chevc_slice_header_ext *)realloc(a->exts, (size_t)cap * sizeof(*ne));
        if (ne == NULL)
            return CHEVC_ERR_NO_MEMORY;
        a->exts = ne;
        a->slice_cap = cap;
    }
    a->slices[a->slice_count] = *info;
    a->exts[a->slice_count] = *ext;
    a->slice_count++;
    return CHEVC_OK;
}

/* Move all NALs (and flags) from src into dst; src is emptied and freed. */
static chevc_status au_merge_from(chevc_au_data *dst, chevc_au_data *src)
{
    uint32_t i;
    chevc_status st;

    if (src->nal_count > 0u) {
        if (dst->nal_count > CHEVC_HARD_MAX_NALS_PER_AU - src->nal_count)
            return CHEVC_ERR_LIMIT_EXCEEDED;
        if ((uint64_t)dst->byte_size + (uint64_t)src->byte_size > CHEVC_HARD_MAX_AU_BYTES)
            return CHEVC_ERR_LIMIT_EXCEEDED;
        st = au_reserve_nals(dst, dst->nal_count + src->nal_count);
        if (st != CHEVC_OK)
            return st;
        for (i = 0; i < src->nal_count; i++)
            dst->nals[dst->nal_count + i] = src->nals[i];
        dst->nal_count += src->nal_count;
        dst->byte_size += src->byte_size;
        dst->has_aud = (uint8_t)(dst->has_aud | src->has_aud);
        dst->has_sei = (uint8_t)(dst->has_sei | src->has_sei);
        dst->has_parameter_sets = (uint8_t)(dst->has_parameter_sets | src->has_parameter_sets);
    }
    /* ownership of the NAL payloads moved; free only the descriptor arrays */
    free(src->nals);
    free(src->slices);
    free(src->exts);
    memset(src, 0, sizeof(*src));
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Parameter-set storage                                                     */
/* ------------------------------------------------------------------------- */

static chevc_status parser_store_vps(chevc_parser *p, const uint8_t *nal, uint32_t len)
{
    uint8_t *rbsp = NULL;
    size_t rlen = 0;
    chevc_status st;
    chevc_vps_info info;

    st = chevc_rbsp_unescape_alloc(nal + 2u, (size_t)len - 2u, &rbsp, &rlen);
    if (st != CHEVC_OK)
        return st;
    st = chevc_ps_parse_vps(rbsp, rlen, &info);
    free(rbsp);
    if (st != CHEVC_OK)
        return st;
    if (p->vps.valid && p->vps.info.vps_id != info.vps_id)
        p->limit_violations |= CHEVC_LIMIT_VPS_SLOTS;
    p->vps.valid = 1;
    p->vps.info = info;
    return CHEVC_OK;
}

static chevc_status parser_store_sps(chevc_parser *p, const uint8_t *nal, uint32_t len)
{
    uint8_t *rbsp = NULL;
    size_t rlen = 0;
    chevc_status st;
    chevc_sps_slot tmp;
    chevc_sps_slot *slot;
    uint32_t viol = 0;

    st = chevc_rbsp_unescape_alloc(nal + 2u, (size_t)len - 2u, &rbsp, &rlen);
    if (st != CHEVC_OK)
        return st;
    st = chevc_ps_parse_sps(rbsp, rlen, &tmp);
    free(rbsp);
    if (st != CHEVC_OK)
        return st;
    if (tmp.info.sps_id >= CHEVC_MAX_SPS_SLOTS)
        return CHEVC_ERR_LIMIT_EXCEEDED;

    if (tmp.info.sps_id >= p->limits.max_sps_slots)
        viol |= CHEVC_LIMIT_SPS_SLOTS;
    if (tmp.info.dpb_size > p->limits.max_dpb_pictures)
        viol |= CHEVC_LIMIT_DPB_SIZE;
    if (tmp.info.dpb_size + 2u > p->limits.max_surfaces)
        viol |= CHEVC_LIMIT_DPB_SURFACES;
    if (tmp.num_st_rps > p->limits.max_st_rps_per_sps)
        viol |= CHEVC_LIMIT_ST_RPS;
    if (tmp.max_rps_neg > p->limits.max_rps_pics ||
        tmp.max_rps_pos > p->limits.max_rps_pics ||
        tmp.max_rps_delta > p->limits.max_rps_pics)
        viol |= CHEVC_LIMIT_RPS_PICTURES;
    if ((uint32_t)tmp.info.bit_depth_luma_minus8 + 8u > p->limits.max_bit_depth ||
        (uint32_t)tmp.info.bit_depth_chroma_minus8 + 8u > p->limits.max_bit_depth)
        viol |= CHEVC_LIMIT_BIT_DEPTH;
    if (tmp.info.chroma_format_idc != 1u && tmp.info.chroma_format_idc != 3u)
        viol |= CHEVC_LIMIT_CHROMA_FORMAT;
    if (p->limits.max_picture_width != 0u &&
        tmp.info.pic_width_in_luma_samples > p->limits.max_picture_width)
        viol |= CHEVC_LIMIT_PICTURE_SIZE;
    if (p->limits.max_picture_height != 0u &&
        tmp.info.pic_height_in_luma_samples > p->limits.max_picture_height)
        viol |= CHEVC_LIMIT_PICTURE_SIZE;
    p->limit_violations |= viol;

    slot = &p->sps[tmp.info.sps_id];
    *slot = tmp;
    slot->valid = 1;
    return CHEVC_OK;
}

static chevc_status parser_store_pps(chevc_parser *p, const uint8_t *nal, uint32_t len)
{
    uint8_t *rbsp = NULL;
    size_t rlen = 0;
    chevc_status st;
    chevc_pps_info info;
    chevc_pps_ext ext;
    chevc_pps_slot *slot;

    st = chevc_rbsp_unescape_alloc(nal + 2u, (size_t)len - 2u, &rbsp, &rlen);
    if (st != CHEVC_OK)
        return st;
    st = chevc_ps_parse_pps(rbsp, rlen, &info, &ext);
    free(rbsp);
    if (st != CHEVC_OK)
        return st;
    if (info.pps_id >= CHEVC_MAX_PPS_SLOTS)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    if (info.pps_id >= p->limits.max_pps_slots)
        p->limit_violations |= CHEVC_LIMIT_PPS_SLOTS;
    slot = &p->pps[info.pps_id];
    slot->info = info;
    slot->ext = ext;
    slot->valid = 1;
    return CHEVC_OK;
}

static chevc_status parser_install_ps_nal(chevc_parser *p, const uint8_t *nal, uint32_t len)
{
    chevc_nal_header h;
    chevc_status st;

    if (len < 2u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    st = chevc_nal_parse_header(nal, len, &h);
    if (st != CHEVC_OK)
        return st;
    if (h.nuh_layer_id != 0u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    switch (h.nal_unit_type) {
    case CHEVC_NAL_VPS: return parser_store_vps(p, nal, len);
    case CHEVC_NAL_SPS: return parser_store_sps(p, nal, len);
    case CHEVC_NAL_PPS: return parser_store_pps(p, nal, len);
    default: return CHEVC_OK;
    }
}

/* ------------------------------------------------------------------------- */
/* Access-unit finalisation and POC derivation                               */
/* ------------------------------------------------------------------------- */

static chevc_status parser_push_ready(chevc_parser *p)
{
    uint32_t idx;

    if (p->ready_count >= 4u)
        return CHEVC_ERR_STATE;
    p->cur.au_index = p->next_au_index++;
    idx = (p->ready_head + p->ready_count) % 4u;
    p->ready[idx] = p->cur;
    au_data_init(&p->cur);
    p->ready_count++;
    return CHEVC_OK;
}

static void parser_compute_poc(chevc_parser *p, const chevc_sps_slot *sps,
                               const chevc_slice_info *info, int poc_lsb_present,
                               int32_t *out_poc, int32_t *out_poc_lsb)
{
    int32_t poc_lsb = (int32_t)info->slice_pic_order_cnt_lsb;

    if (!poc_lsb_present)
        poc_lsb = 0;
    if (info->is_idr) {
        p->prev_poc_lsb = 0;
        p->prev_poc_msb = 0;
        p->has_prev_poc = 1;
        *out_poc = 0;
        *out_poc_lsb = 0;
        return;
    }
    if (info->is_bla) {
        p->prev_poc_msb = 0;
        *out_poc = poc_lsb;
    } else {
        int32_t max_poc_lsb = (int32_t)(1u << sps->info.log2_max_pic_order_cnt_lsb);
        int32_t msb;

        if (!p->has_prev_poc) {
            msb = 0;
        } else if (poc_lsb < p->prev_poc_lsb &&
                   (p->prev_poc_lsb - poc_lsb) >= (max_poc_lsb >> 1)) {
            msb = p->prev_poc_msb + max_poc_lsb;
        } else if (poc_lsb > p->prev_poc_lsb &&
                   (poc_lsb - p->prev_poc_lsb) > (max_poc_lsb >> 1)) {
            msb = p->prev_poc_msb - max_poc_lsb;
        } else {
            msb = p->prev_poc_msb;
        }
        p->prev_poc_msb = msb;
        *out_poc = msb + poc_lsb;
    }
    p->prev_poc_lsb = poc_lsb;
    p->has_prev_poc = 1;
    *out_poc_lsb = poc_lsb;
}

/* ------------------------------------------------------------------------- */
/* NAL dispatch                                                              */
/* ------------------------------------------------------------------------- */

/* Resolve the short-term RPS from the SPS slot active at slice-parse time. */
static chevc_status parser_resolve_rps_slot(const chevc_sps_slot *sps,
                                            const chevc_slice_info *slice,
                                            chevc_rps *out_rps)
{
    memset(out_rps, 0, sizeof(*out_rps));
    if (slice->is_idr)
        return CHEVC_OK;
    if (sps == NULL)
        return CHEVC_ERR_NOT_FOUND;
    if (slice->short_term_ref_pic_set_sps_flag) {
        if (slice->short_term_ref_pic_set_idx >= sps->num_st_rps)
            return CHEVC_ERR_INVALID_BITSTREAM;
        *out_rps = sps->st_rps[slice->short_term_ref_pic_set_idx];
        return CHEVC_OK;
    }
    if (!slice->explicit_slice_rps)
        return CHEVC_ERR_INVALID_BITSTREAM;
    *out_rps = slice->explicit_rps;
    return CHEVC_OK;
}

static chevc_status parser_handle_vcl(chevc_parser *p, const uint8_t *nal, uint32_t len,
                                      const chevc_nal_header *h)
{
    uint8_t *rbsp = NULL;
    size_t rlen = 0;
    chevc_status st;
    chevc_slice_info info;
    chevc_slice_header_ext ext;
    int poc_lsb_present = 0;
    uint32_t active_sps = 0xFFFFFFFFu;
    uint32_t active_pps = 0xFFFFFFFFu;

    st = chevc_rbsp_unescape_alloc(nal + 2u, (size_t)len - 2u, &rbsp, &rlen);
    if (st != CHEVC_OK)
        return st;
    st = chevc_ps_parse_slice(p, h, rbsp, rlen, &info, &ext, &poc_lsb_present,
                              &active_sps, &active_pps);
    free(rbsp);
    if (st != CHEVC_OK)
        return st;
    if (info.explicit_slice_rps) {
        if (info.explicit_rps.num_negative_pics > p->limits.max_rps_pics ||
            info.explicit_rps.num_positive_pics > p->limits.max_rps_pics ||
            info.explicit_rps.num_delta_pocs > p->limits.max_rps_pics)
            p->limit_violations |= CHEVC_LIMIT_RPS_PICTURES;
    }
    p->active_sps_id = active_sps;
    p->active_pps_id = active_pps;

    if (info.first_slice_segment_in_pic_flag) {
        if (p->cur.has_vcl) {
            st = parser_push_ready(p);
            if (st != CHEVC_OK)
                return st;
        }
        /* attach pending non-VCL prefix NALs to the new AU */
        st = au_merge_from(&p->cur, &p->prefix);
        if (st != CHEVC_OK)
            return st;
        {
            const chevc_sps_slot *sps = &p->sps[active_sps];
            int32_t poc = 0;
            int32_t poc_lsb = 0;
            parser_compute_poc(p, sps, &info, poc_lsb_present, &poc, &poc_lsb);
            info.poc = poc;
            p->cur.poc = poc;
            p->cur.poc_lsb = (uint32_t)poc_lsb;
            p->cur.is_idr = info.is_idr;
            p->cur.is_irap = info.is_irap;
            p->cur.no_output_of_prior_pics_flag = info.no_output_of_prior_pics_flag;
            p->cur.first_slice_type = info.slice_type;
            p->cur.has_vcl = 1;
            /*
             * HOST-3: freeze the parameter sets and RPS that were active when
             * the first slice of this picture arrived.  A later same-id SPS/PPS
             * overwrite (e.g. concatenated streams without EOS/recover) only
             * affects future AUs, never this one.
             */
            p->cur.sps_snapshot = sps->info;
            p->cur.pps_snapshot = p->pps[active_pps].info;
            st = parser_resolve_rps_slot(sps, &info, &p->cur.rps_snapshot);
            if (st != CHEVC_OK)
                return st;
            p->cur.ps_snapshot_valid = 1;
        }
    } else {
        if (!p->cur.has_vcl)
            return CHEVC_ERR_INVALID_BITSTREAM;
        if (p->prefix.nal_count > 0u) {
            st = au_merge_from(&p->cur, &p->prefix);
            if (st != CHEVC_OK)
                return st;
        }
        info.poc = p->cur.poc;
        if (info.slice_type == 0xFFu)
            info.slice_type = p->cur.first_slice_type;
    }
    st = au_add_nal(&p->cur, nal, len, h);
    if (st != CHEVC_OK)
        return st;
    st = au_add_slice(&p->cur, &info, &ext);
    if (st != CHEVC_OK)
        return st;
    if (p->cur.slice_count > p->limits.max_slices_per_picture)
        p->limit_violations |= CHEVC_LIMIT_SLICES_PER_PIC;
    return CHEVC_OK;
}

static chevc_status parser_handle_nal(chevc_parser *p, const uint8_t *nal, uint32_t len)
{
    chevc_nal_header h;
    chevc_status st;
    uint32_t nt;

    if (len < 2u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    st = chevc_nal_parse_header(nal, (size_t)len, &h);
    if (st != CHEVC_OK)
        return st;
    if (h.nuh_layer_id != 0u)
        return CHEVC_ERR_INVALID_BITSTREAM; /* multi-layer streams unsupported */
    if (p->limits.max_nal_size != 0u && len > p->limits.max_nal_size)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    p->nal_count_total++;
    nt = h.nal_unit_type;

    switch (nt) {
    case CHEVC_NAL_VPS:
        st = parser_store_vps(p, nal, len);
        if (st != CHEVC_OK)
            return st;
        p->prefix.has_parameter_sets = 1;
        return au_add_nal(&p->prefix, nal, len, &h);
    case CHEVC_NAL_SPS:
        st = parser_store_sps(p, nal, len);
        if (st != CHEVC_OK)
            return st;
        p->prefix.has_parameter_sets = 1;
        return au_add_nal(&p->prefix, nal, len, &h);
    case CHEVC_NAL_PPS:
        st = parser_store_pps(p, nal, len);
        if (st != CHEVC_OK)
            return st;
        p->prefix.has_parameter_sets = 1;
        return au_add_nal(&p->prefix, nal, len, &h);
    case CHEVC_NAL_AUD:
        p->prefix.has_aud = 1;
        return au_add_nal(&p->prefix, nal, len, &h);
    case CHEVC_NAL_EOS:
        p->eos_seen = 1;
        p->has_prev_poc = 0;
        p->prev_poc_lsb = 0;
        p->prev_poc_msb = 0;
        return CHEVC_OK;
    case CHEVC_NAL_EOB:
        p->eob_seen = 1;
        return CHEVC_OK;
    case CHEVC_NAL_FD:
        return CHEVC_OK; /* filler data: ignored robustly */
    case CHEVC_NAL_PREFIX_SEI:
        p->prefix.has_sei = 1;
        return au_add_nal(&p->prefix, nal, len, &h);
    case CHEVC_NAL_SUFFIX_SEI:
        if (p->cur.has_vcl) {
            p->cur.has_sei = 1;
            return au_add_nal(&p->cur, nal, len, &h);
        }
        p->prefix.has_sei = 1;
        return au_add_nal(&p->prefix, nal, len, &h);
    default:
        if (nt < 32u)
            return parser_handle_vcl(p, nal, len, &h);
        return CHEVC_OK; /* reserved/unspecified non-VCL ignored */
    }
}

/* ------------------------------------------------------------------------- */
/* NAL framing                                                               */
/* ------------------------------------------------------------------------- */

static chevc_status nal_reserve(chevc_parser *p, size_t extra)
{
    size_t need;
    size_t nc;
    uint8_t *nb;

    if (extra > SIZE_MAX - p->nal_len)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    need = p->nal_len + extra;
    if (need > CHEVC_HARD_MAX_NAL_BYTES)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    if (p->limits.max_nal_size != 0u && need > (size_t)p->limits.max_nal_size)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    if (need <= p->nal_cap)
        return CHEVC_OK;
    nc = p->nal_cap ? p->nal_cap : 64u;
    while (nc < need) {
        if (nc > SIZE_MAX / 2u) {
            nc = need;
            break;
        }
        nc *= 2u;
    }
    if (nc > CHEVC_HARD_MAX_NAL_BYTES)
        nc = CHEVC_HARD_MAX_NAL_BYTES;
    nb = (uint8_t *)realloc(p->nal_acc, nc);
    if (nb == NULL)
        return CHEVC_ERR_NO_MEMORY;
    p->nal_acc = nb;
    p->nal_cap = nc;
    return CHEVC_OK;
}

static chevc_status nal_append_byte(chevc_parser *p, uint8_t b)
{
    chevc_status st = nal_reserve(p, 1u);
    if (st != CHEVC_OK)
        return st;
    p->nal_acc[p->nal_len++] = b;
    return CHEVC_OK;
}

static chevc_status nal_append_zeros(chevc_parser *p, uint32_t n)
{
    chevc_status st;
    if (n == 0u)
        return CHEVC_OK;
    st = nal_reserve(p, (size_t)n);
    if (st != CHEVC_OK)
        return st;
    memset(p->nal_acc + p->nal_len, 0, (size_t)n);
    p->nal_len += (size_t)n;
    return CHEVC_OK;
}

static chevc_status parser_nal_complete(chevc_parser *p)
{
    size_t len = p->nal_len;
    chevc_status st;

    p->nal_len = 0;
    if (len == 0u)
        return CHEVC_OK; /* empty NAL between consecutive start codes: skipped */
    if (len > 0xFFFFFFFFu)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    st = parser_handle_nal(p, p->nal_acc, (uint32_t)len);
    return st;
}

static chevc_status feed_byte_annexb(chevc_parser *p, uint8_t b)
{
    chevc_status st;

    if (!p->ab_have_start) {
        if (b == 0u) {
            if (p->ab_zeros < 0xFFFFFFFFu)
                p->ab_zeros++;
        } else if (b == 1u && p->ab_zeros >= 2u) {
            p->ab_have_start = 1;
            p->ab_zeros = 0;
            p->ab_pending_zeros = 0;
            p->nal_len = 0;
        } else {
            p->ab_zeros = 0;
        }
        return CHEVC_OK;
    }
    if (b == 0u) {
        if (p->ab_pending_zeros == 0xFFFFFFFFu)
            return CHEVC_ERR_LIMIT_EXCEEDED;
        p->ab_pending_zeros++;
        if ((uint64_t)p->nal_len + (uint64_t)p->ab_pending_zeros > CHEVC_HARD_MAX_NAL_BYTES)
            return CHEVC_ERR_LIMIT_EXCEEDED;
        if (p->limits.max_nal_size != 0u &&
            (uint64_t)p->nal_len + (uint64_t)p->ab_pending_zeros > (uint64_t)p->limits.max_nal_size)
            return CHEVC_ERR_LIMIT_EXCEEDED;
        return CHEVC_OK;
    }
    if (b == 1u && p->ab_pending_zeros >= 2u) {
        /* start code boundary: pending zeros belong to the start code or are
         * trailing_zero_8bits and are discarded; finalise the previous NAL. */
        p->ab_pending_zeros = 0;
        return parser_nal_complete(p);
    }
    st = nal_append_zeros(p, p->ab_pending_zeros);
    p->ab_pending_zeros = 0;
    if (st != CHEVC_OK)
        return st;
    return nal_append_byte(p, b);
}

static chevc_status finish_annexb(chevc_parser *p)
{
    chevc_status st;

    if (!p->ab_have_start)
        return CHEVC_OK;
    st = nal_append_zeros(p, p->ab_pending_zeros);
    p->ab_pending_zeros = 0;
    if (st != CHEVC_OK)
        return st;
    p->ab_have_start = 0;
    return parser_nal_complete(p);
}

static chevc_status feed_byte_lp(chevc_parser *p, uint8_t b)
{
    chevc_status st;

    if (!p->lp_active) {
        p->lp_hdr[p->lp_hdr_have++] = b;
        if (p->lp_hdr_have == p->lp_len_size) {
            uint64_t len = 0;
            uint32_t i;
            for (i = 0; i < p->lp_len_size; i++)
                len = (len << 8) | (uint64_t)p->lp_hdr[i];
            p->lp_hdr_have = 0;
            if (len == 0u)
                return CHEVC_ERR_INVALID_BITSTREAM; /* zero-length NAL rejected */
            if (len > CHEVC_HARD_MAX_NAL_BYTES)
                return CHEVC_ERR_LIMIT_EXCEEDED;
            if (p->limits.max_nal_size != 0u && len > (uint64_t)p->limits.max_nal_size)
                return CHEVC_ERR_LIMIT_EXCEEDED;
            p->nal_len = 0;
            st = nal_reserve(p, (size_t)len);
            if (st != CHEVC_OK)
                return st;
            p->lp_remaining = len;
            p->lp_active = 1;
        }
        return CHEVC_OK;
    }
    st = nal_append_byte(p, b);
    if (st != CHEVC_OK)
        return st;
    p->lp_remaining--;
    if (p->lp_remaining == 0u) {
        p->lp_active = 0;
        return parser_nal_complete(p);
    }
    return CHEVC_OK;
}

static chevc_status finish_lp(chevc_parser *p)
{
    if (p->lp_active || p->lp_hdr_have > 0u)
        return CHEVC_ERR_INVALID_BITSTREAM; /* truncated length-prefixed NAL */
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Public parser API                                                         */
/* ------------------------------------------------------------------------- */

chevc_status chevc_parser_create(const chevc_limits *limits, chevc_parser **out_parser)
{
    chevc_parser *p;
    chevc_limits norm;
    chevc_status st;

    if (out_parser == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_parser = NULL;
    st = chevc_limits_normalize(limits, &norm);
    if (st != CHEVC_OK)
        return st;
    p = (chevc_parser *)calloc(1u, sizeof(*p));
    if (p == NULL)
        return CHEVC_ERR_NO_MEMORY;
    p->sps = (chevc_sps_slot *)calloc(CHEVC_MAX_SPS_SLOTS, sizeof(chevc_sps_slot));
    p->pps = (chevc_pps_slot *)calloc(CHEVC_MAX_PPS_SLOTS, sizeof(chevc_pps_slot));
    if (p->sps == NULL || p->pps == NULL) {
        free(p->sps);
        free(p->pps);
        free(p);
        return CHEVC_ERR_NO_MEMORY;
    }
    p->limits = norm;
    p->format = CHEVC_NAL_FORMAT_ANNEX_B;
    p->lp_len_size = 0;
    p->next_au_index = 0;
    st = chevc_parser_reset(p);
    if (st != CHEVC_OK) {
        free(p->sps);
        free(p->pps);
        free(p);
        return st;
    }
    *out_parser = p;
    return CHEVC_OK;
}

void chevc_parser_destroy(chevc_parser *parser)
{
    uint32_t i;

    if (parser == NULL)
        return;
    chevc_au_data_free(&parser->prefix);
    chevc_au_data_free(&parser->cur);
    for (i = 0; i < 4u; i++)
        chevc_au_data_free(&parser->ready[i]);
    chevc_au_data_free(&parser->returned);
    free(parser->nal_acc);
    free(parser->sps);
    free(parser->pps);
    free(parser);
}

chevc_status chevc_parser_reset(chevc_parser *parser)
{
    uint32_t i;

    if (parser == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    chevc_au_data_free(&parser->prefix);
    chevc_au_data_free(&parser->cur);
    for (i = 0; i < 4u; i++)
        chevc_au_data_free(&parser->ready[i]);
    chevc_au_data_free(&parser->returned);
    parser->returned_valid = 0;
    parser->ready_head = 0;
    parser->ready_count = 0;
    memset(&parser->vps, 0, sizeof(parser->vps));
    memset(parser->sps, 0, (size_t)CHEVC_MAX_SPS_SLOTS * sizeof(chevc_sps_slot));
    memset(parser->pps, 0, (size_t)CHEVC_MAX_PPS_SLOTS * sizeof(chevc_pps_slot));
    parser->nal_count_total = 0;
    parser->au_count_total = 0;
    parser->limit_violations = 0;
    parser->eos_seen = 0;
    parser->eob_seen = 0;
    parser->active_sps_id = 0xFFFFFFFFu;
    parser->active_pps_id = 0xFFFFFFFFu;
    parser->nal_len = 0;
    parser->ab_have_start = 0;
    parser->ab_zeros = 0;
    parser->ab_pending_zeros = 0;
    parser->lp_hdr_have = 0;
    parser->lp_remaining = 0;
    parser->lp_active = 0;
    parser->has_prev_poc = 0;
    parser->prev_poc_lsb = 0;
    parser->prev_poc_msb = 0;
    parser->next_au_index = 0;
    parser->finish_called = 0;
    parser->format_locked = 0;
    parser->has_error = 0;
    parser->last_error = CHEVC_OK;
    return CHEVC_OK;
}

chevc_status chevc_parser_set_input_format(chevc_parser *parser, chevc_nal_format format)
{
    uint32_t lp_size;

    if (parser == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    switch (format) {
    case CHEVC_NAL_FORMAT_ANNEX_B: lp_size = 0; break;
    case CHEVC_NAL_FORMAT_LENGTH_PREFIX_4: lp_size = 4; break;
    case CHEVC_NAL_FORMAT_LENGTH_PREFIX_2: lp_size = 2; break;
    case CHEVC_NAL_FORMAT_LENGTH_PREFIX_1: lp_size = 1; break;
    default: return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (parser->format_locked)
        return CHEVC_ERR_STATE; /* do NOT mutate parser state on rejection */
    parser->lp_len_size = lp_size;
    parser->format = format;
    return CHEVC_OK;
}

chevc_status chevc_parser_import_hvcc(chevc_parser *parser, const uint8_t *data, size_t size,
                                      chevc_hvcc_info *out_info)
{
    chevc_hvcc_info info;
    chevc_status st;
    size_t off;
    uint32_t i;

    if (parser == NULL || data == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (parser->finish_called || parser->has_error)
        return CHEVC_ERR_STATE;
    parser->format_locked = 1;
    st = chevc_hvcc_parse(data, size, &info);
    if (st != CHEVC_OK) {
        parser->last_error = st;
        parser->has_error = 1;
        return st;
    }
    off = 23u;
    for (i = 0; i < (uint32_t)info.num_arrays; i++) {
        uint8_t nt = info.arrays[i].nal_unit_type;
        uint16_t count = info.arrays[i].num_nalus;
        uint16_t j;

        off += 1u; /* array header byte validated by chevc_hvcc_parse */
        off += 2u; /* numNalus (already validated by chevc_hvcc_parse) */
        for (j = 0; j < count; j++) {
            uint16_t nl = (uint16_t)(((uint16_t)data[off] << 8) | data[off + 1u]);
            off += 2u;
            if (nt == CHEVC_NAL_VPS || nt == CHEVC_NAL_SPS || nt == CHEVC_NAL_PPS) {
                st = parser_install_ps_nal(parser, data + off, nl);
                if (st != CHEVC_OK) {
                    parser->last_error = st;
                    parser->has_error = 1;
                    return st;
                }
            }
            off += nl;
        }
    }
    if (out_info != NULL)
        *out_info = info;
    return CHEVC_OK;
}

chevc_status chevc_parser_feed(chevc_parser *parser, const uint8_t *data, size_t size,
                               size_t *consumed)
{
    size_t i;
    chevc_status st;

    if (parser == NULL || consumed == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *consumed = 0;
    if (size > 0u && data == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (parser->finish_called || parser->has_error)
        return CHEVC_ERR_STATE;
    parser->format_locked = 1;
    if (parser->ready_count > 0u)
        return CHEVC_OK; /* backpressure: one finalized AU awaits next_au() */
    for (i = 0; i < size; i++) {
        if (parser->ready_count > 0u)
            break;
        if (parser->format == CHEVC_NAL_FORMAT_ANNEX_B)
            st = feed_byte_annexb(parser, data[i]);
        else
            st = feed_byte_lp(parser, data[i]);
        if (st != CHEVC_OK) {
            parser->last_error = st;
            parser->has_error = 1;
            *consumed = i + 1u;
            return st;
        }
        *consumed = i + 1u;
    }
    return CHEVC_OK;
}

chevc_status chevc_parser_finish(chevc_parser *parser)
{
    chevc_status st;

    if (parser == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (parser->finish_called)
        return parser->has_error ? parser->last_error : CHEVC_OK;
    if (parser->has_error)
        return CHEVC_ERR_STATE;
    parser->format_locked = 1;
    if (parser->format == CHEVC_NAL_FORMAT_ANNEX_B)
        st = finish_annexb(parser);
    else
        st = finish_lp(parser);
    if (st != CHEVC_OK) {
        parser->last_error = st;
        parser->has_error = 1;
        parser->finish_called = 1;
        return st;
    }
    if (parser->cur.has_vcl) {
        st = parser_push_ready(parser);
        if (st != CHEVC_OK) {
            parser->last_error = st;
            parser->has_error = 1;
            parser->finish_called = 1;
            return st;
        }
    }
    /* trailing non-VCL NALs (EOS/EOB/SEI without a following picture) are dropped */
    chevc_au_data_free(&parser->prefix);
    parser->finish_called = 1;
    return CHEVC_OK;
}

chevc_status chevc_parser_next_au(chevc_parser *parser, chevc_access_unit *out_au)
{
    chevc_au_data *r;

    if (parser == NULL || out_au == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (parser->returned_valid) {
        chevc_au_data_free(&parser->returned);
        parser->returned_valid = 0;
    }
    if (parser->ready_count == 0u) {
        if (parser->finish_called)
            return CHEVC_END_OF_STREAM;
        return CHEVC_NEED_MORE_DATA;
    }
    parser->returned = parser->ready[parser->ready_head];
    au_data_init(&parser->ready[parser->ready_head]);
    parser->ready_head = (parser->ready_head + 1u) % 4u;
    parser->ready_count--;
    parser->returned_valid = 1;
    parser->au_count_total++;
    r = &parser->returned;

    memset(out_au, 0, sizeof(*out_au));
    out_au->struct_size = (uint32_t)sizeof(*out_au);
    out_au->au_index = r->au_index;
    out_au->poc = r->poc;
    out_au->poc_lsb = r->poc_lsb;
    out_au->nal_count = r->nal_count;
    out_au->nals = r->nals;
    out_au->slices = r->slices;
    out_au->slice_count = r->slice_count;
    out_au->byte_size = r->byte_size;
    out_au->first_slice_type = r->first_slice_type;
    out_au->is_idr = r->is_idr;
    out_au->is_irap = r->is_irap;
    out_au->no_output_of_prior_pics_flag = r->no_output_of_prior_pics_flag;
    out_au->has_vcl = r->has_vcl;
    out_au->has_parameter_sets = r->has_parameter_sets;
    out_au->has_aud = r->has_aud;
    out_au->has_sei = r->has_sei;
    return CHEVC_OK;
}

chevc_status chevc_parser_get_slice_ext(const chevc_parser *parser, uint32_t slice_index,
                                        chevc_slice_header_ext *out_ext)
{
    if (parser == NULL || out_ext == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (!parser->returned_valid || slice_index >= parser->returned.slice_count)
        return CHEVC_ERR_NOT_FOUND;
    *out_ext = parser->returned.exts[slice_index];
    out_ext->struct_size = (uint32_t)sizeof(*out_ext);
    return CHEVC_OK;
}

chevc_status chevc_parser_get_au_params(const chevc_parser *parser,
                                        chevc_sps_info *out_sps,
                                        chevc_pps_info *out_pps,
                                        chevc_rps *out_rps)
{
    if (parser == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (!parser->returned_valid || !parser->returned.ps_snapshot_valid)
        return CHEVC_ERR_NOT_FOUND;
    if (out_sps != NULL) {
        *out_sps = parser->returned.sps_snapshot;
        out_sps->struct_size = (uint32_t)sizeof(*out_sps);
    }
    if (out_pps != NULL) {
        *out_pps = parser->returned.pps_snapshot;
        out_pps->struct_size = (uint32_t)sizeof(*out_pps);
    }
    if (out_rps != NULL)
        *out_rps = parser->returned.rps_snapshot;
    return CHEVC_OK;
}

chevc_status chevc_parser_get_vps(const chevc_parser *parser, uint32_t vps_id, chevc_vps_info *out_info)
{
    if (parser == NULL || out_info == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (!parser->vps.valid || parser->vps.info.vps_id != vps_id)
        return CHEVC_ERR_NOT_FOUND;
    *out_info = parser->vps.info;
    out_info->struct_size = (uint32_t)sizeof(*out_info);
    return CHEVC_OK;
}

chevc_status chevc_parser_get_sps(const chevc_parser *parser, uint32_t sps_id, chevc_sps_info *out_info)
{
    if (parser == NULL || out_info == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (sps_id >= CHEVC_MAX_SPS_SLOTS || !parser->sps[sps_id].valid)
        return CHEVC_ERR_NOT_FOUND;
    *out_info = parser->sps[sps_id].info;
    out_info->struct_size = (uint32_t)sizeof(*out_info);
    return CHEVC_OK;
}

chevc_status chevc_parser_get_pps(const chevc_parser *parser, uint32_t pps_id, chevc_pps_info *out_info)
{
    if (parser == NULL || out_info == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (pps_id >= CHEVC_MAX_PPS_SLOTS || !parser->pps[pps_id].valid)
        return CHEVC_ERR_NOT_FOUND;
    *out_info = parser->pps[pps_id].info;
    out_info->struct_size = (uint32_t)sizeof(*out_info);
    return CHEVC_OK;
}

chevc_status chevc_parser_get_rps(const chevc_parser *parser, uint32_t sps_id, uint32_t rps_idx,
                                  chevc_rps *out_rps)
{
    if (parser == NULL || out_rps == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (sps_id >= CHEVC_MAX_SPS_SLOTS || !parser->sps[sps_id].valid)
        return CHEVC_ERR_NOT_FOUND;
    if (rps_idx >= parser->sps[sps_id].num_st_rps)
        return CHEVC_ERR_NOT_FOUND;
    *out_rps = parser->sps[sps_id].st_rps[rps_idx];
    return CHEVC_OK;
}

chevc_status chevc_parser_resolve_rps(const chevc_parser *parser, uint32_t sps_id,
                                      const chevc_slice_info *slice, chevc_rps *out_rps)
{
    if (parser == NULL || slice == NULL || out_rps == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (slice->is_idr) {
        memset(out_rps, 0, sizeof(*out_rps));
        return CHEVC_OK;
    }
    if (sps_id >= CHEVC_MAX_SPS_SLOTS || !parser->sps[sps_id].valid)
        return CHEVC_ERR_NOT_FOUND;
    return parser_resolve_rps_slot(&parser->sps[sps_id], slice, out_rps);
}

chevc_status chevc_parser_get_stream_info(const chevc_parser *parser, chevc_stream_info *out_info)
{
    uint32_t i;
    uint32_t sc = 0, pc = 0;

    if (parser == NULL || out_info == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    memset(out_info, 0, sizeof(*out_info));
    out_info->struct_size = (uint32_t)sizeof(*out_info);
    out_info->vps_count = parser->vps.valid ? 1u : 0u;
    for (i = 0; i < CHEVC_MAX_SPS_SLOTS; i++)
        if (parser->sps[i].valid)
            sc++;
    for (i = 0; i < CHEVC_MAX_PPS_SLOTS; i++)
        if (parser->pps[i].valid)
            pc++;
    out_info->sps_count = sc;
    out_info->pps_count = pc;
    out_info->nal_count = parser->nal_count_total;
    out_info->au_count = parser->au_count_total;
    out_info->active_sps_id = parser->active_sps_id;
    out_info->active_pps_id = parser->active_pps_id;
    out_info->limit_violations = parser->limit_violations;
    out_info->limits_all_pass = (parser->limit_violations == 0u) ? 1u : 0u;
    out_info->eos_seen = parser->eos_seen ? 1u : 0u;
    out_info->eob_seen = parser->eob_seen ? 1u : 0u;
    out_info->last_error = parser->has_error ? (int32_t)parser->last_error : 0;
    if (parser->active_sps_id < CHEVC_MAX_SPS_SLOTS && parser->sps[parser->active_sps_id].valid) {
        out_info->active_sps = parser->sps[parser->active_sps_id].info;
        out_info->active_sps.struct_size = (uint32_t)sizeof(chevc_sps_info);
        out_info->has_active_sps = 1;
    } else {
        out_info->active_sps.struct_size = (uint32_t)sizeof(chevc_sps_info);
    }
    if (parser->active_pps_id < CHEVC_MAX_PPS_SLOTS && parser->pps[parser->active_pps_id].valid) {
        out_info->active_pps = parser->pps[parser->active_pps_id].info;
        out_info->active_pps.struct_size = (uint32_t)sizeof(chevc_pps_info);
        out_info->has_active_pps = 1;
    } else {
        out_info->active_pps.struct_size = (uint32_t)sizeof(chevc_pps_info);
    }
    return CHEVC_OK;
}
