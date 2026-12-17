/* SPDX-License-Identifier: MIT */
/*
 * chevc_internal.h -- internal declarations shared by the cinehevc Host
 * implementation files.  NOT part of the public contract; callers outside
 * src/cinehevc must only include the headers under include/cinehevc/.
 */
#ifndef CINEHEVC_CHEVC_INTERNAL_H
#define CINEHEVC_CHEVC_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "cinehevc/cinehevc.h"
#include "cinehevc/cinehevc_backend.h"

/* Hard internal memory-safety bounds (reject before allocating). */
#define CHEVC_HARD_MAX_NAL_BYTES      (32u * 1024u * 1024u)
#define CHEVC_HARD_MAX_AU_BYTES       (64u * 1024u * 1024u)
#define CHEVC_HARD_MAX_NALS_PER_AU    8192u
#define CHEVC_HARD_MAX_SLICES_PER_AU  4096u
#define CHEVC_HARD_MAX_ENTRY_POINTS   4096u
#define CHEVC_HARD_MAX_TILE_DIM       64u
#define CHEVC_MAX_LT_REF_PICS_SPS     32u

/* ------------------------------------------------------------------------- */
/* BitReader (H.265 9.2.1 MSB-first; strict bounds, no read past end)        */
/* ------------------------------------------------------------------------- */

typedef struct chevc_bitreader {
    const uint8_t *data;
    size_t size_bytes;
    size_t bitpos;
    size_t nbits;
} chevc_bitreader;

void chevc_br_init(chevc_bitreader *br, const uint8_t *data, size_t size);
int  chevc_br_u(chevc_bitreader *br, uint32_t n, uint32_t *out);   /* 0 ok, -1 out of bits */
int  chevc_br_flag(chevc_bitreader *br, uint32_t *out);
int  chevc_br_ue(chevc_bitreader *br, uint32_t *out);              /* exp-Golomb ue(v) */
int  chevc_br_se(chevc_bitreader *br, int32_t *out);               /* exp-Golomb se(v) */
int  chevc_br_skip(chevc_bitreader *br, uint32_t n);
size_t chevc_br_bits_left(const chevc_bitreader *br);
size_t chevc_br_bytes_consumed(const chevc_bitreader *br);        /* ceil(bitpos/8) */

uint32_t chevc_ceil_log2(uint32_t v);
chevc_status chevc_rbsp_unescape_alloc(const uint8_t *src, size_t src_size,
                                       uint8_t **out_buf, size_t *out_size);

/* ------------------------------------------------------------------------- */
/* Parameter-set store slots                                                 */
/* ------------------------------------------------------------------------- */

typedef struct chevc_vps_slot {
    int valid;
    chevc_vps_info info;
} chevc_vps_slot;

typedef struct chevc_sps_slot {
    int valid;
    chevc_sps_info info;
    uint8_t sao_enabled_flag;
    uint8_t reserved0[3];
    uint32_t num_st_rps;
    chevc_rps st_rps[CHEVC_MAX_ST_RPS];
    uint32_t num_lt_ref_pics_sps;
    uint32_t lt_ref_pic_poc_lsb_sps[CHEVC_MAX_LT_REF_PICS_SPS];
    uint8_t  lt_used_by_curr_pic_sps[CHEVC_MAX_LT_REF_PICS_SPS];
    uint32_t max_rps_neg;
    uint32_t max_rps_pos;
    uint32_t max_rps_delta;
} chevc_sps_slot;

/* Internal PPS fields needed by slice-header parsing (not in public info). */
typedef struct chevc_pps_ext {
    uint8_t sign_data_hiding_enabled_flag;
    uint8_t constrained_intra_pred_flag;
    uint8_t transform_skip_enabled_flag;
    uint8_t cu_qp_delta_enabled_flag;
    uint8_t transquant_bypass_enabled_flag;
    uint8_t pps_slice_chroma_qp_offsets_present_flag;
    uint8_t deblocking_filter_override_enabled_flag;
    uint8_t pps_deblocking_filter_disabled_flag;
    uint8_t pps_scaling_list_data_present_flag;
    uint8_t lists_modification_present_flag;
    uint8_t loop_filter_across_tiles_enabled_flag;
    uint8_t pps_extension_present_flag;
    uint8_t diff_cu_qp_delta_depth;
    uint8_t log2_parallel_merge_level_minus2;
    int8_t  pps_cb_qp_offset;
    int8_t  pps_cr_qp_offset;
    int8_t  pps_beta_offset_div2;
    int8_t  pps_tc_offset_div2;
} chevc_pps_ext;

typedef struct chevc_pps_slot {
    int valid;
    chevc_pps_info info;
    chevc_pps_ext ext;
} chevc_pps_slot;

/* ------------------------------------------------------------------------- */
/* Parameter-set / slice syntax parsers (chevc_ps.c)                         */
/* ------------------------------------------------------------------------- */

/* All take the RBSP payload AFTER the 2-byte NAL unit header (unescaped). */
chevc_status chevc_ps_parse_vps(const uint8_t *rbsp, size_t len, chevc_vps_info *out_info);
chevc_status chevc_ps_parse_sps(const uint8_t *rbsp, size_t len, chevc_sps_slot *slot_out);
chevc_status chevc_ps_parse_pps(const uint8_t *rbsp, size_t len,
                                chevc_pps_info *out_info, chevc_pps_ext *out_ext);

/*
 * Parse one slice segment header (H.265 7.3.6.1).  Looks up PPS/SPS in the
 * parser store.  For dependent slice segments (no slice_type in header)
 * info->slice_type is set to 0xFF and info->poc is left for the caller.
 * On success returns CHEVC_OK; *out_poc_lsb_present reports whether
 * slice_pic_order_cnt_lsb was present (first slice of a non-IDR picture).
 */
chevc_status chevc_ps_parse_slice(const struct chevc_parser *parser,
                                  const chevc_nal_header *hdr,
                                  const uint8_t *rbsp, size_t rbsp_size,
                                  chevc_slice_info *info, chevc_slice_header_ext *ext,
                                  int *out_poc_lsb_present,
                                  uint32_t *out_active_sps_id, uint32_t *out_active_pps_id);

/* ------------------------------------------------------------------------- */
/* Parser internal AU storage                                                */
/* ------------------------------------------------------------------------- */

typedef struct chevc_au_data {
    uint64_t au_index;
    int32_t  poc;
    uint32_t poc_lsb;
    uint32_t nal_count;
    uint32_t nal_cap;
    chevc_nal_ref *nals;
    uint32_t slice_count;
    uint32_t slice_cap;
    chevc_slice_info *slices;
    chevc_slice_header_ext *exts;
    uint32_t byte_size;
    uint8_t first_slice_type;
    uint8_t is_idr;
    uint8_t is_irap;
    uint8_t no_output_of_prior_pics_flag;
    uint8_t has_vcl;
    uint8_t has_parameter_sets;
    uint8_t has_aud;
    uint8_t has_sei;
    /*
     * HOST-3: immutable snapshot of the active SPS/PPS and derived short-term
     * RPS taken when the first slice of this AU was parsed.  The parameter
     * set slots are mutable (same-id overwrite is allowed); an AU must keep
     * the parameters that were active when its first slice arrived.
     */
    uint8_t ps_snapshot_valid;
    uint8_t reserved_ps[3];
    chevc_sps_info sps_snapshot;
    chevc_pps_info pps_snapshot;
    chevc_rps rps_snapshot;
} chevc_au_data;

struct chevc_parser {
    chevc_limits limits;
    chevc_nal_format format;
    int format_locked;
    int finish_called;
    chevc_status last_error;
    int has_error;

    chevc_vps_slot vps;
    chevc_sps_slot *sps;      /* CHEVC_MAX_SPS_SLOTS entries */
    chevc_pps_slot *pps;      /* CHEVC_MAX_PPS_SLOTS entries */

    uint32_t nal_count_total;
    uint32_t au_count_total;
    uint32_t limit_violations;
    int eos_seen;
    int eob_seen;
    uint32_t active_sps_id;
    uint32_t active_pps_id;

    /* NAL assembly buffer (raw NAL bytes incl. 2-byte header, still escaped) */
    uint8_t *nal_acc;
    size_t nal_len;
    size_t nal_cap;

    /* Annex B streaming state */
    int ab_have_start;
    uint32_t ab_zeros;
    uint32_t ab_pending_zeros;

    /* length-prefixed streaming state */
    uint8_t lp_hdr[4];
    uint32_t lp_hdr_have;
    uint32_t lp_len_size;
    uint64_t lp_remaining;
    int lp_active;

    /* non-VCL NALs waiting to be attached to the next AU */
    chevc_au_data prefix;
    /* AU under construction (contains at least one VCL slice when has_vcl) */
    chevc_au_data cur;
    /* finalized AUs waiting for next_au() */
    chevc_au_data ready[4];
    uint32_t ready_head;
    uint32_t ready_count;
    /* last AU returned to the caller (valid until next parser call) */
    chevc_au_data returned;
    int returned_valid;

    /* POC derivation state (H.265 8.3.1) */
    int has_prev_poc;
    int32_t prev_poc_lsb;
    int32_t prev_poc_msb;

    uint64_t next_au_index;
};

/* ------------------------------------------------------------------------- */
/* DPB internal structure (chevc_dpb.c)                                      */
/* ------------------------------------------------------------------------- */

typedef struct chevc_dpb_slot_int {
    uint8_t  in_use;
    uint8_t  decoded;
    uint8_t  is_reference;
    uint8_t  needed_for_output;
    uint8_t  output_skipped;
    uint8_t  output_emitted;
    uint8_t  output_done;
    uint8_t  is_idr;
    uint8_t  is_irap;
    uint32_t surface_id;
    uint32_t task_id;
    uint32_t nal_unit_type;
    uint32_t epoch;
    int32_t  poc;
    uint64_t decode_seq;
    uint64_t display_key;   /* monotonic display-order key (handles POC resets at IDR/BLA) */
} chevc_dpb_slot_int;

struct chevc_dpb {
    uint32_t max_dpb_pictures;
    uint32_t max_surfaces;
    uint32_t max_num_reorder_pics;
    uint32_t epoch;
    uint32_t display_epoch;
    int has_last_output;
    int32_t last_output_poc;
    uint64_t next_decode_seq;
    chevc_dpb_slot_int slots[CHEVC_MAX_SURFACES];
};

/* Internal (non-public) DPB helper: update SPS-driven reorder depth. */
void chevc_dpb_set_reorder(chevc_dpb *dpb, uint32_t max_num_reorder_pics);
/* Internal helper: undo an undecoded slot reservation (dispatch failure/retry). */
void chevc_dpb_abort_reservation(chevc_dpb *dpb, uint32_t slot_index);

/* Internal helpers shared between parser and dpb/session. */
void chevc_au_data_free(chevc_au_data *au);
chevc_status chevc_limits_normalize(const chevc_limits *in, chevc_limits *out);

#endif /* CINEHEVC_CHEVC_INTERNAL_H */
