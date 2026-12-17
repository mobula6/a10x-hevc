/* SPDX-License-Identifier: MIT */
/*
 * cinehevc.h -- C11 user-space HEVC Host library public contract (P2, phase 1).
 *
 * ============================================================================
 * LAYERING (see docs/hevc-host.md)
 * ============================================================================
 *   HOST (this header, libcinehevc; pure user space, offline-testable):
 *     - bitstream framing (Annex B / NAL length prefix) and hvcC import
 *     - VPS/SPS/PPS parameter sets, slice-header semantics, access-unit (AU)
 *       assembly, POC derivation
 *     - RPS resolution and DPB state / DPB output (display) ordering
 *     - session state machine, host-side task queue, output frame lifecycle
 *     - error / timeout / cancel / recovery policy, trace hooks
 *
 *   BACKEND (cinehevc_backend.h; mock, software reference or real hardware):
 *     - DMA / buffers / surfaces, firmware metadata+path loading, task
 *       submission, completion delivery, backend cancel/reset, device trace
 *
 *   The Host NEVER accesses D5500 hardware, MMIO, firmware or DMA directly and
 *   never pretends a backend is real hardware.  Every output frame carries an
 *   explicit origin (MOCK / SOFTWARE_REFERENCE / D5500_HARDWARE / UNKNOWN);
 *   a backend without CHEVC_CAP_HW_DECODE can never legitimately return
 *   D5500_HARDWARE frames, and a hardware-requesting session fails with
 *   CHEVC_ERR_HW_UNAVAILABLE when no real hardware backend is attached.
 *
 * ============================================================================
 * EVIDENCE LABELS used in comments
 * ============================================================================
 *   [CONFIRMED] / [V]  locally verified in P1.1/P1.2/P1.3 disassembly, kext
 *                      bytes or protocol model (VERIFIED).
 *   [EXTERNAL] / [EP]  external-public source only, NOT reproduced locally.
 *   [INFERRED] / [I]   inferred from local structure/layout arithmetic.
 *   [HYPOTHESIS] / [H] hypothesis, not proven.
 *   [UNCONFIRMED]/[U]  not locally verified; MUST NOT be treated as protocol
 *                      truth or used to claim hardware behaviour.
 *
 * ============================================================================
 * ABI / PORTABILITY
 * ============================================================================
 *   - C11, also compiles as C++ (extern "C"), no platform headers other than
 *     <stddef.h> and <stdint.h>.
 *   - All struct fields use fixed-width integer types (uint8/16/32/64, int32).
 *     Enum-typed values stored in struct fields are documented next to the
 *     field and are uint32_t on the wire/in memory.
 *   - Every input struct starts with uint32_t struct_size; callers set it to
 *     sizeof(the struct).  New fields are only appended before reserved space
 *     is exhausted; existing fields are never reordered or re-typed.
 *   - API stability rules: docs/hevc-host.md section 11.
 *
 * This file is a frozen interface contract for phase 1.  It declares no
 * implementation; see docs/hevc-host.md for what phase 1 did
 * and did not verify.
 */

#ifndef CINEHEVC_CINEHEVC_H
#define CINEHEVC_CINEHEVC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef CHEVC_API
#define CHEVC_API
#endif

/* ------------------------------------------------------------------------- */
/* 1. Version                                                                */
/* ------------------------------------------------------------------------- */

#define CHEVC_ABI_VERSION_MAJOR 0u
#define CHEVC_ABI_VERSION_MINOR 1u
#define CHEVC_ABI_VERSION_PATCH 0u
#define CHEVC_ABI_VERSION \
    ((uint32_t)(((CHEVC_ABI_VERSION_MAJOR) << 16) | ((CHEVC_ABI_VERSION_MINOR) << 8) | (CHEVC_ABI_VERSION_PATCH)))

/* ------------------------------------------------------------------------- */
/* 2. Status codes                                                           */
/* ------------------------------------------------------------------------- */

typedef enum chevc_status {
    /* Non-error positive codes */
    CHEVC_OK             = 0,
    CHEVC_NEED_MORE_DATA = 1,  /* more input bytes / events are required */
    CHEVC_AGAIN          = 2,  /* nothing ready right now (non-blocking call) */
    CHEVC_END_OF_STREAM  = 3,  /* input finished and all outputs drained */

    /* Errors (negative) */
    CHEVC_ERR_INVALID_ARGUMENT    = -1,  /* NULL pointer, bad struct_size, bad enum */
    CHEVC_ERR_INVALID_BITSTREAM   = -2,  /* malformed / truncated / unsupported HEVC syntax */
    CHEVC_ERR_UNSUPPORTED         = -3,  /* valid request not supported by this backend/host */
    CHEVC_ERR_NOT_IMPLEMENTED     = -4,  /* placeholder op (e.g. map_surface on a backend) */
    CHEVC_ERR_BUFFER_TOO_SMALL    = -5,  /* caller-provided buffer/output capacity too small */
    CHEVC_ERR_LIMIT_EXCEEDED      = -6,  /* host configured limits (slots/DPB/slices/...) exceeded */
    CHEVC_ERR_BACKEND_UNAVAILABLE = -7,  /* no usable backend attached / backend unhealthy */
    CHEVC_ERR_BACKEND_FAILURE     = -8,  /* backend returned an internal failure */
    CHEVC_ERR_HW_UNAVAILABLE      = -9,  /* backend present but real hardware path unavailable */
    CHEVC_ERR_FIRMWARE            = -10, /* firmware metadata/path/verification failure */
    CHEVC_ERR_STATE               = -11, /* call not valid in current session/task state */
    CHEVC_ERR_TIMEOUT             = -12, /* host logical deadline elapsed for a task */
    CHEVC_ERR_CANCELLED           = -13, /* task or operation was cancelled */
    CHEVC_ERR_QUEUE_FULL          = -14, /* backend queue refused the task */
    CHEVC_ERR_NO_MEMORY           = -15, /* host allocation failure */
    CHEVC_ERR_PROTOCOL            = -16, /* contract invariant violated between host/backend */
    CHEVC_ERR_ORIGIN_VIOLATION    = -17, /* backend claimed an origin it is not capable of */
    CHEVC_ERR_NOT_FOUND           = -18  /* unknown id (task/frame/sps/...) */
} chevc_status;

/* Human-readable static string; never NULL. */
CHEVC_API const char *chevc_status_name(chevc_status status);

/* ------------------------------------------------------------------------- */
/* 3. Evidence labels, frame origin, capability flags                        */
/* ------------------------------------------------------------------------- */

/* Evidence grades aligned with the P0/P1.3 ledger. */
typedef enum chevc_evidence {
    CHEVC_EVIDENCE_UNKNOWN     = 0,
    CHEVC_EVIDENCE_VERIFIED    = 1, /* [V]   locally verified */
    CHEVC_EVIDENCE_EXTERNAL    = 2, /* [EP]  external-public only, not locally reproduced */
    CHEVC_EVIDENCE_INFERRED    = 3, /* [I]   inferred */
    CHEVC_EVIDENCE_HYPOTHESIS  = 4, /* [H]   hypothesis */
    CHEVC_EVIDENCE_UNCONFIRMED = 5, /* [U]   unconfirmed */
    CHEVC_EVIDENCE_BLOCKED     = 6, /* blocked by a gate/environment */
    CHEVC_EVIDENCE_NOT_RUN     = 7  /* not executed */
} chevc_evidence;

CHEVC_API const char *chevc_evidence_name(chevc_evidence evidence);

/*
 * Origin of the pixels described by a chevc_frame / chevc_surface.
 *
 *   UNKNOWN            never valid on an output frame; rejected by the host.
 *   MOCK               synthetic/placeholder data from a mock or simulation
 *                      backend.  NOT decoded pixels.  Mock frames carry
 *                      CHEVC_FRAME_FLAG_SYNTHETIC and is_placeholder = 1.
 *   SOFTWARE_REFERENCE pixels produced by a pure-software reference decoder
 *                      (offline reference only; not part of phase 1).
 *   D5500_HARDWARE     pixels produced by a real D5500/D5500-class hardware +
 *                      DEVA firmware path.  Only a backend advertising
 *                      CHEVC_CAP_HW_DECODE may produce this origin; a mock or
 *                      software backend must never return it.
 */
typedef enum chevc_frame_origin {
    CHEVC_FRAME_ORIGIN_UNKNOWN            = 0,
    CHEVC_FRAME_ORIGIN_MOCK               = 1,
    CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE = 2,
    CHEVC_FRAME_ORIGIN_D5500_HARDWARE     = 3
} chevc_frame_origin;

CHEVC_API const char *chevc_frame_origin_name(chevc_frame_origin origin);

#define CHEVC_ORIGIN_BIT(o)                     (UINT64_C(1) << (unsigned)(o))
#define CHEVC_ORIGIN_MASK_MOCK                  CHEVC_ORIGIN_BIT(CHEVC_FRAME_ORIGIN_MOCK)
#define CHEVC_ORIGIN_MASK_SOFTWARE_REFERENCE    CHEVC_ORIGIN_BIT(CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE)
#define CHEVC_ORIGIN_MASK_D5500_HARDWARE        CHEVC_ORIGIN_BIT(CHEVC_FRAME_ORIGIN_D5500_HARDWARE)
#define CHEVC_ORIGIN_MASK_NON_HARDWARE          (CHEVC_ORIGIN_MASK_MOCK | CHEVC_ORIGIN_MASK_SOFTWARE_REFERENCE)
#define CHEVC_ORIGIN_MASK_ALL                   (CHEVC_ORIGIN_MASK_NON_HARDWARE | CHEVC_ORIGIN_MASK_D5500_HARDWARE)

/*
 * Backend / frame capability flags (uint64_t bitmask; stored as uint64_t).
 *
 * Consistency rules enforced by chevc_session_create:
 *   - frame_origin == MOCK               => CHEVC_CAP_MOCK must be set
 *   - frame_origin == SOFTWARE_REFERENCE => CHEVC_CAP_SOFTWARE_REFERENCE must be set
 *   - frame_origin == D5500_HARDWARE     => CHEVC_CAP_HW_DECODE must be set
 *   - frame_origin == UNKNOWN            => rejected (CHEVC_ERR_ORIGIN_VIOLATION)
 * A backend without CHEVC_CAP_HW_DECODE must never emit D5500_HARDWARE.
 */
#define CHEVC_CAP_NONE               UINT64_C(0)
#define CHEVC_CAP_MOCK               (UINT64_C(1) << 0)  /* simulation/dry-run backend */
#define CHEVC_CAP_SOFTWARE_REFERENCE (UINT64_C(1) << 1)  /* software reference decoder backend */
#define CHEVC_CAP_HW_DECODE          (UINT64_C(1) << 2)  /* real D5500 hardware+firmware decode path */
#define CHEVC_CAP_FIRMWARE_LOAD      (UINT64_C(1) << 3)  /* load_firmware op is meaningful on this backend */
#define CHEVC_CAP_DMA_BUFFER         (UINT64_C(1) << 4)  /* buffers may carry device addresses */
#define CHEVC_CAP_SURFACE_MAP        (UINT64_C(1) << 5)  /* map/unmap_surface are implemented (not placeholders) */
#define CHEVC_CAP_ASYNC_COMPLETION   (UINT64_C(1) << 6)  /* completions are delivered asynchronously via poll/wait */
#define CHEVC_CAP_CANCEL             (UINT64_C(1) << 7)  /* cancel_task is implemented */
#define CHEVC_CAP_RESET              (UINT64_C(1) << 8)  /* reset is implemented */
#define CHEVC_CAP_TRACE              (UINT64_C(1) << 9)  /* backend emits trace events through the hook */
#define CHEVC_CAP_HW_VERIFIED        (UINT64_C(1) << 10) /* real hardware path was verified out-of-band; NEVER set by mock */
#define CHEVC_CAP_HW_OPTIONAL        (UINT64_C(1) << 11) /* backend may or may not bring up hardware at init */

/* ------------------------------------------------------------------------- */
/* 4. Limits, NAL formats, input configuration                               */
/* ------------------------------------------------------------------------- */

/*
 * Default slot/limit constants come from the P1.3 Apple Host model
 * (hevc_ps_analyzer.py:28-40, d5500_protocol_model.py:174-190,
 * host_duty_boundary_facts.md:8-21,42):
 *   VPS 1 slot (single 0x278 B buffer) [V]; SPS 16 slots (0x4898 stride) [V];
 *   PPS 64 slots (0x25c8 stride) [V]; 65 ST-RPS per SPS [I: layout arithmetic];
 *   HEVC_MAX_DPB 16 [V]; 22 surfaces = DPB_MAX_BUF + MAX_BACK_BUFFERS [V cmp w19,#0x16,
 *   "+2 back buffers" allocation is the P1.3 model interpretation [I]];
 *   240 slices per picture [V 0xF0].
 * They are D5500-profile defaults, not a claim that the HEVC standard forbids
 * larger values; the host keeps them in a caller-overridable chevc_limits.
 */
#define CHEVC_MAX_VPS_SLOTS             1u
#define CHEVC_MAX_SPS_SLOTS             16u
#define CHEVC_MAX_PPS_SLOTS             64u
#define CHEVC_MAX_ST_RPS                65u
#define CHEVC_MAX_RPS_PICS              16u
#define CHEVC_MAX_DPB_PICTURES          16u
#define CHEVC_MAX_SURFACES              22u
#define CHEVC_MAX_SLICES_PER_PICTURE    240u
#define CHEVC_MAX_TEMPORAL_SUBLAYERS    7u

/* Bitmask of limit violations reported in chevc_stream_info.limit_violations. */
#define CHEVC_LIMIT_VPS_SLOTS       (UINT32_C(1) << 0)  /* distinct VPS ids / VPS count > max_vps_slots */
#define CHEVC_LIMIT_SPS_SLOTS       (UINT32_C(1) << 1)  /* sps_id >= max_sps_slots */
#define CHEVC_LIMIT_PPS_SLOTS       (UINT32_C(1) << 2)  /* pps_id >= max_pps_slots */
#define CHEVC_LIMIT_ST_RPS          (UINT32_C(1) << 3)  /* num_short_term_ref_pic_sets > max_st_rps_per_sps */
#define CHEVC_LIMIT_DPB_SIZE        (UINT32_C(1) << 4)  /* dpb_size > max_dpb_pictures */
#define CHEVC_LIMIT_DPB_SURFACES    (UINT32_C(1) << 5)  /* dpb_size + 2 back buffers > max_surfaces */
#define CHEVC_LIMIT_RPS_PICTURES    (UINT32_C(1) << 6)  /* RPS neg/pos/NumDeltaPocs > max_rps_pics (16) */
#define CHEVC_LIMIT_SLICES_PER_PIC  (UINT32_C(1) << 7)  /* slices in one picture > max_slices_per_picture */
#define CHEVC_LIMIT_BIT_DEPTH       (UINT32_C(1) << 8)  /* bit depth outside configured max (default 10) */
#define CHEVC_LIMIT_CHROMA_FORMAT   (UINT32_C(1) << 9)  /* chroma_format_idc outside 1 (4:2:0) / 3 (4:4:4) */
#define CHEVC_LIMIT_PICTURE_SIZE    (UINT32_C(1) << 10) /* width/height > configured max (0 = unlimited) */
#define CHEVC_LIMIT_NAL_SIZE        (UINT32_C(1) << 11) /* single NAL larger than max_nal_size (0 = unlimited) */

typedef struct chevc_limits {
    uint32_t struct_size;
    uint32_t max_vps_slots;           /* default 1  */
    uint32_t max_sps_slots;           /* default 16 */
    uint32_t max_pps_slots;           /* default 64 */
    uint32_t max_st_rps_per_sps;      /* default 65 */
    uint32_t max_rps_pics;            /* default 16 (negative, positive and NumDeltaPocs separately) */
    uint32_t max_dpb_pictures;        /* default 16 */
    uint32_t max_surfaces;            /* default 22 */
    uint32_t max_slices_per_picture;  /* default 240 */
    uint32_t max_nal_size;            /* default 0 = unlimited */
    uint32_t max_picture_width;       /* default 0 = unlimited (host does not assume D5500 1920x1088 [EP]) */
    uint32_t max_picture_height;      /* default 0 = unlimited */
    uint32_t max_bit_depth;           /* default 10 (Main10 profile support; 4:2:0 8/10-bit, 4:4:4 8-bit [EP]) */
    uint32_t reserved[3];             /* must be 0 */
} chevc_limits;

/* Returns the defaults above (struct_size = sizeof(chevc_limits)). */
CHEVC_API chevc_limits chevc_limits_default(void);

/* Input NAL framing. */
typedef enum chevc_nal_format {
    CHEVC_NAL_FORMAT_ANNEX_B         = 0, /* 00 00 01 / 00 00 00 01 start codes */
    CHEVC_NAL_FORMAT_LENGTH_PREFIX_4 = 1, /* 4-byte big-endian NAL length (Apple Host input format [V]) */
    CHEVC_NAL_FORMAT_LENGTH_PREFIX_2 = 2, /* 2-byte big-endian NAL length (P1.3 analyzer supports 1/2/4) */
    CHEVC_NAL_FORMAT_LENGTH_PREFIX_1 = 3  /* 1-byte NAL length */
} chevc_nal_format;

/* hevc_ps_analyzer.py NAL unit type names (H.265 Table 7-1). */
typedef enum chevc_nal_unit_type {
    CHEVC_NAL_TRAIL_N     = 0,
    CHEVC_NAL_TRAIL_R     = 1,
    CHEVC_NAL_TSA_N       = 2,
    CHEVC_NAL_TSA_R       = 3,
    CHEVC_NAL_STSA_N      = 4,
    CHEVC_NAL_STSA_R      = 5,
    CHEVC_NAL_RADL_N      = 6,
    CHEVC_NAL_RADL_R      = 7,
    CHEVC_NAL_RASL_N      = 8,
    CHEVC_NAL_RASL_R      = 9,
    CHEVC_NAL_BLA_W_LP    = 16,
    CHEVC_NAL_BLA_W_RADL  = 17,
    CHEVC_NAL_BLA_N_LP    = 18,
    CHEVC_NAL_IDR_W_RADL  = 19,
    CHEVC_NAL_IDR_N_LP    = 20,
    CHEVC_NAL_CRA_NUT     = 21,
    CHEVC_NAL_VPS         = 32,
    CHEVC_NAL_SPS         = 33,
    CHEVC_NAL_PPS         = 34,
    CHEVC_NAL_AUD         = 35,
    CHEVC_NAL_EOS         = 36,
    CHEVC_NAL_EOB         = 37,
    CHEVC_NAL_FD          = 38,
    CHEVC_NAL_PREFIX_SEI  = 39,
    CHEVC_NAL_SUFFIX_SEI  = 40
} chevc_nal_unit_type;

/* ------------------------------------------------------------------------- */
/* 5. Bitstream primitives: NAL header, RBSP, hvcC                           */
/* ------------------------------------------------------------------------- */

typedef struct chevc_nal_header {
    uint8_t forbidden_zero_bit;
    uint8_t nal_unit_type;
    uint8_t nuh_layer_id;
    uint8_t nuh_temporal_id_plus1; /* 0 is invalid per H.265 (temporal layer 0 rejected by Apple Host [V]) */
} chevc_nal_header;

/*
 * Parse the 2-byte HEVC NAL unit header (H.265 7.3.1.2).
 * Returns CHEVC_ERR_INVALID_BITSTREAM if size < 2 or forbidden_zero_bit != 0 or
 * nuh_temporal_id_plus1 == 0.
 */
CHEVC_API chevc_status chevc_nal_parse_header(const uint8_t *nal, size_t size, chevc_nal_header *out_header);
CHEVC_API const char *chevc_nal_type_name(uint8_t nal_unit_type);

/*
 * Remove emulation-prevention bytes (00 00 03 -> 00 00) from an escaped RBSP.
 * dst_capacity must be >= src_size.  On success *out_size holds the RBSP size.
 * Returns CHEVC_ERR_BUFFER_TOO_SMALL if dst_capacity is insufficient.
 */
CHEVC_API chevc_status chevc_rbsp_unescape(const uint8_t *src, size_t src_size,
                                           uint8_t *dst, size_t dst_capacity, size_t *out_size);

#define CHEVC_HVCC_MAX_ARRAYS 32u

typedef struct chevc_hvcc_array {
    uint8_t  array_completeness;
    uint8_t  nal_unit_type;
    uint16_t num_nalus;
} chevc_hvcc_array;

/*
 * Parsed ISO/IEC 14496-15 HEVCDecoderConfigurationRecord ("hvcC").
 * Layout: configurationVersion(8); profile_space(2)/tier(1)/profile_idc(5);
 * 32-bit compatibility flags; 48-bit constraint flags; level_idc(8);
 * 12-bit min_spatial_segmentation_idc; 2-bit parallelismType;
 * 2-bit chroma_format_idc; 3-bit bit_depth_luma_minus8;
 * 3-bit bit_depth_chroma_minus8; 16-bit avg_frame_rate;
 * constant_frame_rate(2)/num_temporal_layers(3)/temporal_id_nested(1)/
 * length_size_minus_one(2); num_arrays(8); then per array:
 * completeness(1)/reserved(1)/NAL_unit_type(6), u16 num_nalus, and per NALU
 * u16 nalUnitLength + bytes.
 */
typedef struct chevc_hvcc_info {
    uint32_t struct_size;
    uint8_t  configuration_version;
    uint8_t  profile_space;
    uint8_t  tier_flag;
    uint8_t  profile_idc;
    uint32_t profile_compatibility_flags;
    uint8_t  constraint_indicator_flags[6];
    uint8_t  level_idc;
    uint8_t  temporal_id_nested;
    uint8_t  length_size_minus_one;   /* 0,1,3 => 1,2,4-byte NAL length prefixes */
    uint8_t  chroma_format_idc;
    uint8_t  bit_depth_luma_minus8;
    uint8_t  bit_depth_chroma_minus8;
    uint8_t  num_temporal_layers;
    uint8_t  constant_frame_rate;
    uint16_t min_spatial_segmentation_idc;
    uint8_t  parallelism_type;
    uint16_t avg_frame_rate;
    uint8_t  num_arrays;
    uint8_t  reserved[3];
    chevc_hvcc_array arrays[CHEVC_HVCC_MAX_ARRAYS];
} chevc_hvcc_info;

/*
 * Parse a hvcC record.  Returns CHEVC_ERR_INVALID_BITSTREAM on truncation or
 * bad configuration_version (!= 1); CHEVC_ERR_LIMIT_EXCEEDED if num_arrays > 32.
 * Does not retain or copy NAL payloads.
 */
CHEVC_API chevc_status chevc_hvcc_parse(const uint8_t *data, size_t size, chevc_hvcc_info *out_info);

/* ------------------------------------------------------------------------- */
/* 6. Parameter sets, RPS, slice and access-unit descriptors                 */
/* ------------------------------------------------------------------------- */

typedef struct chevc_ptl_info {
    uint8_t  general_profile_space;
    uint8_t  general_tier_flag;
    uint8_t  general_profile_idc;
    uint8_t  general_level_idc;
    uint32_t general_profile_compatibility_flags;
    uint8_t  general_progressive_source_flag;
    uint8_t  general_interlaced_source_flag;
    uint8_t  general_non_packed_constraint_flag;
    uint8_t  general_frame_only_constraint_flag;
    uint8_t  general_constraint_bits[6]; /* 48 constraint bits, big-endian bit order */
} chevc_ptl_info;

typedef struct chevc_vps_info {
    uint32_t struct_size;
    uint32_t vps_id;
    uint8_t  vps_base_layer_internal_flag;
    uint8_t  vps_base_layer_available_flag;
    uint8_t  vps_max_layers_minus1;
    uint8_t  vps_max_sub_layers_minus1;
    uint8_t  vps_temporal_id_nesting_flag;
    uint8_t  vps_sub_layer_ordering_info_present_flag;
    uint8_t  vps_max_layer_id;
    uint8_t  reserved;
    uint32_t vps_num_layer_sets_minus1;
    chevc_ptl_info ptl;
} chevc_vps_info;

typedef struct chevc_sps_info {
    uint32_t struct_size;
    uint32_t sps_id;
    uint32_t vps_id;
    uint8_t  sps_max_sub_layers_minus1;
    uint8_t  sps_temporal_id_nesting_flag;
    uint8_t  chroma_format_idc;
    uint8_t  separate_colour_plane_flag;
    uint32_t pic_width_in_luma_samples;       /* coded luma width before conformance crop (e.g. 1920) */
    uint32_t pic_height_in_luma_samples;      /* coded luma height before conformance crop (e.g. 1088) */
    uint32_t coded_width;                     /* visible/display luma width after conformance crop (e.g. 1920) */
    uint32_t coded_height;                    /* visible/display luma height after conformance crop (e.g. 1080) */
    uint8_t  conformance_window_flag;
    uint8_t  bit_depth_luma_minus8;
    uint8_t  bit_depth_chroma_minus8;
    uint8_t  log2_max_pic_order_cnt_lsb;      /* log2_max_pic_order_cnt_lsb_minus4 + 4 */
    uint8_t  log2_min_luma_coding_block_size_minus3;
    uint8_t  log2_diff_max_min_luma_coding_block_size;
    uint8_t  log2_ctb_size;                   /* 3 + min + diff */
    uint8_t  sps_max_dec_pic_buffering_minus1;
    uint8_t  sps_max_num_reorder_pics;
    uint8_t  num_short_term_ref_pic_sets;
    uint8_t  long_term_ref_pics_present_flag; /* tracked only; long-term DPB marking is out of phase-1 scope */
    uint8_t  sps_temporal_mvp_enabled_flag;
    uint8_t  strong_intra_smoothing_enabled_flag;
    uint8_t  vui_parameters_present_flag;
    uint8_t  reserved[2];
    uint32_t dpb_size;                        /* sps_max_dec_pic_buffering_minus1 + 1 (highest sublayer) */
    uint32_t max_latency_increase_plus1;
    uint32_t ctb_width;                       /* ceil(pic_width / 2^log2_ctb_size) */
    uint32_t ctb_height;
    chevc_ptl_info ptl;
    /*
     * HOST-2 geometry disambiguation (additive, appended after ptl; keeps all
     * pre-existing field offsets unchanged).
     *   pic_width_in_luma_samples / pic_height_in_luma_samples
     *       coded luma dimensions (CTB-aligned; e.g. 1920x1088);
     *   coded_width / coded_height
     *       visible/display luma dimensions after the H.265 conformance
     *       window crop (e.g. 1920x1080).  These historical field names mean
     *       the cropped size, NOT the pre-crop coded size.
     * Formula (H.265 7.4.3.2.1):
     *   coded_width  = pic_width  - SubWidthC  * (conf_win_left  + conf_win_right)
     *   coded_height = pic_height - SubHeightC * (conf_win_top   + conf_win_bottom)
     * Host task/surface allocation and delivered frame width/height default
     * to the cropped visible size (coded_width x coded_height); the pre-crop
     * dimensions and crop offsets remain available for scratch/side buffers.
     */
    uint32_t conf_win_left_offset;            /* raw ue(v), units of SubWidthC; 0 if flag==0 */
    uint32_t conf_win_right_offset;
    uint32_t conf_win_top_offset;             /* raw ue(v), units of SubHeightC; 0 if flag==0 */
    uint32_t conf_win_bottom_offset;
    uint8_t  sub_width_c;                     /* SubWidthC  (1 or 2) */
    uint8_t  sub_height_c;                    /* SubHeightC (1 or 2) */
    uint8_t  reserved2[2];
} chevc_sps_info;

typedef struct chevc_pps_info {
    uint32_t struct_size;
    uint32_t pps_id;
    uint32_t sps_id;
    uint8_t  dependent_slice_segments_enabled_flag;
    uint8_t  output_flag_present_flag;
    uint8_t  num_extra_slice_header_bits;
    uint8_t  entropy_coding_sync_enabled_flag;
    uint8_t  tiles_enabled_flag;
    uint8_t  weighted_pred_flag;
    uint8_t  weighted_bipred_flag;
    uint8_t  cabac_init_present_flag;
    uint8_t  num_ref_idx_l0_default_active_minus1;
    uint8_t  num_ref_idx_l1_default_active_minus1;
    uint8_t  loop_filter_across_slices_enabled_flag;
    uint8_t  deblocking_filter_control_present_flag;
    uint8_t  slice_segment_header_extension_present_flag;
    uint8_t  reserved0;
    int16_t  init_qp_minus26;
    uint16_t num_tile_columns_minus1;
    uint16_t num_tile_rows_minus1;
    uint8_t  uniform_spacing_flag;
    uint8_t  reserved[3];
} chevc_pps_info;

/*
 * Short-term reference picture set (derived, H.265 7.4.8).
 * delta_poc is signed and relative to the current picture:
 *   ref_poc = current_poc + delta_poc  (negative array: delta_poc < 0,
 *                                       positive array: delta_poc > 0).
 * num_delta_pocs = num_negative_pics + num_positive_pics.
 */
typedef struct chevc_rps_entry {
    int32_t delta_poc;
    uint8_t used_by_curr_pic;
    uint8_t reserved[3];
} chevc_rps_entry;

typedef struct chevc_rps {
    uint32_t num_negative_pics;
    uint32_t num_positive_pics;
    uint32_t num_delta_pocs;
    uint8_t  inter_ref_pic_set_prediction_flag;
    uint8_t  reserved[3];
    chevc_rps_entry negative[CHEVC_MAX_RPS_PICS];
    chevc_rps_entry positive[CHEVC_MAX_RPS_PICS];
} chevc_rps;

/*
 * Slice header semantics for one VCL NAL unit.  Flags mirror the Apple Host
 * bit predicates (host_duty_boundary_facts.md:28):
 *   is_idr  = (nal_unit_type - 19) < 2   (19 IDR_W_RADL, 20 IDR_N_LP)
 *   is_irap = (nal_unit_type & ~7) == 16 (16..23)
 *   is_bla  = (nal_unit_type - 16) < 3   (16,17,18)
 *   is_cra  = (nal_unit_type == 21)
 *   is_rasl = (nal_unit_type | 1) == 9   (8,9)
 *   is_radl = (nal_unit_type | 1) == 7   (6,7)
 * slice_type: 0 = B, 1 = P, 2 = I (H.265 Table 7-7).
 */
typedef struct chevc_slice_info {
    uint32_t struct_size;
    uint8_t  nal_unit_type;
    uint8_t  nuh_temporal_id_plus1;
    uint8_t  first_slice_segment_in_pic_flag;
    uint8_t  no_output_of_prior_pics_flag;
    uint8_t  dependent_slice_segment_flag;
    uint8_t  slice_type;
    uint8_t  is_idr;
    uint8_t  is_irap;
    uint8_t  is_bla;
    uint8_t  is_cra;
    uint8_t  is_rasl;
    uint8_t  is_radl;
    uint8_t  short_term_ref_pic_set_sps_flag;
    uint8_t  explicit_slice_rps;           /* 1 => explicit_rps below is populated */
    uint8_t  reserved[2];
    uint32_t pps_id;
    uint32_t slice_segment_address;
    uint32_t slice_pic_order_cnt_lsb;
    int32_t  poc;                          /* derived picture order count (H.265 8.3.1) */
    uint32_t short_term_ref_pic_set_idx;   /* valid when short_term_ref_pic_set_sps_flag == 1 */
    chevc_rps explicit_rps;                /* valid when explicit_slice_rps == 1 */
} chevc_slice_info;

typedef struct chevc_nal_ref {
    const uint8_t *data;                   /* borrowed from host-owned AU buffer */
    uint32_t size;
    uint8_t  nal_unit_type;
    uint8_t  nuh_layer_id;
    uint8_t  nuh_temporal_id_plus1;
    uint8_t  forbidden_zero_bit;
} chevc_nal_ref;

/*
 * One access unit (one coded picture).  Contains at least one VCL NAL unit.
 * Non-VCL NALs (AUD, parameter sets, prefix/suffix SEI) that precede/belong to
 * the picture are attached in bitstream order; slices[i] is the slice info of
 * the i-th VCL NAL in nals[].
 * MEMORY: out_au and all nals[]/slices[] pointers are owned by the parser and
 * remain valid until the next chevc_parser_next_au / parser_finish /
 * parser_reset / parser_destroy or session equivalent call.
 */
typedef struct chevc_access_unit {
    uint32_t struct_size;
    uint64_t au_index;                     /* 0-based, monotonic per parser/session epoch */
    int32_t  poc;                          /* derived POC of the first slice */
    uint32_t poc_lsb;
    uint32_t nal_count;
    const chevc_nal_ref *nals;
    const chevc_slice_info *slices;
    uint32_t slice_count;
    uint32_t byte_size;                    /* sum of nals[i].size */
    uint8_t  first_slice_type;
    uint8_t  is_idr;
    uint8_t  is_irap;
    uint8_t  no_output_of_prior_pics_flag;
    uint8_t  has_vcl;
    uint8_t  has_parameter_sets;
    uint8_t  has_aud;
    uint8_t  has_sei;
    uint8_t  reserved[4];
} chevc_access_unit;

typedef struct chevc_stream_info {
    uint32_t struct_size;
    uint32_t vps_count;
    uint32_t sps_count;
    uint32_t pps_count;
    uint32_t nal_count;
    uint32_t au_count;
    uint32_t active_sps_id;                /* 0xFFFFFFFF if none */
    uint32_t active_pps_id;                /* 0xFFFFFFFF if none */
    uint32_t limit_violations;             /* bitmask CHEVC_LIMIT_* */
    uint32_t limits_all_pass;              /* 1 if limit_violations == 0 */
    uint32_t eos_seen;
    uint32_t eob_seen;
    uint32_t has_active_sps;
    uint32_t has_active_pps;
    int32_t  last_error;                   /* chevc_status of last parser error, 0 = none */
    chevc_sps_info active_sps;
    chevc_pps_info active_pps;
} chevc_stream_info;

/* ------------------------------------------------------------------------- */
/* 7. Parser object (bitstream -> parameter sets, slices, access units)      */
/* ------------------------------------------------------------------------- */

typedef struct chevc_parser chevc_parser;

/*
 * Create a parser with the given limits (NULL => chevc_limits_default()).
 * Default input format is CHEVC_NAL_FORMAT_ANNEX_B; change it with
 * chevc_parser_set_input_format before feeding bytes.
 */
CHEVC_API chevc_status chevc_parser_create(const chevc_limits *limits, chevc_parser **out_parser);
CHEVC_API void chevc_parser_destroy(chevc_parser *parser);

/* Must be called before the first feed / import (returns CHEVC_ERR_STATE otherwise). */
CHEVC_API chevc_status chevc_parser_set_input_format(chevc_parser *parser, chevc_nal_format format);

/*
 * Parse a hvcC record and install its VPS/SPS/PPS NAL arrays (types 32/33/34)
 * into the parameter-set store.  Other arrays (SEI, ...) are counted in
 * out_info but not retained.  Does NOT change the input format; callers that
 * feed length-prefixed NALs use out_info->length_size_minus_one to pick
 * LENGTH_PREFIX_1/2/4 explicitly.  out_info may be NULL.
 */
CHEVC_API chevc_status chevc_parser_import_hvcc(chevc_parser *parser, const uint8_t *data, size_t size,
                                                chevc_hvcc_info *out_info);

/*
 * Append bytes to the parser's internal buffer.  Bounded: the parser buffers
 * at most one in-progress AU; when a complete AU is finalized and not yet
 * consumed by chevc_parser_next_au, feed stops early and returns CHEVC_OK with
 * *consumed < size (normal backpressure, NOT an error).  Caller loops:
 *   feed(remaining) -> while next_au()==OK process -> feed(remaining again).
 * On syntax/limit error returns CHEVC_ERR_INVALID_BITSTREAM /
 * CHEVC_ERR_LIMIT_EXCEEDED / CHEVC_ERR_BUFFER_TOO_SMALL and sets last_error.
 */
CHEVC_API chevc_status chevc_parser_feed(chevc_parser *parser, const uint8_t *data, size_t size,
                                         size_t *consumed);

/* Signal end of input: emits the last pending AU on next_au(), then END_OF_STREAM. */
CHEVC_API chevc_status chevc_parser_finish(chevc_parser *parser);

/*
 * Retrieve the next complete AU.
 *   CHEVC_OK             -> out_au filled (valid until next parser call)
 *   CHEVC_NEED_MORE_DATA -> no complete AU yet
 *   CHEVC_END_OF_STREAM  -> finish() was called and all AUs were consumed
 * Access-unit boundary rule: a new AU starts at a VCL NAL with
 * first_slice_segment_in_pic_flag == 1 once the current AU already has a VCL
 * NAL.  Non-VCL NALs seen before the first VCL of the next AU are attached to
 * that next AU; trailing EOS/EOB are consumed and reported in stream info.
 */
CHEVC_API chevc_status chevc_parser_next_au(chevc_parser *parser, chevc_access_unit *out_au);

/*
 * Parameter set lookup by id.  Returns CHEVC_ERR_NOT_FOUND if the id is not
 * stored.  All output structs are filled with struct_size = sizeof(*out).
 */
CHEVC_API chevc_status chevc_parser_get_vps(const chevc_parser *parser, uint32_t vps_id, chevc_vps_info *out_info);
CHEVC_API chevc_status chevc_parser_get_sps(const chevc_parser *parser, uint32_t sps_id, chevc_sps_info *out_info);
CHEVC_API chevc_status chevc_parser_get_pps(const chevc_parser *parser, uint32_t pps_id, chevc_pps_info *out_info);
CHEVC_API chevc_status chevc_parser_get_rps(const chevc_parser *parser, uint32_t sps_id, uint32_t rps_idx,
                                            chevc_rps *out_rps);

/*
 * Resolve the short-term RPS of a picture from the SPS list (or the explicit
 * slice RPS in slice->explicit_rps) and its used_by_curr_pic picture set.
 * IDR slices resolve to an empty RPS.  Long-term reference pictures are not
 * resolved in phase 1.
 */
CHEVC_API chevc_status chevc_parser_resolve_rps(const chevc_parser *parser, uint32_t sps_id,
                                                const chevc_slice_info *slice, chevc_rps *out_rps);

/*
 * HOST-3 immutable per-AU parameter snapshot (additive function; does not
 * change any existing struct layout or signature).
 * Return the active SPS, active PPS and derived short-term RPS captured when
 * the first slice of the AU most recently returned by chevc_parser_next_au()
 * was parsed.  Re-resolving through the mutable parameter-set slots after a
 * same-id SPS/PPS overwrite can bind an earlier AU to the newer stream's
 * parameters; this snapshot prevents that (continuous stream concatenation
 * without EOS/finish/recover).  Any output pointer may be NULL.
 * Returns CHEVC_ERR_NOT_FOUND if no AU has been returned yet or the AU has no
 * snapshot.
 */
CHEVC_API chevc_status chevc_parser_get_au_params(const chevc_parser *parser,
                                                  chevc_sps_info *out_sps,
                                                  chevc_pps_info *out_pps,
                                                  chevc_rps *out_rps);

/*
 * ADDITIVE PHASE-2 EXTENSION (backward compatible: new type + new function,
 * no existing struct layout or signature changed).
 * Extended slice segment header semantics parsed per H.265 7.3.6.1:
 * SAO, deblocking filter override, reference list counts, weighted
 * prediction, entry points, collocated MVP and long-term reference counts.
 */
typedef struct chevc_slice_header_ext {
    uint32_t struct_size;
    uint8_t  slice_temporal_mvp_enabled_flag;
    uint8_t  slice_sao_luma_flag;
    uint8_t  slice_sao_chroma_flag;
    uint8_t  num_ref_idx_active_override_flag;
    uint8_t  num_ref_idx_l0_active_minus1;
    uint8_t  num_ref_idx_l1_active_minus1;
    uint8_t  mvd_l1_zero_flag;
    uint8_t  cabac_init_flag;
    uint8_t  collocated_from_l0_flag;
    uint8_t  deblocking_filter_override_flag;
    uint8_t  slice_deblocking_filter_disabled_flag;
    uint8_t  slice_loop_filter_across_slices_enabled_flag;
    uint8_t  pic_output_flag;
    uint8_t  colour_plane_id;
    uint8_t  long_term_ref_present;
    uint8_t  reserved0;
    int16_t  slice_qp_delta;
    int16_t  slice_cb_qp_offset;
    int16_t  slice_cr_qp_offset;
    int16_t  slice_beta_offset_div2;
    int16_t  slice_tc_offset_div2;
    int16_t  luma_log2_weight_denom;
    int16_t  delta_chroma_log2_weight_denom;
    uint32_t collocated_ref_idx;
    uint32_t five_minus_max_num_merge_cand;
    uint32_t num_entry_point_offsets;
    uint32_t num_long_term_sps;
    uint32_t num_long_term_pics;
    uint32_t slice_header_bytes;   /* RBSP bytes consumed after the NAL header up to byte_alignment */
    uint32_t reserved[3];
} chevc_slice_header_ext;

/*
 * Fetch extended header fields for slice_index of the AU most recently
 * returned by chevc_parser_next_au() on this parser.  The data is owned by
 * the parser and remains valid until the next parser_next_au / parser_finish /
 * parser_reset / parser_destroy call (same lifetime as the AU descriptor).
 */
CHEVC_API chevc_status chevc_parser_get_slice_ext(const chevc_parser *parser, uint32_t slice_index,
                                                  chevc_slice_header_ext *out_ext);

/* Reset parser state (buffered bytes, parameter sets, counters, last_error). */
CHEVC_API chevc_status chevc_parser_reset(chevc_parser *parser);

/* Fill *out_info (struct_size set by callee) with current counters/summary. */
CHEVC_API chevc_status chevc_parser_get_stream_info(const chevc_parser *parser, chevc_stream_info *out_info);

/* ------------------------------------------------------------------------- */
/* 8. DPB / RPS state machine (host-owned, backend-agnostic)                 */
/* ------------------------------------------------------------------------- */

typedef struct chevc_dpb chevc_dpb;

typedef struct chevc_dpb_config {
    uint32_t struct_size;
    uint32_t max_dpb_pictures;       /* 0 => CHEVC_MAX_DPB_PICTURES (16) */
    uint32_t max_surfaces;           /* 0 => CHEVC_MAX_SURFACES (22) */
    uint32_t max_num_reorder_pics;   /* from active SPS (sps_max_num_reorder_pics), 0 = none */
    uint32_t flags;                  /* must be 0 */
} chevc_dpb_config;

typedef struct chevc_dpb_picture_req {
    uint32_t struct_size;
    uint32_t surface_id;             /* surface reserved for this picture (non-zero) */
    uint32_t task_id;
    int32_t  poc;
    uint8_t  nal_unit_type;
    uint8_t  is_idr;
    uint8_t  is_irap;
    uint8_t  is_bla;
    uint8_t  is_cra;
    uint8_t  no_output_of_prior_pics_flag;
    uint8_t  is_reference;           /* 1 if picture may be kept as short-term reference */
    uint8_t  needed_for_output;      /* 1 if the picture should be emitted (subject to output_flag) */
    uint8_t  output_flag;            /* slice/PPS output flag (1 when not present) */
    uint8_t  reserved[3];
} chevc_dpb_picture_req;

typedef struct chevc_dpb_slot_info {
    uint32_t slot_index;
    uint32_t surface_id;
    uint32_t task_id;
    int32_t  poc;
    uint32_t nal_unit_type;
    uint8_t  in_use;
    uint8_t  decoded;                /* mark_decoded received */
    uint8_t  is_reference;
    uint8_t  needed_for_output;
    uint8_t  output_done;
    uint8_t  output_skipped;
    uint8_t  is_idr;
    uint8_t  is_irap;
    uint32_t epoch;
    uint32_t reserved;
} chevc_dpb_slot_info;

typedef struct chevc_dpb_state {
    uint32_t struct_size;
    uint32_t capacity_slots;
    uint32_t max_dpb_pictures;
    uint32_t max_num_reorder_pics;
    uint32_t num_in_use;
    uint32_t num_references;
    uint32_t num_needed_for_output;
    uint32_t has_last_output_poc;
    int32_t  last_output_poc;
    uint32_t epoch;
    chevc_dpb_slot_info slots[CHEVC_MAX_SURFACES];
} chevc_dpb_state;

#define CHEVC_DPB_OUTPUT_FLAG_EOS_FLUSH (UINT32_C(1) << 0) /* emitted during end-of-stream flush */

typedef struct chevc_dpb_output {
    uint32_t struct_size;
    uint32_t slot_index;
    uint32_t surface_id;
    uint32_t task_id;
    int32_t  poc;
    uint32_t flags;                  /* CHEVC_DPB_OUTPUT_FLAG_* */
} chevc_dpb_output;

CHEVC_API chevc_status chevc_dpb_create(const chevc_dpb_config *config, chevc_dpb **out_dpb);
CHEVC_API void chevc_dpb_destroy(chevc_dpb *dpb);

/*
 * Clear all slots, increment epoch.  Used for IDR/reset/recovery.  A picture
 * returned by chevc_dpb_next_output stays owned by the caller until
 * chevc_dpb_release_output.
 */
CHEVC_API chevc_status chevc_dpb_reset(chevc_dpb *dpb);

/*
 * Reserve a DPB slot for a picture in decode order and return its slot index.
 *   - IDR or BLA: reference marking of all older pictures is cleared.
 *   - no_output_of_prior_pics_flag == 1: older pictures still awaiting output
 *     are marked output_skipped and will not be emitted.
 *   - Otherwise older pictures are untouched; RPS marking is applied later
 *     via chevc_dpb_apply_rps once the picture is decoded.
 *   - limit: total in-use DPB slots (decoded references + pictures awaiting
 *     output) never exceeds max_dpb_pictures (default 16); max_surfaces
 *     (default 22) is the host surface-pool bound shared with in-flight and
 *     consumer-held frames.  Returns CHEVC_ERR_LIMIT_EXCEEDED when full
 *     (caller must bump outputs first).
 */
CHEVC_API chevc_status chevc_dpb_begin_picture(chevc_dpb *dpb, const chevc_dpb_picture_req *request,
                                               uint32_t *out_slot_index);

/* Mark a reserved slot as decoded (completion received). */
CHEVC_API chevc_status chevc_dpb_mark_decoded(chevc_dpb *dpb, uint32_t slot_index);

/*
 * Apply H.265 RPS-based reference picture marking relative to current_poc:
 *   - Every RPS entry (negative/positive, used_by_curr_pic 0 or 1) names a
 *     short-term reference picture that is kept as reference in the DPB.
 *     used_by_curr_pic == 0 entries are "follow" reference pictures: not
 *     used by the current picture, but still needed by later pictures in
 *     decoding order.
 *   - used_by_curr_pic == 1: the referenced picture (poc == current_poc +
 *     delta_poc) must be present and decoded in the DPB, else
 *     CHEVC_ERR_STATE (missing reference; fail-closed).
 *   - used_by_curr_pic == 0: an absent picture is tolerated (no error).
 *   - Any other decoded reference picture (poc != current_poc) that is not
 *     listed in the RPS is marked unused for reference and released when it
 *     is no longer needed for output.
 *   - current picture keeps is_reference from begin_picture(); undecoded
 *     reservations are not cleared.
 * The session invokes this before reserving the current picture's DPB slot
 * so stale references are released before the capacity check; standalone
 * callers may also call it after begin_picture()/mark_decoded().
 * Long-term reference marking is not modeled in phase 1.
 */
CHEVC_API chevc_status chevc_dpb_apply_rps(chevc_dpb *dpb, int32_t current_poc, const chevc_rps *rps);

/*
 * Return the next picture to emit in display (increasing POC) order.
 *   flush == 0: bumping per H.265 C.5.2.3 constraints (decode order, decoded
 *               status, DPB occupancy and max_num_reorder_pics).
 *   flush != 0: force emission of every remaining decoded needed-for-output
 *               picture in increasing POC order (end-of-stream / recovery).
 * Returns CHEVC_OK with *out_output filled, CHEVC_AGAIN if none may be output
 * now, CHEVC_END_OF_STREAM if flush != 0 and no output remains.
 */
CHEVC_API chevc_status chevc_dpb_next_output(chevc_dpb *dpb, uint32_t flush, chevc_dpb_output *out_output);

/*
 * Mark a previously returned output as consumed.  If the picture is not a
 * reference and has no pending output duty, its slot is freed and becomes
 * available to chevc_dpb_begin_picture again.  Returns CHEVC_ERR_NOT_FOUND
 * for an unknown slot.
 */
CHEVC_API chevc_status chevc_dpb_release_output(chevc_dpb *dpb, uint32_t slot_index);

CHEVC_API chevc_status chevc_dpb_get_state(const chevc_dpb *dpb, chevc_dpb_state *out_state);

/* ------------------------------------------------------------------------- */
/* 9. Trace events (shared by host and backend)                              */
/* ------------------------------------------------------------------------- */

/* Trace event kinds (stored as uint32_t). */
#define CHEVC_TRACE_KIND_NONE            0u
#define CHEVC_TRACE_KIND_HOST_STATE      1u  /* session state transition */
#define CHEVC_TRACE_KIND_HOST_AU         2u  /* AU produced / limit check */
#define CHEVC_TRACE_KIND_HOST_DPB        3u  /* DPB slot / output event */
#define CHEVC_TRACE_KIND_HOST_TASK       4u  /* task enqueue/dispatch/complete/cancel/timeout */
#define CHEVC_TRACE_KIND_HOST_FRAME      5u  /* frame delivered / released */
#define CHEVC_TRACE_KIND_HOST_ERROR      6u
#define CHEVC_TRACE_KIND_BACKEND_CALL    7u  /* host -> backend vtable call */
#define CHEVC_TRACE_KIND_BACKEND_EVENT   8u  /* backend-originated event */
#define CHEVC_TRACE_KIND_PROTOCOL_CMD    9u  /* D5500/DEVA command (CONFIRMED wire form), see cmd codes */
#define CHEVC_TRACE_KIND_PROTOCOL_FW_MSG 10u /* D5500/DEVA firmware->host message class */
#define CHEVC_TRACE_KIND_FIRMWARE        11u /* firmware metadata / load attempt */

/*
 * Trace command codes (uint32_t).  0x0001..0x00FF are host-side events.
 * 0x0100..0x01FF are D5500/DEVA protocol events; the evidence grade of each
 * code is returned by chevc_trace_cmd_evidence(): [CONFIRMED] codes describe
 * locally verified wire/classification facts; codes tagged [UNCONFIRMED] are
 * reserved for fields whose firmware semantics are NOT verified (for example
 * the f10/f14/f18/f1c/f30/f34/f80 payload fields and HEVC bitfield packing).
 * Backend-private codes must be >= 0x1000 and carry their own evidence grade.
 */
#define CHEVC_TRACE_CMD_NONE                  0u
#define CHEVC_TRACE_CMD_HOST_FEED             1u
#define CHEVC_TRACE_CMD_HOST_AU_EMIT          2u
#define CHEVC_TRACE_CMD_HOST_ENQUEUE          3u
#define CHEVC_TRACE_CMD_HOST_DISPATCH         4u
#define CHEVC_TRACE_CMD_HOST_COMPLETION       5u
#define CHEVC_TRACE_CMD_HOST_FRAME_OUT        6u
#define CHEVC_TRACE_CMD_HOST_FRAME_RELEASE    7u
#define CHEVC_TRACE_CMD_HOST_CANCEL           8u
#define CHEVC_TRACE_CMD_HOST_TIMEOUT          9u
#define CHEVC_TRACE_CMD_HOST_RESET            10u
#define CHEVC_TRACE_CMD_HOST_RECOVER          11u
#define CHEVC_TRACE_CMD_HOST_ERROR            12u

/* D5500/DEVA protocol trace commands */
#define CHEVC_TRACE_CMD_FW_INIT_MSG           0x100u /* [CONFIRMED] 5-word 0x80 init message 0x00008005.. */
#define CHEVC_TRACE_CMD_FW_READY_POLL         0x101u /* [CONFIRMED] poll reg 0x2014 == 0xA5A5A5A5 */
#define CHEVC_TRACE_CMD_FIFO_PUSH             0x102u /* [CONFIRMED] Host->MTX ring push, free=(rd-wr-1) mod len, doorbell 0x88=1 */
#define CHEVC_TRACE_CMD_CONTAINER_HDR         0x103u /* [CONFIRMED] 0x80000007 / 0xABCDEFAB / type@+0x58 in {3,4} */
#define CHEVC_TRACE_CMD_SLICE_SUBCMD          0x104u /* [CONFIRMED] outer {0x80000007, 0x78, 0xABCDEFAB}; body [UNCONFIRMED] */
#define CHEVC_TRACE_CMD_DECODE_MSG            0x105u /* [CONFIRMED] 6/7-word 0x81/0x87/0x88 wire message */
#define CHEVC_TRACE_CMD_FW_COMPLETION         0x106u /* [CONFIRMED] 0xC0 completion classification */
#define CHEVC_TRACE_CMD_FW_CONTIGUITY         0x107u /* [CONFIRMED] 0xC6 contiguity warning */
#define CHEVC_TRACE_CMD_FW_PANIC              0x108u /* [CONFIRMED] 0xC7 panic classification; payload fields [UNCONFIRMED] */
#define CHEVC_TRACE_CMD_FW_ERROR_ID           0x109u /* [CONFIRMED] 0xD1-D4 / 0xE1-E4 recognized via mask 0x78007800 */
#define CHEVC_TRACE_CMD_FW_UNKNOWN_ID         0x10Au /* [CONFIRMED] unknown fw id -> result code 0x10 (incl. 0xE0) */
#define CHEVC_TRACE_CMD_FW_CMD_EXEC           0x10Bu /* [UNCONFIRMED] firmware execution semantics of 0x80/0x81/0x87/0x88 */
#define CHEVC_TRACE_CMD_REG_WRITE             0x10Cu /* [CONFIRMED offset subset] VLR/MMIO offsets; value semantics [UNCONFIRMED] */
#define CHEVC_TRACE_CMD_CMD_PAYLOAD_FIELD     0x10Du /* [UNCONFIRMED] f10/f14/f18/f1c/f30/f34/f80 firmware meaning */
#define CHEVC_TRACE_CMD_DPB_MARK              0x10Eu /* [INFERRED] spec-based DPB marking/output model */

typedef struct chevc_trace_event {
    uint32_t struct_size;
    uint32_t kind;             /* chevc_trace_kind value */
    uint32_t cmd_code;         /* CHEVC_TRACE_CMD_* or backend code >= 0x1000 */
    uint32_t task_id;
    uint32_t fence_id;
    int32_t  status;           /* chevc_status value, 0 if not applicable */
    uint32_t evidence;         /* chevc_evidence value for the interpretation of this event */
    uint64_t sequence;
    uint64_t timestamp_ms;     /* logical/caller time when available, else 0 */
    int64_t  value0;           /* cmd-specific (e.g. reg offset, completion flags, slot index) */
    int64_t  value1;           /* cmd-specific (e.g. reg value, result code, poc) */
    uint32_t detail_size;
    uint32_t reserved;
    const uint8_t *detail;     /* borrowed bytes, valid only during the callback */
} chevc_trace_event;

/*
 * Trace callback.  Invoked synchronously on the thread that called into the
 * library.  The callback MUST NOT call back into any cinehevc function and
 * must not retain event->detail.
 */
typedef void (*chevc_trace_hook_fn)(void *user_data, const chevc_trace_event *event);

/* Evidence grade associated with a trace command code (see list above). */
CHEVC_API chevc_evidence chevc_trace_cmd_evidence(uint32_t cmd_code);

/* ------------------------------------------------------------------------- */
/* 10. Session: input -> host task queue -> backend -> DPB -> output frames  */
/* ------------------------------------------------------------------------- */

typedef struct chevc_session chevc_session;
typedef struct chevc_backend chevc_backend; /* defined in cinehevc_backend.h */
struct chevc_firmware_request;             /* defined in cinehevc_backend.h */
struct chevc_firmware_info;                /* defined in cinehevc_backend.h */

/* Session states (stored as uint32_t in structs). */
typedef enum chevc_session_state {
    CHEVC_SESSION_READY    = 0, /* created and initialized; accepts PS/hvcc/feed */
    CHEVC_SESSION_RUNNING  = 1, /* AUs parsed and tasks pending/in-flight */
    CHEVC_SESSION_DRAINING = 2, /* finish_input called; flushing tasks and DPB outputs */
    CHEVC_SESSION_ERROR    = 3, /* fatal error; chevc_session_recover() required */
    CHEVC_SESSION_CLOSED   = 4  /* destroyed; terminal */
} chevc_session_state;

/* Session flags. */
#define CHEVC_HOST_FLAG_STRICT_LIMITS  (UINT32_C(1) << 0) /* limit violations fail with CHEVC_ERR_LIMIT_EXCEEDED */
#define CHEVC_HOST_FLAG_ENABLE_TRACE   (UINT32_C(1) << 1) /* emit host trace events via config.trace_hook */
#define CHEVC_HOST_FLAG_SOFTWARE_FALLBACK (UINT32_C(1) << 2) /* reserved; no software decoder in phase 1 */

/* Defaults used when the corresponding config field is 0. */
#define CHEVC_DEFAULT_MAX_INFLIGHT_TASKS 2u
#define CHEVC_DEFAULT_MAX_QUEUED_TASKS   8u
#define CHEVC_DEFAULT_MAX_OUTPUT_FRAMES  8u

/* Internal session error stage (stored in chevc_error_event.stage). */
#define CHEVC_STAGE_NONE      0u
#define CHEVC_STAGE_CONFIG    1u
#define CHEVC_STAGE_BITSTREAM 2u
#define CHEVC_STAGE_DPB       3u
#define CHEVC_STAGE_QUEUE     4u
#define CHEVC_STAGE_BACKEND   5u
#define CHEVC_STAGE_FIRMWARE  6u
#define CHEVC_STAGE_OUTPUT    7u
#define CHEVC_STAGE_RECOVERY  8u

typedef struct chevc_error_event {
    uint32_t struct_size;
    int32_t  status;           /* chevc_status */
    uint32_t stage;            /* CHEVC_STAGE_* */
    uint32_t task_id;          /* 0 if not task related */
    uint32_t fence_id;
    int64_t  poc;              /* INT64_MIN if not picture related */
    uint64_t timestamp_ms;
    uint32_t detail_code;      /* backend/parser specific */
    uint32_t reserved;
    char     message[96];      /* NUL-terminated, UTF-8/ASCII diagnostic */
} chevc_error_event;

typedef struct chevc_host_config {
    uint32_t struct_size;
    uint32_t abi_version;             /* set to CHEVC_ABI_VERSION */
    /*
     * Backend instance (required).  Ownership: the backend object is created
     * by the caller (factory) and destroyed by the caller via ops->destroy()
     * after chevc_session_destroy(); the host calls get_capabilities() and
     * init() at session creation and clears the trace hook at session
     * destroy.  The host never destroys the backend.
     */
    const chevc_backend *backend;
    uint32_t flags;                   /* CHEVC_HOST_FLAG_* */
    uint32_t input_format;            /* chevc_nal_format; 0 = Annex B */
    /*
     * Bitmask of chevc_frame_origin values this session accepts (required,
     * non-zero).  Recommended non-hardware default:
     * CHEVC_ORIGIN_MASK_NON_HARDWARE.  To require real hardware set exactly
     * CHEVC_ORIGIN_MASK_D5500_HARDWARE (session creation returns
     * CHEVC_ERR_HW_UNAVAILABLE if the attached backend is not a real
     * D5500 hardware backend).
     */
    uint64_t allowed_origins_mask;
    /* Capability bits the backend must advertise (CHEVC_CAP_*); missing
     * hardware capabilities yield CHEVC_ERR_HW_UNAVAILABLE, others
     * CHEVC_ERR_UNSUPPORTED. */
    uint64_t required_caps;
    uint32_t max_inflight_tasks;      /* 0 => CHEVC_DEFAULT_MAX_INFLIGHT_TASKS (2) */
    uint32_t max_queued_tasks;        /* host pending queue bound; 0 => CHEVC_DEFAULT_MAX_QUEUED_TASKS (8) */
    uint32_t max_output_frames;       /* output frame queue bound; 0 => CHEVC_DEFAULT_MAX_OUTPUT_FRAMES (8) */
    uint32_t task_timeout_ms;         /* 0 = no timeout; logical ms measured with caller-supplied now_ms */
    chevc_limits limits;              /* struct_size == 0 => chevc_limits_default() */
    chevc_trace_hook_fn trace_hook;   /* optional; used when CHEVC_HOST_FLAG_ENABLE_TRACE is set */
    void *trace_user;
    const char *label;                /* optional session label, borrowed; used in traces only */
} chevc_host_config;

/* Output frame flags (chevc_frame.flags). */
#define CHEVC_FRAME_FLAG_KEYFRAME        (UINT32_C(1) << 0) /* IDR or IRAP */
#define CHEVC_FRAME_FLAG_IDR             (UINT32_C(1) << 1)
#define CHEVC_FRAME_FLAG_REFERENCE       (UINT32_C(1) << 2) /* kept as reference in DPB */
#define CHEVC_FRAME_FLAG_SYNTHETIC       (UINT32_C(1) << 3) /* mock placeholder content, NOT decoded pixels */
#define CHEVC_FRAME_FLAG_OUTPUT_SKIPPED  (UINT32_C(1) << 4) /* reserved: never delivered; reported via stats */
#define CHEVC_FRAME_FLAG_DEGRADED        (UINT32_C(1) << 5) /* completion carried non-fatal flags */
#define CHEVC_FRAME_FLAG_AFTER_RECOVERY  (UINT32_C(1) << 6) /* first outputs of a new epoch */
#define CHEVC_FRAME_FLAG_EOS_FLUSH       (UINT32_C(1) << 7) /* emitted by end-of-stream DPB flush */

/*
 * Host output frame, valid in display (POC) order via
 * chevc_session_next_frame().  MEMORY: the struct is a snapshot owned by the
 * caller; the underlying backend surface stays allocated and plane[] pointers
 * stay valid until chevc_session_release_frame(session, frame_id).
 */
typedef struct chevc_frame {
    uint32_t struct_size;
    uint32_t frame_id;             /* host-assigned, unique within session, != 0 */
    uint32_t task_id;
    uint32_t surface_id;           /* backend surface id */
    uint64_t sequence;
    int32_t  poc;
    uint32_t width;                /* visible/display luma width (conformance-cropped, e.g. 1920) */
    uint32_t height;               /* visible/display luma height (conformance-cropped, e.g. 1080) */
    uint32_t stride[3];
    uint32_t plane_size[3];
    const uint8_t *plane[3];       /* NULL when the surface is not CPU-mappable */
    uint32_t format;               /* chevc_pixel_format value */
    uint32_t origin;               /* chevc_frame_origin value (never UNKNOWN on delivery) */
    uint64_t origin_caps;          /* backend cap flags observed for this frame */
    uint32_t flags;                /* CHEVC_FRAME_FLAG_* */
    uint32_t epoch;
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  chroma_format_idc;
    uint8_t  is_placeholder;       /* 1 => pixels are synthetic/mock, not a decoded reference */
    uint32_t reserved;
    void *backend_handle;          /* opaque; callers must not dereference */
    /*
     * HOST-2 geometry metadata (additive, appended; keeps all pre-existing
     * field offsets unchanged).  width/height above are the visible/display
     * luma dimensions (conformance window removed).  The fields below carry
     * the active SPS coded pre-crop dimensions and crop parameters so
     * callers can distinguish coded (e.g. 1920x1088) from visible/display
     * (e.g. 1920x1080) sizes.
     */
    uint32_t pic_width_in_luma_samples;
    uint32_t pic_height_in_luma_samples;
    uint32_t conf_win_left_offset;
    uint32_t conf_win_right_offset;
    uint32_t conf_win_top_offset;
    uint32_t conf_win_bottom_offset;
    uint8_t  conformance_window_flag;
    uint8_t  sub_width_c;
    uint8_t  sub_height_c;
    uint8_t  reserved2;
} chevc_frame;

/*
 * Pixel format hints for surfaces/frames (stored as uint32_t).
 * Naming follows A1 row 28 / external-public D5500 documentation [EXTERNAL]:
 * NV12 / P010 / NV24 and their memory layout are NOT locally verified [U] in
 * P1.1-P1.3; the mock backend uses CHEVC_PIXFMT_PLACEHOLDER only.
 */
typedef enum chevc_pixel_format {
    CHEVC_PIXFMT_UNKNOWN     = 0,
    CHEVC_PIXFMT_NV12        = 1, /* 8-bit 4:2:0 semi-planar [EXTERNAL] */
    CHEVC_PIXFMT_P010        = 2, /* 10-bit 4:2:0 semi-planar [EXTERNAL] */
    CHEVC_PIXFMT_NV24        = 3, /* 8-bit 4:4:4 semi-planar [EXTERNAL] */
    CHEVC_PIXFMT_PLACEHOLDER = 4  /* synthetic/mock placeholder, no pixel semantics */
} chevc_pixel_format;

/* Pump/wait result summary. */
typedef struct chevc_pump_result {
    uint32_t struct_size;
    uint32_t tasks_dispatched;     /* pending -> submitted in this call */
    uint32_t completions_processed;/* completions consumed from backend */
    uint32_t frames_decoded;       /* completions that marked a DPB picture decoded */
    uint32_t frames_output_ready;  /* pictures bumped to the output queue */
    uint32_t tasks_timed_out;      /* tasks whose logical deadline elapsed (calls became recoverable errors) */
    uint32_t tasks_failed;         /* tasks failed by backend/completion status */
    uint32_t tasks_cancelled;      /* tasks cancelled because of cascade/error */
    uint32_t queue_depth;          /* pending tasks after this call */
    uint32_t inflight;             /* submitted, incomplete after this call */
    uint32_t output_pending;       /* frames ready for next_frame, not yet retrieved */
    uint32_t drain_complete;       /* 1 when DRAINING finished (all tasks/DPB outputs done) */
    int32_t  last_status;          /* chevc_status of first fatal condition in this call, else 0 */
} chevc_pump_result;

typedef struct chevc_session_stats {
    uint32_t struct_size;
    uint32_t epoch;
    uint32_t state;                /* chevc_session_state */
    uint32_t pending_queue_depth;
    uint32_t inflight;
    uint32_t dpb_num_in_use;
    uint32_t frames_in_use;        /* surfaces owned by session/DPB/queues */
    uint32_t frames_held;          /* delivered frames not yet released by consumer */
    uint32_t output_pending;       /* output queue depth */
    uint32_t reserved0;
    uint64_t bytes_fed;
    uint64_t access_units_parsed;
    uint64_t tasks_enqueued;
    uint64_t tasks_submitted;
    uint64_t tasks_completed;
    uint64_t tasks_failed;
    uint64_t tasks_timed_out;
    uint64_t tasks_cancelled;
    uint64_t frames_decoded;
    uint64_t frames_output;
    uint64_t frames_released;
    uint64_t reorder_bumps;        /* DPB outputs emitted out of decode completion order */
} chevc_session_stats;

/* Feed flags. */
#define CHEVC_FEED_FLAG_END_OF_STREAM (UINT32_C(1) << 0) /* final bytes of input; same as finish_input() after feed */

/*
 * Create a session.  Steps (fail-closed, all checked):
 *   1. validate config, backend handle, ops table (struct_size/abi_version/name)
 *   2. backend->ops->get_capabilities()
 *   3. validate capability/origin consistency (section 3) -> ORIGIN_VIOLATION
 *   4. allowed_origins_mask & origin bit == 0:
 *        mask == D5500_HARDWARE only -> CHEVC_ERR_HW_UNAVAILABLE
 *        otherwise                    -> CHEVC_ERR_ORIGIN_VIOLATION
 *   5. required_caps subset check: hardware caps missing -> HW_UNAVAILABLE,
 *      other caps missing -> UNSUPPORTED
 *   6. backend->ops->init() with origin mask + trace hook
 *   7. create parser/DPB/task queue; state = READY
 * No hardware is touched by the host itself.
 */
CHEVC_API chevc_status chevc_session_create(const chevc_host_config *config, chevc_session **out_session);

/*
 * Destroy a session.  Pending and in-flight tasks are cancelled (best-effort
 * backend cancel/reset), all surfaces/buffers owned by the session are freed
 * via the backend, and the backend trace hook is cleared.  Consumer-held
 * frames must have been released; unreleased frames are freed with a trace
 * warning (their plane pointers become invalid).  The backend instance itself
 * is NOT destroyed.  State becomes CLOSED.
 */
CHEVC_API void chevc_session_destroy(chevc_session *session);

/*
 * Forward a firmware load request to the backend.  The firmware image is
 * NEVER bundled in this project: request->path names a caller-provided local
 * file, metadata expectations (size / sha256 / fw_id / min_mtx_mem) are
 * optional.  Valid in READY only.
 *   - backend missing CHEVC_CAP_FIRMWARE_LOAD or CHEVC_CAP_HW_DECODE or
 *     ops->load_firmware == NULL  -> CHEVC_ERR_HW_UNAVAILABLE (mock always)
 *   - verification failure          -> CHEVC_ERR_FIRMWARE
 *   - success                       -> out_info filled (simulated == 0 only for
 *                                      a real backend; mock never succeeds)
 */
CHEVC_API chevc_status chevc_session_load_firmware(chevc_session *session,
                                                   const struct chevc_firmware_request *request,
                                                   struct chevc_firmware_info *out_info);

/* Import hvcC into the session parser (READY only; see chevc_parser_import_hvcc). */
CHEVC_API chevc_status chevc_session_import_hvcc(chevc_session *session, const uint8_t *data, size_t size,
                                                 chevc_hvcc_info *out_info);

/*
 * Feed input bytes.  The host parses NALs, parameter sets and AUs, resolves
 * POC/RPS and enqueues one host task per AU with a VCL NAL into the pending
 * task queue (bounded by max_queued_tasks).
 *   - CHEVC_OK with *consumed <= size.  *consumed < size is normal
 *     backpressure (pending queue full or one AU awaiting dispatch); caller
 *     pumps and feeds the remaining bytes again.  *consumed == 0 with size > 0
 *     is possible and means "pump first".
 *   - CHEVC_ERR_INVALID_BITSTREAM / CHEVC_ERR_LIMIT_EXCEEDED (with
 *     STRICT_LIMITS): fatal; state -> ERROR, error recorded.
 *   - CHEVC_FEED_FLAG_END_OF_STREAM: when the whole buffer has been consumed
 *     (consumed == size) this also performs chevc_session_finish_input().  If
 *     backpressure returns consumed < size, call again with the remaining
 *     bytes and the flag again; the EOS transition happens only once all
 *     bytes were consumed.
 *   - data may be NULL only when size == 0.
 */
CHEVC_API chevc_status chevc_session_feed(chevc_session *session, const uint8_t *data, size_t size,
                                          size_t *consumed, uint32_t flags);

/* Signal end of input: close the last AU, state READY/RUNNING -> DRAINING. */
CHEVC_API chevc_status chevc_session_finish_input(chevc_session *session);

/*
 * Single-threaded event-loop step, non-blocking:
 *   1. enforce logical deadlines: for each submitted task with
 *      submitted_at_ms + task_timeout_ms <= now_ms (task_timeout_ms > 0):
 *      poll completion once; if none, backend->cancel_task(); task -> timed
 *      out; first timeout is fatal (state -> ERROR, returns CHEVC_ERR_TIMEOUT).
 *   2. dispatch pending tasks in order while inflight < max_inflight_tasks:
 *      allocate input buffer + surface via backend, build chevc_task_desc
 *      (with chevc_cmd_trace_hints), call backend->submit_task().  A
 *      HW_UNAVAILABLE result is fatal (state -> ERROR, return it).
 *   3. poll completions (backend->poll_completion) until CHEVC_AGAIN:
 *      validate origin/capability, update DPB (mark_decoded; RPS marking was
 *      applied at dispatch before the DPB slot reservation),
 *      bump output order, enqueue ready output frames, free DPB slots no
 *      longer referenced and already consumed.  A backend error/origin
 *      violation is fatal (state -> ERROR).
 *   4. if state == DRAINING and queue empty and inflight == 0 and output
 *      queue empty: flush DPB outputs (all remaining decoded pictures in POC
 *      order); when done, state -> READY, drain_complete = 1.
 * now_ms is the caller's monotonic logical clock in milliseconds (0 disables
 * deadline evaluation).  Returns CHEVC_OK when no fatal condition occurred in
 * this call, otherwise the first fatal chevc_status (session -> ERROR).
 * out_result may be NULL.
 */
CHEVC_API chevc_status chevc_session_pump(chevc_session *session, uint64_t now_ms, chevc_pump_result *out_result);

/*
 * Blocking variant of pump: if no completion is immediately available after
 * a pump step, calls backend->wait_completion(timeout_ms) once (timeout_ms == 0
 * behaves like pump), then processes the completion like pump.  now_ms is
 * evaluated after the wait as well, so a caller can advance its logical clock
 * by timeout_ms before calling.  Same return semantics as pump.
 */
CHEVC_API chevc_status chevc_session_wait(chevc_session *session, uint32_t timeout_ms, uint64_t now_ms,
                                          chevc_pump_result *out_result);

/*
 * Retrieve the next decoded output frame in display (POC) order.
 *   CHEVC_OK             -> out_frame filled (struct_size = sizeof); caller
 *                           owns the frame until release_frame(frame_id)
 *   CHEVC_AGAIN          -> no frame ready right now
 *   CHEVC_END_OF_STREAM  -> finish_input() was reached, pump() reported
 *                           drain_complete, and no frame remains
 * For MOCK origin frames: flags has CHEVC_FRAME_FLAG_SYNTHETIC and
 * is_placeholder == 1.  For D5500_HARDWARE origin frames the backend must
 * have advertised CHEVC_CAP_HW_DECODE and completion.origin must match.
 */
CHEVC_API chevc_status chevc_session_next_frame(chevc_session *session, chevc_frame *out_frame);

/* Release a frame previously returned by next_frame; frees/recycles the surface. */
CHEVC_API chevc_status chevc_session_release_frame(chevc_session *session, uint32_t frame_id);

/*
 * Cancel a task.
 *   - Unknown/already terminal task_id -> CHEVC_ERR_NOT_FOUND.
 *   - Pending task: it and every later pending task are cancelled tail-first
 *     (decode order suffix); state is unchanged; DPB stays valid.
 *   - Submitted (in-flight) task: backend->cancel_task() is called, the task
 *     and all later pending tasks are cancelled, and the session enters ERROR
 *     because backend/hardware state is undefined -> recover() required.
 *   - If backend cancel returns HW_UNAVAILABLE the session also enters ERROR.
 */
CHEVC_API chevc_status chevc_session_cancel_task(chevc_session *session, uint32_t task_id);

/* Cancel all pending and in-flight tasks: in-flight -> ERROR (recover required). */
CHEVC_API chevc_status chevc_session_cancel_all(chevc_session *session);

/*
 * Session recovery (valid in READY/RUNNING/DRAINING/ERROR; INVALID in CLOSED):
 *   1. refuses with CHEVC_ERR_STATE while consumer-held frames > 0
 *      (release them first; no forced invalidation in phase 1)
 *   2. cancels outstanding tasks and calls backend->reset()
 *   3. frees all session-owned surfaces/buffers via backend
 *   4. resets parser (buffered bytes, parameter sets) and DPB (epoch++)
 *   5. clears pending error, state -> READY, epoch++
 * Firmware, if loaded, is kept (backend decides whether reset preserved it;
 * if backend reset reports HW_UNAVAILABLE -> state ERROR).
 */
CHEVC_API chevc_status chevc_session_recover(chevc_session *session);

CHEVC_API chevc_status chevc_session_get_state(const chevc_session *session, chevc_session_state *out_state);
CHEVC_API chevc_status chevc_session_get_stats(const chevc_session *session, chevc_session_stats *out_stats);

/*
 * Copy the most recent error event (structured).  Returns CHEVC_OK if an
 * event is available (it stays available until recover() clears it),
 * CHEVC_AGAIN if none was recorded.
 */
CHEVC_API chevc_status chevc_session_get_last_error(const chevc_session *session, chevc_error_event *out_error);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CINEHEVC_CINEHEVC_H */
