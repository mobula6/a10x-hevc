/* SPDX-License-Identifier: MIT */
/*
 * cinehevc_backend.h -- C11 backend abstraction (vtable) contract for cinehevc.
 *
 * ============================================================================
 * WHAT A BACKEND OWNS (and what it must NOT own)
 * ============================================================================
 *   Backend vtable owns: DMA and device-visible buffers, output/reference
 *   surfaces, firmware metadata/path loading (never a bundled firmware image),
 *   task submission, completion delivery, backend-side cancel/reset, surface
 *   mapping placeholders and backend trace events.
 *
 *   Host (cinehevc.h) owns: bitstream parsing, VPS/SPS/PPS, slice/AU
 *   semantics, RPS/DPB state and output ordering, session state, the host task
 *   queue, output frame lifecycle, error/timeout/cancel/recovery policy.
 *
 *   The Host never touches D5500 hardware.  A backend that has no real
 *   hardware path MUST advertise only MOCK or SOFTWARE_REFERENCE and return
 *   CHEVC_ERR_HW_UNAVAILABLE for hardware-only operations (e.g. firmware load,
 *   or submit_task for a hardware stub).  A backend without CHEVC_CAP_HW_DECODE
 *   MUST NEVER return CHEVC_FRAME_ORIGIN_D5500_HARDWARE.  Simulated output is
 *   never reported as hardware decode.
 *
 * ============================================================================
 * THREADING MODEL (single-threaded event loop preferred)
 * ============================================================================
 *   - The host event loop is single-threaded.  Backend ops are only ever
 *     invoked from the single thread that creates/drives the session; the
 *     backend must not call host code or trace hooks from internal worker
 *     threads concurrently with an op call.
 *   - poll_completion() is non-blocking.  wait_completion() may block up to
 *     timeout_ms (using an internal wait primitive or polling).
 *   - If a backend uses an internal worker/IRQ thread, it must marshal events
 *     into the poll/wait queues and invoke the trace hook only synchronously
 *     on the calling thread or in a way that never re-enters the host.
 *   - No backend op may call back into any cinehevc function.
 *
 * ============================================================================
 * OWNERSHIP SUMMARY
 * ============================================================================
 *   chevc_backend / chevc_backend_ops : owned by backend implementation.  The
 *       ops table must have static lifetime.  Ops table and handle are freed
 *       only by ops->destroy(ctx) (the struct itself is not free()'d by host).
 *   ctx                               : backend-private, released by destroy.
 *   chevc_buffer / chevc_surface      : descriptor storage is caller-provided
 *       (out params).  Underlying memory is backend-owned and released by
 *       free_buffer() / free_frame().  Identifiers (buffer.id, surface_id)
 *       must be non-zero and unique within the backend instance.
 *   chevc_firmware_request.path       : borrowed for the call only; backend
 *       must not retain the pointer or copy firmware into the source tree.
 *   trace hook / user_data            : borrowed callback; cleared by host via
 *       set_trace_hook(ctx, NULL, NULL) before session destroy.
 *   task descriptor (chevc_task_desc) : valid only during submit_task().
 *       Referenced chevc_buffer (input) and chevc_surface (output + refs)
 *       remain valid and immutable until the completion is delivered or
 *       cancel/reset has been issued.
 *
 * ============================================================================
 * LIFECYCLE
 * ============================================================================
 *   backend factory (e.g. chevc_mock_backend_create) -> chevc_backend *
 *      -> host chevc_session_create() calls get_capabilities() + init()
 *      -> alloc_buffer / alloc_frame / submit_task / poll|wait_completion
 *         / cancel_task / reset / load_firmware ...
 *      -> host chevc_session_destroy() clears trace hook, frees own resources
 *      -> caller calls ops->destroy(ctx) AFTER the session is destroyed.
 *   One backend instance backs at most one active session at a time.
 *
 * Evidence labels in comments: [CONFIRMED]/[V], [EXTERNAL]/[EP], [INFERRED]/[I],
 * [HYPOTHESIS]/[H], [UNCONFIRMED]/[U]; see cinehevc.h and
 * docs/hevc-host.md.
 *
 * C11, C++ compatible via extern "C"; fixed-width struct fields only.
 */

#ifndef CINEHEVC_CINEHEVC_BACKEND_H
#define CINEHEVC_CINEHEVC_BACKEND_H

#include "cinehevc.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef CHEVC_API
#define CHEVC_API
#endif

/* ------------------------------------------------------------------------- */
/* 1. Version                                                                */
/* ------------------------------------------------------------------------- */

#define CHEVC_BACKEND_ABI_VERSION 1u

/* ------------------------------------------------------------------------- */
/* 2. Backend capabilities and init parameters                               */
/* ------------------------------------------------------------------------- */

typedef struct chevc_backend_caps {
    uint32_t struct_size;
    uint32_t abi_version;             /* CHEVC_BACKEND_ABI_VERSION */
    uint64_t cap_flags;               /* CHEVC_CAP_* bitmask (cinehevc.h) */
    uint32_t frame_origin;            /* chevc_frame_origin produced by this backend (never UNKNOWN) */
    uint32_t max_pending_tasks;       /* backend queue capacity hint (0 = backend default) */
    uint32_t max_frame_width;         /* 0 = unbounded/unknown */
    uint32_t max_frame_height;
    uint32_t max_dpb_pictures;        /* 0 = unknown; default host model is 16 */
    uint32_t max_surfaces;            /* 0 = unknown; default host model is 22 */
    uint8_t  max_bit_depth_luma;      /* 8 or 10 for D5500-profile; 0 = unknown */
    uint8_t  max_bit_depth_chroma;
    uint8_t  requires_firmware;       /* 1 => host rejects task dispatch until load_firmware succeeds */
    uint8_t  reserved0;
    uint64_t device_id;               /* 0 for mock/software; opaque non-zero id for a real device */
    char     name[32];                /* NUL-terminated ASCII, e.g. "mock", "d5500-hw-stub" */
    char     detail[96];              /* free-form limitations/notes, NUL-terminated */
} chevc_backend_caps;

typedef struct chevc_backend_init_params {
    uint32_t struct_size;
    uint32_t abi_version;             /* CHEVC_BACKEND_ABI_VERSION */
    uint32_t flags;                   /* reserved, must be 0 */
    uint32_t allowed_origins_mask;    /* low 32 bits of the host origin mask (bit per chevc_frame_origin) */
    uint32_t max_pending_tasks;       /* host hint; 0 = backend default */
    uint32_t reserved;
    const char *session_label;        /* optional borrowed debug label */
    chevc_trace_hook_fn trace_hook;   /* optional; borrowed; see set_trace_hook */
    void *trace_user;
} chevc_backend_init_params;

/* ------------------------------------------------------------------------- */
/* 3. Firmware load: metadata + caller-provided path ONLY                    */
/* ------------------------------------------------------------------------- */

/*
 * NO PROPRIETARY FIRMWARE IS BUNDLED IN THIS PROJECT.
 * A firmware request carries only a caller-supplied filesystem path and
 * optional identity expectations.  Backends must read that path locally (no
 * network, no device probing implied by this contract) and must never embed
 * firmware bytes/blob/extraction logic in headers or test data.
 *
 * D5500 40-byte firmware descriptor layout [CONFIRMED from P1.1/P1.3
 * FirmwareDescriptor "<QQIIQII": version_ptr, date_ptr, min_mtx_mem, fw_size,
 * fw_ptr, flags, fw_id]; actual acceptance by DEVA firmware is [UNCONFIRMED]
 * in offline environments.
 */
#define CHEVC_FW_FLAG_REQUIRE_SIZE       (UINT32_C(1) << 0) /* fail if size differs from expected_size_bytes */
#define CHEVC_FW_FLAG_VERIFY_SHA256      (UINT32_C(1) << 1) /* compute sha256 and compare with expected_sha256 */
#define CHEVC_FW_FLAG_REQUIRE_FW_ID      (UINT32_C(1) << 2) /* fail if descriptor fw_id differs */
#define CHEVC_FW_FLAG_REQUIRE_MIN_MTX    (UINT32_C(1) << 3) /* fail if descriptor min_mtx_mem differs */

#define CHEVC_FW_VERIFY_SIZE             (UINT32_C(1) << 0) /* verified bitmask in chevc_firmware_info.verified */
#define CHEVC_FW_VERIFY_SHA256           (UINT32_C(1) << 1)
#define CHEVC_FW_VERIFY_FW_ID            (UINT32_C(1) << 2)
#define CHEVC_FW_VERIFY_MIN_MTX_MEM      (UINT32_C(1) << 3)
#define CHEVC_FW_VERIFY_DESCRIPTOR       (UINT32_C(1) << 4) /* 40-byte descriptor parsed */

typedef struct chevc_firmware_request {
    uint32_t struct_size;
    uint32_t flags;                   /* CHEVC_FW_FLAG_* */
    const char *path;                 /* caller-owned local path; borrowed for the call; required */
    uint64_t expected_size_bytes;     /* 0 = no expectation */
    uint8_t  expected_sha256[32];     /* checked only when VERIFY_SHA256 is set */
    uint32_t expected_fw_id;          /* 0 = no expectation */
    uint32_t expected_min_mtx_mem;    /* 0 = no expectation */
} chevc_firmware_request;

typedef struct chevc_firmware_info {
    uint32_t struct_size;
    uint32_t loaded;                  /* 1 if backend prepared/loaded the image */
    uint32_t verified;                /* bitmask CHEVC_FW_VERIFY_* actually satisfied */
    uint32_t fw_id;                   /* descriptor fw_id [V layout] */
    uint32_t min_mtx_mem;             /* descriptor min_mtx_mem [V layout] */
    uint32_t descriptor_flags;        /* descriptor flags word [V layout] */
    uint64_t size_bytes;              /* image size in bytes */
    uint8_t  sha256[32];              /* computed sha256 if available */
    uint8_t  sha256_valid;
    uint8_t  simulated;               /* 1 = metadata-only simulation, NEVER real firmware */
    uint8_t  reserved[2];
    char     version[32];             /* optional NUL-terminated version string, else "" */
} chevc_firmware_info;

/* ------------------------------------------------------------------------- */
/* 4. Buffers (DMA-capable), surfaces and mapping placeholders               */
/* ------------------------------------------------------------------------- */

#define CHEVC_BUFFER_KIND_INPUT_BITSTREAM 1u  /* AU bytes for one decode task (host writes, backend reads) */
#define CHEVC_BUFFER_KIND_SCRATCH         2u  /* backend scratch / working buffers */
#define CHEVC_BUFFER_KIND_COMMAND         3u  /* command buffer container (backend/planner defined) */
#define CHEVC_BUFFER_KIND_METADATA        4u  /* small metadata records */
#define CHEVC_BUFFER_KIND_OTHER           0xFFFFFFFFu

#define CHEVC_BUF_FLAG_DEVICE_VISIBLE     (UINT32_C(1) << 0)
#define CHEVC_BUF_FLAG_HOST_WRITABLE      (UINT32_C(1) << 1)
#define CHEVC_BUF_FLAG_HOST_READABLE      (UINT32_C(1) << 2)
#define CHEVC_BUF_FLAG_CONTIGUOUS         (UINT32_C(1) << 3)
#define CHEVC_BUF_FLAG_CACHEABLE          (UINT32_C(1) << 4) /* [EXTERNAL] cache policy hints unverified locally */

typedef struct chevc_buffer_request {
    uint32_t struct_size;
    uint32_t kind;                    /* CHEVC_BUFFER_KIND_* */
    uint32_t flags;                   /* CHEVC_BUF_FLAG_* requested */
    uint32_t alignment;               /* 0 = backend default */
    uint64_t size;
    const char *label;                /* optional debug label, borrowed for the call */
} chevc_buffer_request;

typedef struct chevc_buffer {
    uint32_t struct_size;
    uint32_t id;                      /* backend-unique non-zero identifier */
    uint32_t kind;
    uint32_t flags;                   /* CHEVC_BUF_FLAG_* granted */
    uint64_t size;                    /* >= requested size on success */
    uint64_t device_addr;             /* device/DMA address (opaque); 0 when not applicable (e.g. mock) */
    uint8_t *host_ptr;                /* CPU-accessible pointer, or NULL when not host-accessible */
    uint64_t host_ptr_size;           /* bytes accessible via host_ptr (0 if host_ptr == NULL) */
    void *backend_handle;             /* backend-private; do not dereference in host */
} chevc_buffer;

typedef struct chevc_frame_request {
    uint32_t struct_size;
    uint32_t width;                    /* visible/display luma width (conformance-cropped; allocation size) */
    uint32_t height;                   /* visible/display luma height (conformance-cropped; allocation size) */
    uint32_t chroma_format_idc;       /* 1 = 4:2:0, 3 = 4:4:4 (HEVC chroma_format_idc) */
    uint8_t  bit_depth_luma;          /* 8 or 10 */
    uint8_t  bit_depth_chroma;
    uint8_t  is_reference;            /* 1 if surface may be referenced by later pictures */
    uint8_t  is_output;               /* 1 if surface may be delivered as output frame */
    uint32_t format;                  /* requested chevc_pixel_format, 0 = backend default */
    uint32_t flags;                   /* CHEVC_FRAME_REQUEST_FLAG_* */
    uint64_t size_hint;               /* optional backend-specific hint, 0 = none */
    /*
     * HOST-2 (additive, appended): full coded luma dimensions before the
     * conformance window crop (e.g. 1920x1088 for a 1920x1080 VT stream).
     * width/height above are the visible/display size and are what the
     * backend must report back in chevc_surface.width/height (the mock
     * backend requires surface dims == task.width/height).  Backends may use
     * these coded dimensions for CTB-aligned scratch/side buffers; 0 means
     * "same as width/height".
     */
    uint32_t pic_width_in_luma_samples;
    uint32_t pic_height_in_luma_samples;
} chevc_frame_request;

#define CHEVC_FRAME_REQUEST_FLAG_REFERENCE (UINT32_C(1) << 0)
#define CHEVC_FRAME_REQUEST_FLAG_OUTPUT    (UINT32_C(1) << 1)

#define CHEVC_SURFACE_FLAG_REFERENCE (UINT32_C(1) << 0)
#define CHEVC_SURFACE_FLAG_OUTPUT    (UINT32_C(1) << 1)
#define CHEVC_SURFACE_FLAG_MAPPED    (UINT32_C(1) << 2)
#define CHEVC_SURFACE_FLAG_SYNTHETIC (UINT32_C(1) << 3) /* mock placeholder surface, not real pixels */

typedef struct chevc_surface {
    uint32_t struct_size;
    uint32_t surface_id;              /* backend-unique non-zero identifier */
    uint32_t width;
    uint32_t height;
    uint32_t stride[3];               /* bytes per row per plane; 0 if not CPU-visible */
    uint32_t plane_size[3];           /* bytes per plane; 0 if not CPU-visible */
    uint8_t  *plane[3];               /* CPU planes when mapped/visible, else NULL */
    uint32_t format;                  /* chevc_pixel_format */
    uint32_t origin;                  /* chevc_frame_origin (must match caps.frame_origin) */
    uint64_t origin_caps;             /* cap_flags snapshot */
    uint32_t flags;                   /* CHEVC_SURFACE_FLAG_* */
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  chroma_format_idc;
    uint8_t  mapped;                  /* 1 while a map_surface() mapping is active */
    uint64_t device_addr;             /* optional device address, 0 if N/A */
    void *backend_handle;             /* backend-private */
} chevc_surface;

/* Output of map_surface(); placeholder-capable op. */
typedef struct chevc_surface_map {
    uint32_t struct_size;
    uint32_t access;                  /* 1 = read, 2 = read/write */
    uint8_t  *plane[3];
    uint32_t stride[3];
    uint32_t plane_size[3];
} chevc_surface_map;

/* ------------------------------------------------------------------------- */
/* 5. Reserved trace/command hints (confirmed protocol vs [UNCONFIRMED])     */
/* ------------------------------------------------------------------------- */

/*
 * Locally anchored HEVC register-offset groups (A1 matrix rows 23/24,
 * P1.3 L-HEVC-REG-OFFSETS): OFFSETS are [V], bitfield packing/formulas are
 * [EXTERNAL]/[U].  The mask only tells a backend which groups the host model
 * considers anchored; it is NOT a bitfield specification.
 */
#define CHEVC_REG_GROUP_SLICE    (UINT32_C(1) << 0) /* 0x3098..0x3480, 0x3090, 0x3094, 0x7474 [V offset] */
#define CHEVC_REG_GROUP_ENTROPY  (UINT32_C(1) << 1) /* 0x50c0..0x54c0, 0x5438, 0x5440 [V offset] */
#define CHEVC_REG_GROUP_RENDER   (UINT32_C(1) << 2) /* 0x700c..0x71b4, 0x701c, 0x7040, 0x7200, 0x7024 [V offset] */
#define CHEVC_REG_GROUP_SCALING  (UINT32_C(1) << 3) /* 0x5800 [V offset] */

/*
 * Optional D5500/DEVA command hints carried inside chevc_task_desc.
 * Every field is annotated:
 *   [CONFIRMED]  locally verified wire/format fact (P1.1 disassembly,
 *                P1.2/P1.3 protocol model d5500_protocol_model.py:588-670,103-139)
 *   [UNCONFIRMED] offset may be confirmed but the firmware/field meaning is NOT;
 *                backends must not treat these as proven hardware semantics
 *                and must not present them as verified protocol truth.
 */
typedef struct chevc_cmd_trace_hints {
    uint32_t struct_size;             /* 0 => hints are absent/not supplied */

    /* ---- [CONFIRMED] container and sub-command wire framing ---- */
    uint32_t fence_id;                /* 12-bit fence in id16 = ((fence & 0xFFF) << 4) | ((2*i) & 0xE) + channel [V] */
    uint32_t channel;                 /* low bits added to id16; pipe/channel semantics [UNCONFIRMED] */
    uint32_t container_type;          /* subcmd kind at +0x58: 3 -> 0x87, 4 -> 0x88, other -> 0x81 [V] */
    uint32_t container_word0;         /* 0x80000007 [V] */
    uint32_t container_magic;         /* 0xABCDEFAB [V] */
    uint32_t subcmd_opcode;           /* 0x80000007 per slice sub-command [V] */
    uint32_t subcmd_len;              /* 0x78 bytes per slice sub-command [V] */
    uint8_t  subcmd_count;            /* slice sub-command count for this task (<= max_slices_per_picture) */
    uint8_t  last_subcommand_rule;    /* [CONFIRMED] last flag applies only to final sub-command (w25==0) [V] */
    uint8_t  core_b25_known;          /* 0 = unknown runtime selector; 1 = core_b25_7word valid */
    uint8_t  core_b25_7word;          /* [CONFIRMED branch] 0 => 6-word, 1 => 7-word with w6=f34 [V];
                                         runtime value of [core+0x25] on T8011 is [UNCONFIRMED] */

    /* ---- [UNCONFIRMED] wire payload fields: offsets [V], firmware meaning [U] ---- */
    uint32_t f10;                     /* [subcmd+0x10] = payload+0x04; kind-specific flag16 OR [V offset] */
    uint32_t f14;                     /* [subcmd+0x14] = payload+0x08; w4 flag32 [V offset] */
    uint32_t f18;                     /* [subcmd+0x18] = payload+0x0C; w1 hi16 (>>2 or >>3) [V offset] */
    uint32_t f1c;                     /* [subcmd+0x1C] = payload+0x10; w2 trans id [V offset] */
    uint32_t f30;                     /* [subcmd+0x30] = payload+0x24; w5 in both 6/7-word forms [V offset] */
    uint32_t f34;                     /* [subcmd+0x34] = payload+0x28; w6 in 7-word form only [V offset] */
    uint32_t f80;                     /* [subcmd+0x80] = payload+0x74; read only in 0x81 branch; dead +0xf store [V] */

    /* ---- [EXTERNAL]/[UNCONFIRMED] hardware-model hints ---- */
    uint32_t hevc_reg_group_mask;     /* bitmask CHEVC_REG_GROUP_* anchored at offset level only */
    uint32_t timing_budget_ms;        /* [EXTERNAL] 1000 ms watchdog is an Orchard external-public design;
                                         local iOS timeout value is [UNCONFIRMED] (host hint only) */
    uint32_t trans_id;                /* w2/f1c value chosen by host; semantic name [UNCONFIRMED] */
    uint32_t reserved[15];            /* must be 0 */
} chevc_cmd_trace_hints;

/* Values a host may pre-fill for confirmed container fields. */
#define CHEVC_D5500_CONTAINER_WORD0        UINT32_C(0x80000007) /* [CONFIRMED] */
#define CHEVC_D5500_CONTAINER_MAGIC        UINT32_C(0xABCDEFAB) /* [CONFIRMED] */
#define CHEVC_D5500_SUBCMD_OPCODE          UINT32_C(0x80000007) /* [CONFIRMED] */
#define CHEVC_D5500_SUBCMD_LEN             UINT32_C(0x00000078) /* [CONFIRMED] */

/* ------------------------------------------------------------------------- */
/* 6. Decode task descriptor and completion                                  */
/* ------------------------------------------------------------------------- */

#define CHEVC_TASK_FLAG_NONE              UINT32_C(0)
#define CHEVC_TASK_FLAG_SYNTHETIC_INPUT   (UINT32_C(1) << 0) /* reserved for protocol simulation tests */

typedef struct chevc_task_desc {
    uint32_t struct_size;
    uint32_t task_id;                 /* host-assigned, unique per session epoch, non-zero */
    uint32_t fence_id;
    uint32_t flags;                   /* CHEVC_TASK_FLAG_* */
    uint32_t au_index;
    uint32_t slice_count;
    uint32_t slice_type;              /* 0 = B, 1 = P, 2 = I */
    uint8_t  nal_unit_type;           /* first slice NAL unit type */
    uint8_t  is_idr;
    uint8_t  is_irap;
    uint8_t  is_bla;
    uint8_t  is_cra;
    uint8_t  no_output_of_prior_pics_flag;
    uint8_t  is_reference;
    uint8_t  output_flag;
    uint32_t width;                   /* visible/display luma width (conformance-cropped, e.g. 1920) */
    uint32_t height;                  /* visible/display luma height (conformance-cropped, e.g. 1080) */
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  chroma_format_idc;
    uint8_t  reserved0;
    uint64_t sequence;                /* host monotonic submission sequence */
    int32_t  poc;
    uint32_t timeout_hint_ms;         /* host deadline hint (0 = none); host enforces deadlines itself */
    uint64_t user_tag;                /* echoed in completion */
    /*
     * Backend buffer holding the AU bytes in `input_format` framing (host
     * copies the AU into input->host_ptr before submit).  Remains valid and
     * immutable until completion/cancel/reset.
     */
    const chevc_buffer *input;
    uint32_t input_format;            /* chevc_nal_format */
    uint32_t input_size;              /* bytes used inside input */
    /* Host-reserved output/reference surface; valid until completion/cancel/reset. */
    const chevc_surface *output_surface;
    /* Short-term DPB reference surfaces used by this picture (used_by_curr_pic == 1), oldest first. */
    const chevc_surface *ref_surfaces[CHEVC_MAX_DPB_PICTURES];
    uint32_t ref_count;
    uint32_t reserved1;
    chevc_rps rps;                    /* resolved RPS for this picture (delta_poc relative to poc) */
    chevc_cmd_trace_hints hints;      /* optional command/trace hints (struct_size == 0 => absent) */
    /*
     * HOST-2 geometry metadata (additive, appended; keeps all pre-existing
     * field offsets unchanged).  width/height above are the visible/display
     * luma dimensions used for output_surface allocation (conformance
     * window cropped, e.g. 1920x1080; width == output_surface->width,
     * height == output_surface->height).  The fields below are the coded
     * pre-crop dimensions and crop parameters of the active SPS snapshot
     * taken when the AU's first slice was parsed (e.g. 1920x1088, crop
     * bottom 4 for a VT 1080p stream).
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
} chevc_task_desc;

/* Completion flags (chevc_completion.flags). */
#define CHEVC_COMPLETION_FLAG_OUTPUT         (UINT32_C(1) << 0) /* picture should be emitted (before DPB rules) */
#define CHEVC_COMPLETION_FLAG_ERROR_DEGRADED (UINT32_C(1) << 1) /* finished with non-fatal error flags */
#define CHEVC_COMPLETION_FLAG_FAULT          (UINT32_C(1) << 2) /* D5500 completion fault bits 0x18000000 set [V] */
#define CHEVC_COMPLETION_FLAG_AFTER_RESET    (UINT32_C(1) << 3) /* D5500 bit28 after core reset [V branch] */
#define CHEVC_COMPLETION_FLAG_REATTEMPT      (UINT32_C(1) << 4) /* D5500 bit31 REATTEMPT_SINGLEPIPE [V branch;
                                                                  retry semantics EXTERNAL/unconfirmed locally] */
#define CHEVC_COMPLETION_FLAG_SIMULATED      (UINT32_C(1) << 5) /* mock/simulated completion, NOT hardware decode */
#define CHEVC_COMPLETION_FLAG_NO_OUTPUT      (UINT32_C(1) << 6) /* picture decoded but output skipped */

/*
 * One task completion.  Exactly one completion is delivered for every
 * accepted submit_task(), unless the task is cancelled/reset first (late
 * completions for cancelled/reset tasks may still appear and are discarded
 * by the host by task_id).
 */
typedef struct chevc_completion {
    uint32_t struct_size;
    int32_t  status;                  /* chevc_status: CHEVC_OK or a per-task error */
    uint32_t task_id;
    uint32_t fence_id;
    uint32_t result_code;             /* D5500 fw result code if applicable: 0x100 completed,
                                         0x8010 panic, 0x10 unknown command [V] classification;
                                         0 when not applicable (mock may set 0) */
    uint32_t fw_msg_id;               /* last FW->host message id processed (0xC0/0xC6/0xC7/
                                         0xD1..0xD4/0xE1..0xE4/...) or 0 if N/A */
    uint32_t flags;                   /* CHEVC_COMPLETION_FLAG_* */
    uint32_t surface_id;              /* output surface id (== task->output_surface->surface_id) or 0 */
    int32_t  poc;                     /* echoed from task */
    uint32_t origin;                  /* chevc_frame_origin; MUST equal backend caps.frame_origin */
    uint32_t error_detail;            /* backend/fw specific error word (e.g. panic ERROR_INT) */
    uint64_t origin_caps;             /* backend cap flags snapshot */
    uint64_t user_tag;                /* echoed from task */
    uint64_t sequence;                /* echoed from task */
    uint64_t timestamp_ms;            /* backend logical timestamp, informational (0 if unknown) */
    uint32_t reserved[2];
} chevc_completion;

/* ------------------------------------------------------------------------- */
/* 7. Backend vtable                                                         */
/* ------------------------------------------------------------------------- */

struct chevc_backend;

typedef struct chevc_backend_ops {
    uint32_t struct_size;             /* sizeof(chevc_backend_ops) */
    uint32_t abi_version;             /* CHEVC_BACKEND_ABI_VERSION */
    const char *name;                 /* static NUL-terminated ASCII name, e.g. "mock"; non-NULL */

    /*
     * Report capabilities.  Must be callable before init().  Must be
     * consistent with the origin/capability rules in cinehevc.h section 3.
     * Allowed returns: OK, BACKEND_UNAVAILABLE, HW_UNAVAILABLE, INVALID_ARGUMENT.
     */
    chevc_status (*get_capabilities)(void *ctx, chevc_backend_caps *out_caps);

    /*
     * Initialize the backend instance for one session.  Called by
     * chevc_session_create().  May return CHEVC_ERR_HW_UNAVAILABLE when the
     * backend needs a real device that is absent (fail-closed; a stub
     * hardware backend returns HW_UNAVAILABLE here or in submit_task).
     * Allowed returns: OK, INVALID_ARGUMENT, STATE (already initialized),
     * HW_UNAVAILABLE, BACKEND_UNAVAILABLE, BACKEND_FAILURE, NO_MEMORY.
     */
    chevc_status (*init)(void *ctx, const chevc_backend_init_params *params);

    /*
     * Load firmware metadata from a caller-provided local path.
     * MUST NOT bundle proprietary firmware; request->path is borrowed.
     * Mock/software backends without a hardware path return
     * CHEVC_ERR_HW_UNAVAILABLE.  On verification failure return
     * CHEVC_ERR_FIRMWARE and do not claim loaded=1.
     * Allowed returns: OK, INVALID_ARGUMENT, UNSUPPORTED, HW_UNAVAILABLE,
     * FIRMWARE, BACKEND_FAILURE, STATE.
     */
    chevc_status (*load_firmware)(void *ctx, const chevc_firmware_request *request,
                                  chevc_firmware_info *out_info);

    /*
     * Allocate a device/DMA-capable buffer.  Host requires host_ptr != NULL
     * with host_ptr_size >= requested size when it must fill an input
     * bitstream buffer; backends that cannot expose CPU-writable memory
     * return CHEVC_ERR_UNSUPPORTED.  On success out_buffer->id != 0.
     * Allowed returns: OK, INVALID_ARGUMENT, UNSUPPORTED, HW_UNAVAILABLE,
     * LIMIT_EXCEEDED, NO_MEMORY, BACKEND_FAILURE.
     */
    chevc_status (*alloc_buffer)(void *ctx, const chevc_buffer_request *request, chevc_buffer *out_buffer);

    /* Free a buffer from alloc_buffer().  Idempotent on zeroed descriptor?  No:
     * unknown/double free -> CHEVC_ERR_INVALID_ARGUMENT.  Returns OK otherwise. */
    chevc_status (*free_buffer)(void *ctx, chevc_buffer *buffer);

    /*
     * Allocate an output/reference surface.  On success out_surface->surface_id != 0,
     * origin == caps.frame_origin, origin_caps == caps.cap_flags.  A mock
     * backend returns a synthetic placeholder (CHEVC_PIXFMT_PLACEHOLDER,
     * CHEVC_SURFACE_FLAG_SYNTHETIC, plane[] may be NULL).
     * Allowed returns: OK, INVALID_ARGUMENT, UNSUPPORTED, HW_UNAVAILABLE,
     * LIMIT_EXCEEDED, NO_MEMORY, BACKEND_FAILURE.
     */
    chevc_status (*alloc_frame)(void *ctx, const chevc_frame_request *request, chevc_surface *out_surface);

    /* Free a surface from alloc_frame().  Returns OK, INVALID_ARGUMENT, STATE, BACKEND_FAILURE. */
    chevc_status (*free_frame)(void *ctx, chevc_surface *surface);

    /*
     * Optional CPU mapping of a surface.  Placeholder permitted: return
     * CHEVC_ERR_NOT_IMPLEMENTED or CHEVC_ERR_UNSUPPORTED and the host treats
     * the surface as opaque (plane[] remains NULL).  On OK fills out_map and
     * sets surface->mapped = 1 / CHEVC_SURFACE_FLAG_MAPPED.
     * Allowed returns: OK, INVALID_ARGUMENT, UNSUPPORTED, NOT_IMPLEMENTED,
     * STATE, HW_UNAVAILABLE, BACKEND_FAILURE.
     */
    chevc_status (*map_surface)(void *ctx, chevc_surface *surface, chevc_surface_map *out_map);

    /* Undo map_surface().  INVALID_ARGUMENT/STATE if not mapped.  Returns OK/UNSUPPORTED/NOT_IMPLEMENTED. */
    chevc_status (*unmap_surface)(void *ctx, chevc_surface *surface);

    /*
     * Accept one decode task (async).  All task pointers are valid only
     * during this call except task->input, task->output_surface and
     * task->ref_surfaces[], which stay valid/immutable until completion or
     * cancel/reset.  Backend must copy task metadata it needs.
     * Returns:
     *   OK               accepted; later deliver one completion (or cancel/reset)
     *   QUEUE_FULL       not accepted (host keeps task pending and retries later)
     *   HW_UNAVAILABLE   hardware path absent -> host treats as fatal
     *   BACKEND_UNAVAILABLE / BACKEND_FAILURE / UNSUPPORTED / INVALID_ARGUMENT / STATE -> task failure
     *   FIRMWARE         firmware not loaded/verified -> host treats as fatal
     */
    chevc_status (*submit_task)(void *ctx, const chevc_task_desc *task);

    /*
     * Non-blocking completion poll.
     *   OK            -> out_completion filled (struct_size set by callee)
     *   CHEVC_AGAIN   -> no completion ready
     *   other error   -> backend failure (host -> ERROR)
     */
    chevc_status (*poll_completion)(void *ctx, chevc_completion *out_completion);

    /*
     * Blocking completion wait.  timeout_ms == 0 behaves like poll_completion().
     * Returns OK with completion, CHEVC_ERR_TIMEOUT if none within timeout_ms,
     * or another error as poll_completion().
     */
    chevc_status (*wait_completion)(void *ctx, uint32_t timeout_ms, chevc_completion *out_completion);

    /*
     * Best-effort cancel of a submitted task.  OK: task treated as terminal by
     * the host (late completion, if any, is discarded).  NOT_FOUND: unknown or
     * already completed.  HW_UNAVAILABLE -> host -> ERROR.  A backend without
     * CHEVC_CAP_CANCEL may implement this as returning UNSUPPORTED.
     */
    chevc_status (*cancel_task)(void *ctx, uint32_t task_id);

    /*
     * Reset backend state after cancel/error/timeout: drop all outstanding
     * tasks and completions, leave the instance initialized and ready for new
     * submits.  flags must be 0.  Returns OK or an error (HW_UNAVAILABLE etc.).
     */
    chevc_status (*reset)(void *ctx, uint32_t flags);

    /*
     * Install/clear the trace hook (hook == NULL clears).  user_data is passed
     * back unchanged.  The hook is invoked only synchronously from the calling
     * thread.  Returns OK (or UNSUPPORTED if the backend has no trace support).
     */
    chevc_status (*set_trace_hook)(void *ctx, chevc_trace_hook_fn hook, void *user_data);

    /*
     * Destroy the backend instance and release ctx.  Called by the backend
     * owner strictly AFTER chevc_session_destroy().  Must free any resources
     * still owned by the instance; after this call ctx and the chevc_backend
     * storage are invalid.  Must not be called by the host.
     */
    void (*destroy)(void *ctx);
} chevc_backend_ops;

/*
 * Backend handle returned by a backend factory (e.g. the mock factory in
 * src/mock).  `ctx` and `ops` are immutable after creation; the host reads
 * them but never frees this structure.
 */
struct chevc_backend {
    uint32_t struct_size;             /* sizeof(struct chevc_backend) */
    uint32_t abi_version;             /* CHEVC_BACKEND_ABI_VERSION */
    void *ctx;
    const chevc_backend_ops *ops;
};

/* Backend reset flags (all currently reserved = 0; default drops all outstanding work). */
#define CHEVC_BACKEND_RESET_FLAG_NONE UINT32_C(0)

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CINEHEVC_CINEHEVC_BACKEND_H */
