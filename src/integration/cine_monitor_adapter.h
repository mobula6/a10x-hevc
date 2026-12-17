/*
 * SPDX-License-Identifier: MIT
 *
 * cine_monitor_adapter.h -- CineMonitor experimental integration adapter (P2, C11).
 *
 * Owner: CineMonitor P2 integration/preparation engineer.
 * Scope: host-only experimental adapter between the frozen P2 Host contract
 *        (include/cinehevc/cinehevc.h + cinehevc_backend.h) and CineMonitor's
 *        existing media/telemetry seams.  It NEVER modifies CineMonitor v0.4.4
 *        source and NEVER accesses a device, network, audio or firmware.
 *
 * THIS ROUND'S HARD RULES (see docs/cinemonitor-adapter.md):
 *   - Real D5500 hardware is ALWAYS UNAVAILABLE in this round:
 *       * no real hardware backend exists (src/bridge is host placeholder only);
 *       * the adapter refuses to claim hardware-active unless BOTH
 *         CHEVC_CM_FLAG_ALLOW_HW_ACTIVE is explicitly set by an approved
 *         independent-experiment build AND a chevc_session_create() with
 *         allowed_origins_mask=CHEVC_ORIGIN_MASK_D5500_HARDWARE +
 *         required_caps=CHEVC_CAP_HW_DECODE succeeded AND a real
 *         CHEVC_FRAME_ORIGIN_D5500_HARDWARE frame was delivered.
 *       * default flags (0) therefore always end in UNAVAILABLE or
 *         FFMPEG_NEON software FALLBACK with an explicit reason.
 *   - Mock backend is test-only: requires CHEVC_CM_FLAG_MOCK_TEST_MODE and is
 *     always reported as MOCK / NOT hardware / is_simulation=1.
 *   - No CVPixelBuffer/IOSurface/Metal is created on host: frame output uses
 *     clearly-labelled host placeholder descriptors
 *     (surface_backing == CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER).
 *   - Text helpers never emit "HW Decoder Active" / "HW active" style claims
 *     unless the real-hardware-active state above actually holds.
 *
 * Evidence labels: [VERIFIED] host tests in tests/integration; [INFERRED]
 * design contract derived from docs/cinemonitor-adapter.md;
 * [BLOCKED] real D5500/IOSurface behavior (independent device only).
 */

#ifndef CINEMONITOR_ADAPTER_H
#define CINEMONITOR_ADAPTER_H

#include <stddef.h>
#include <stdint.h>

#include "cinehevc/cinehevc.h"
#include "cinehevc/cinehevc_backend.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CHEVC_CM_ADAPTER_ABI_VERSION 1u

/* Adapter config flags. */
#define CHEVC_CM_FLAG_MOCK_TEST_MODE    (UINT32_C(1) << 0) /* explicit test-only unlock for MOCK backend */
#define CHEVC_CM_FLAG_ALLOW_HW_ACTIVE   (UINT32_C(1) << 1) /* explicit independent-experiment unlock; MUST be 0 this round */
#define CHEVC_CM_FLAG_ALLOW_SW_FALLBACK (UINT32_C(1) << 2) /* allow fallback to CineMonitor FFmpeg NEON path */

/* Backend requested by the CineMonitor session config. */
typedef enum chevc_cm_backend_kind {
    CHEVC_CM_BACKEND_AUTO        = 0,
    CHEVC_CM_BACKEND_FFMPEG_NEON = 1, /* CineMonitor's existing software FFmpeg NEON (not a chevc_backend) */
    CHEVC_CM_BACKEND_D5500_HW    = 2, /* experimental independent hardware backend via chevc_session */
    CHEVC_CM_BACKEND_MOCK        = 3  /* test-only, requires CHEVC_CM_FLAG_MOCK_TEST_MODE */
} chevc_cm_backend_kind;

/* Backend actually active in the adapter. */
typedef enum chevc_cm_active_backend {
    CHEVC_CM_ACTIVE_NONE        = 0,
    CHEVC_CM_ACTIVE_FFMPEG_NEON = 1,
    CHEVC_CM_ACTIVE_D5500_HW    = 2,
    CHEVC_CM_ACTIVE_MOCK        = 3
} chevc_cm_active_backend;

/* Backend status (orthogonal to active identity). */
typedef enum chevc_cm_status {
    CHEVC_CM_STATUS_UNAVAILABLE = 0,
    CHEVC_CM_STATUS_ACTIVE      = 1,
    CHEVC_CM_STATUS_FALLBACK    = 2,
    CHEVC_CM_STATUS_ERROR       = 3
} chevc_cm_status;

/* Stable reason tokens (shown in diagnostics / codecPath). */
typedef enum chevc_cm_reason {
    CHEVC_CM_REASON_NONE = 0,
    CHEVC_CM_REASON_NOT_BUILT,           /* experimental hardware path not built/present in this round */
    CHEVC_CM_REASON_EXPERIMENT_LOCKED,   /* hardware claim not unlocked (default; stock iOS 10.3.3) */
    CHEVC_CM_REASON_NO_BACKEND,          /* no chevc_backend handle supplied */
    CHEVC_CM_REASON_CAPABILITY_MISSING,  /* backend lacks required cap/origin (e.g. no CAP_HW_DECODE) */
    CHEVC_CM_REASON_HW_UNAVAILABLE,      /* chevc_session_create returned CHEVC_ERR_HW_UNAVAILABLE */
    CHEVC_CM_REASON_FIRMWARE,            /* CHEVC_ERR_FIRMWARE */
    CHEVC_CM_REASON_TIMEOUT,             /* CHEVC_ERR_TIMEOUT */
    CHEVC_CM_REASON_OUTPUT_FORMAT,       /* pixel format not usable by CineMonitor 8-bit sink */
    CHEVC_CM_REASON_ORIGIN_VIOLATION,    /* origin/caps mismatch (fake HW / stale origin) */
    CHEVC_CM_REASON_BACKEND_FAILURE,     /* BACKEND_FAILURE / BACKEND_UNAVAILABLE / QUEUE_FULL / NO_MEMORY */
    CHEVC_CM_REASON_SESSION_ERROR,       /* generic host session error (bitstream/state/...) */
    CHEVC_CM_REASON_MOCK_NOT_ALLOWED,    /* MOCK requested without MOCK_TEST_MODE */
    CHEVC_CM_REASON_SOFTWARE_UNAVAILABLE /* FFMPEG_NEON requested but software fallback disabled */
} chevc_cm_reason;

/* Action returned by error/completion observations. */
typedef enum chevc_cm_action {
    CHEVC_CM_ACTION_NONE     = 0,
    CHEVC_CM_ACTION_CONTINUE = 1,
    CHEVC_CM_ACTION_RECOVER  = 2,
    CHEVC_CM_ACTION_FALLBACK = 3,
    CHEVC_CM_ACTION_FAIL     = 4
} chevc_cm_action;

/* Frame sink kinds mapping to CineMonitor's two existing frame callbacks. */
typedef enum chevc_cm_sink_kind {
    /* Mirrors CineMonitor CMVideoFrameHandler / renderPixelBuffer: NV12 ('420v') CVPixelBuffer.
     * Host placeholder only: no real CVPixelBuffer/IOSurface exists here. */
    CHEVC_CM_SINK_KIND_NV12_420V_PLACEHOLDER = 1,
    /* Mirrors CineMonitor CMYUV420PFrameHandler / pushYUV420PPlaneY: 3-plane YUV420P
     * (existing FFmpeg NEON software path). */
    CHEVC_CM_SINK_KIND_YUV420P_3PLANE = 2,
    /* Mock/synthetic placeholder only; NEVER decoded pixels and NEVER hardware. */
    CHEVC_CM_SINK_KIND_SYNTHETIC_PLACEHOLDER = 3
} chevc_cm_sink_kind;

typedef enum chevc_cm_surface_backing {
    CHEVC_CM_SURFACE_BACKING_NONE = 0,
    /* Host simulation placeholder: NOT a real CVPixelBuffer/IOSurface/Metal texture. */
    CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER = 1
} chevc_cm_surface_backing;

/* CineMonitor frame sink descriptor (host placeholder form).
 * For NV12: plane[0]=Y, plane[1]=interleaved UV, plane[2]=NULL; stride[0..1] in bytes.
 * For YUV420P: plane[0..2]=Y,U,V; stride[0..2] in bytes.
 * Do not write to plane pointers after handoff; memory is borrowed for the callback only. */
typedef struct chevc_cm_frame_sink_desc {
    uint32_t struct_size;
    uint32_t kind;                  /* chevc_cm_sink_kind */
    uint32_t width;
    uint32_t height;
    uint32_t pixel_format;          /* chevc_pixel_format; CHEVC_PIXFMT_UNKNOWN for 3-plane YUV420P kind */
    uint32_t origin;                /* chevc_frame_origin */
    uint64_t origin_caps;           /* frame->origin_caps / backend cap snapshot */
    uint32_t frame_flags;           /* chevc_frame.flags (SYNTHETIC/KEYFRAME/...) */
    uint32_t is_placeholder;        /* 1 = synthetic/mock pixels, NOT decoded reference */
    uint32_t is_simulation;         /* 1 = mock/simulation/test-double path */
    uint32_t is_hardware_pixels;    /* 1 ONLY for real D5500_HARDWARE frames from HW-capable backend */
    uint32_t zero_copy;             /* 1 only if real IOSurface zero-copy path active; 0 on host placeholder */
    uint32_t surface_backing;       /* chevc_cm_surface_backing (HOST_PLACEHOLDER in P2) */
    uint32_t placeholder_surface_id;/* non-zero simulated CVPixelBuffer/IOSurface id placeholder (NV12 path); 0 for YUV420P */
    uint32_t surface_id;            /* backend surface_id */
    uint32_t frame_id;
    uint32_t task_id;
    int32_t  poc;
    uint32_t sequence;
    uint32_t epoch;
    uint32_t stride[3];
    uint32_t plane_size[3];
    const uint8_t *plane[3];        /* borrowed host placeholder memory */
    uint32_t bit_depth_luma;
    uint32_t bit_depth_chroma;
    uint32_t chroma_format_idc;
    uint64_t pts_us;                /* populated for software 3-plane path; 0 for chevc_frame path */
} chevc_cm_frame_sink_desc;

typedef struct chevc_cm_frame_sink_ops {
    void *user;
    /* Return 0 to accept the frame; non-zero = drop (models renderer backpressure). */
    int (*on_frame)(void *user, const chevc_cm_frame_sink_desc *frame);
} chevc_cm_frame_sink_ops;

/* Software fallback callback: invoked when the adapter switches to CineMonitor's
 * FFmpeg NEON software path. CineMonitor would configure FFmpeg NEON, call
 * markNeedsKeyframe + requestKeyFrame (PLI), keep last rendered frame. */
typedef void (*chevc_cm_software_fallback_fn)(void *user, uint32_t reason, uint32_t epoch);

typedef struct chevc_cm_adapter_config {
    uint32_t struct_size;           /* sizeof(chevc_cm_adapter_config) */
    uint32_t abi_version;           /* CHEVC_CM_ADAPTER_ABI_VERSION */
    uint32_t requested_backend;     /* chevc_cm_backend_kind */
    uint32_t flags;                 /* CHEVC_CM_FLAG_* */
    const chevc_backend *backend;   /* backend for chevc_session_create; required for D5500_HW/MOCK/AUTO probe */
    uint32_t max_inflight_tasks;    /* 0 => CHEVC_DEFAULT_MAX_INFLIGHT_TASKS (2) */
    uint32_t max_queued_tasks;      /* 0 => CHEVC_DEFAULT_MAX_QUEUED_TASKS (8) */
    uint32_t max_output_frames;     /* 0 => CHEVC_DEFAULT_MAX_OUTPUT_FRAMES (8) */
    uint32_t task_timeout_ms;       /* logical ms; 0 = none */
    chevc_cm_software_fallback_fn on_software_fallback;
    void *software_fallback_user;
} chevc_cm_adapter_config;

typedef struct chevc_cm_probe_result {
    uint32_t attempted;             /* 1 if chevc_session_create() probe was attempted */
    uint32_t available;             /* 1 only if real HW session active and HW claim unlocked */
    uint32_t reason;                /* chevc_cm_reason */
    int32_t  last_status;           /* chevc_status returned by chevc_session_create() */
    uint32_t flags;                 /* config flags snapshot */
    char detail[160];
} chevc_cm_probe_result;

typedef struct chevc_cm_backend_state {
    uint32_t requested;             /* chevc_cm_backend_kind */
    uint32_t active;                /* chevc_cm_active_backend */
    uint32_t status;                /* chevc_cm_status */
    uint32_t reason;                /* chevc_cm_reason (current/unavailable reason) */
    uint32_t is_hardware;           /* 1 ONLY after real HW frame delivered in real HW active state */
    uint32_t is_simulation;         /* 1 for MOCK/test-double path */
    uint32_t zero_copy;             /* 1 only if real IOSurface zero-copy path active; 0 host placeholder */
    uint32_t fallback_count;
    uint32_t fallback_reason;       /* chevc_cm_reason */
    uint32_t epoch;
    uint32_t needs_keyframe;        /* 1 after reset/fallback/error: request IRAP (PLI) before feeding P-frames */
    int32_t  last_status;           /* last chevc_status observed */
    chevc_cm_probe_result probe;
    char active_backend_name[32];   /* "none" / "ffmpeg_neon" / "cine_d5500_hw" / "mock" */
    char detail[160];
} chevc_cm_backend_state;

typedef struct chevc_cm_stats {
    uint32_t struct_size;
    uint32_t epoch;
    uint32_t in_flight;
    uint32_t max_in_flight;
    uint32_t queue_depth;
    uint32_t output_pending;
    uint32_t frames_held;
    uint32_t dpb_in_use;
    uint64_t frames_submitted;
    uint64_t frames_completed;
    uint64_t frames_delivered;
    uint64_t frames_dropped_sink;
    uint64_t frames_rejected;
    uint64_t frames_stale_dropped;
    uint64_t frames_corrupt;
    uint64_t frames_failed;
    uint64_t frames_timed_out;
    uint64_t frames_cancelled;
    uint64_t fallback_count;
    uint64_t reset_count;
    uint64_t hw_error_count;
    uint32_t last_error_status;     /* chevc_status */
    uint32_t last_error_detail;
    uint32_t last_result_code;      /* chevc_completion.result_code (0x100/0x8010/0x10 ...) */
    uint32_t last_fw_msg_id;
    uint32_t pool_surfaces_total;
    uint32_t pool_surfaces_used;
    uint32_t zero_copy;
    uint32_t is_hardware;
    uint64_t window_frames_output;  /* resettable per-1s-window counter (logical clock) */
    double   decode_avg_ms;         /* rolling 64-sample ring (same algorithm as CMVideoDecoder) */
    double   decode_p95_ms;
    double   decode_max_ms;
    double   submit_to_complete_max_ms;
} chevc_cm_stats;

/* Software plane frame (CineMonitor FFmpeg NEON output contract mirror: CMYUV420PFrameHandler). */
typedef struct chevc_cm_sw_plane_frame {
    uint32_t struct_size;
    const uint8_t *plane_y;
    const uint8_t *plane_u;
    const uint8_t *plane_v;
    int32_t stride_y;
    int32_t stride_u;
    int32_t stride_v;
    int32_t width;
    int32_t height;
    uint64_t pts_us;
    uint32_t epoch;
    uint32_t is_synthetic_test_data; /* 1 => host test buffer, not decoded pixels */
} chevc_cm_sw_plane_frame;

typedef struct chevc_cm_adapter chevc_cm_adapter;

/* ------------------------------------------------------------------------- */
/* Lifecycle                                                                 */
/* ------------------------------------------------------------------------- */

/* Create adapter. Probes/selects backend via public chevc_session_create() only.
 * With default flags and no real hardware backend, D5500_HW/AUTO always end in
 * UNAVAILABLE (reason recorded) or FFMPEG_NEON FALLBACK if ALLOW_SW_FALLBACK set. */
chevc_status chevc_cm_adapter_create(const chevc_cm_adapter_config *cfg, chevc_cm_adapter **out_adapter);

/* Destroy adapter and (if a session exists) chevc_session_destroy() it.
 * Does not destroy the caller-owned chevc_backend. Idempotent on *adapter == NULL. */
void chevc_cm_adapter_destroy(chevc_cm_adapter **adapter);

/* ------------------------------------------------------------------------- */
/* Wiring                                                                    */
/* ------------------------------------------------------------------------- */

void chevc_cm_adapter_set_frame_sink(chevc_cm_adapter *adapter, const chevc_cm_frame_sink_ops *sink);
void chevc_cm_adapter_set_software_fallback(chevc_cm_adapter *adapter,
                                            chevc_cm_software_fallback_fn cb, void *user);

/* ------------------------------------------------------------------------- */
/* Host session driving (public chevc_session_* API only)                   */
/* ------------------------------------------------------------------------- */

chevc_status chevc_cm_adapter_feed(chevc_cm_adapter *adapter, const uint8_t *data, size_t size,
                                   size_t *out_consumed, uint32_t flags);
chevc_status chevc_cm_adapter_finish_input(chevc_cm_adapter *adapter);
chevc_status chevc_cm_adapter_pump(chevc_cm_adapter *adapter, uint64_t now_ms,
                                   chevc_pump_result *out_pump);
/* Reset/recover current backend session: bumps epoch, sets needs_keyframe=1,
 * clears window stats; calls chevc_session_recover() when a session exists. */
chevc_status chevc_cm_adapter_reset(chevc_cm_adapter *adapter);

/* ------------------------------------------------------------------------- */
/* Frame output mapping                                                      */
/* ------------------------------------------------------------------------- */

/* Map a Host chevc_frame to CineMonitor sink descriptor, validate origin/caps/format
 * and deliver to the sink. Rejects fake HW origins, unsupported formats (P010/NV24),
 * stale epochs after reset/fallback. */
chevc_status chevc_cm_adapter_deliver_frame(chevc_cm_adapter *adapter, const chevc_frame *frame);

/* Deliver a CineMonitor FFmpeg-NEON-style 3-plane YUV420P frame (software path only). */
chevc_status chevc_cm_adapter_deliver_sw_yuv420p(chevc_cm_adapter *adapter,
                                                 const chevc_cm_sw_plane_frame *frame);

/* ------------------------------------------------------------------------- */
/* Stats / error / recovery observability                                    */
/* ------------------------------------------------------------------------- */

/* Direct observation helpers (no backend calls; used by tests and future
 * trace/completion plumbing to feed CineMonitor telemetry seams). */
void chevc_cm_adapter_note_submitted(chevc_cm_adapter *adapter);
uint32_t chevc_cm_adapter_note_completion(chevc_cm_adapter *adapter, const chevc_completion *completion,
                                          uint32_t latency_ms);
uint32_t chevc_cm_adapter_handle_error(chevc_cm_adapter *adapter, chevc_status status, uint32_t detail_code);
void chevc_cm_adapter_apply_session_stats(chevc_cm_adapter *adapter, const chevc_session_stats *session_stats);

void chevc_cm_adapter_get_state(const chevc_cm_adapter *adapter, chevc_cm_backend_state *out_state);
void chevc_cm_adapter_get_stats(const chevc_cm_adapter *adapter, chevc_cm_stats *out_stats);
void chevc_cm_adapter_reset_window(chevc_cm_adapter *adapter);

/* ------------------------------------------------------------------------- */
/* Diagnostics / truth-table text helpers (pure functions)                  */
/* ------------------------------------------------------------------------- */

const char *chevc_cm_reason_name(uint32_t reason);
const char *chevc_cm_active_name(uint32_t active);
const char *chevc_cm_status_name(uint32_t status);

/* §2.7 codecPath truth table of docs/cinemonitor-adapter.md.
 * Returns 0 on success, -1 on buffer too small. */
int chevc_cm_describe_codec_path(const chevc_cm_backend_state *state, char *buf, size_t buf_size);
/* Top-bar badge text derived from backend state (never hard-coded "HEVC" only). */
int chevc_cm_describe_badge(const chevc_cm_backend_state *state, char *buf, size_t buf_size);
/* Single-line diagnostic event ([DIAG_EVT] style) for logs / evidence. */
int chevc_cm_format_diag(const chevc_cm_adapter *adapter, char *buf, size_t buf_size);

/* Guard for "no false HW active": returns 1 if `text` is truthful for `state`,
 * 0 if it contains forbidden HW-active claims or violates truth-table rules. */
int chevc_cm_text_is_truthful(const char *text, const chevc_cm_backend_state *state);

#ifdef __cplusplus
}
#endif

#endif /* CINEMONITOR_ADAPTER_H */
