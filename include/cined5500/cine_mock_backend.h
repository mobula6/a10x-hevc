/* SPDX-License-Identifier: MIT */
/*
 * cine_mock_backend.h -- EXPLICITLY SIMULATED cinehevc backend (mock vtable).
 *
 * ============================================================================
 * SIMULATION BOUNDARY -- READ FIRST
 * ============================================================================
 *   This backend is a HOST-SIDE SIMULATOR.  It is:
 *     - NOT DEVA firmware and NOT a firmware loader/executor;
 *     - NOT Apple D5500 hardware and NOT a hardware/DMA/MMIO driver;
 *     - NOT a pixel decoder: output frames are deterministic SYNTHETIC
 *       placeholder patterns (origin = CHEVC_FRAME_ORIGIN_MOCK,
 *       format = CHEVC_PIXFMT_PLACEHOLDER) with a checksum, never decoded
 *       pixels.
 *   It never claims D5500_HARDWARE origin, never sets CHEVC_CAP_HW_DECODE,
 *   CHEVC_CAP_HW_VERIFIED, CHEVC_CAP_FIRMWARE_LOAD or CHEVC_CAP_DMA_BUFFER,
 *   and never embeds, copies or executes any proprietary firmware image.
 *
 *   It implements the cinhevc_backend vtable contract
 *   (include/cinehevc/cinehevc_backend.h, CHEVC_BACKEND_ABI_VERSION 1) and is
 *   driven as a normal backend by the Host.  All operations are single
 *   threaded, deterministic and non-blocking (wait_completion() consumes
 *   logical ticks, never sleeps).
 *
 * ============================================================================
 * WHAT IT MODELS
 * ============================================================================
 *   - capabilities / init / destroy (single allocated ctx, freed by destroy);
 *   - host-memory mock buffers (alloc_buffer/free_buffer, double-free guard,
 *     ownership checks, in-flight reference tracking);
 *   - synthetic placeholder surfaces with deterministic byte pattern and
 *     FNV-1a 64 checksum (alloc_frame/free_frame/map_surface/unmap_surface);
 *   - task queueing: submit_task() accepts a task, poll_completion() /
 *     wait_completion() deliver a completion either immediately (SYNC mode)
 *     or after a bounded number of logical ticks (TICK mode);
 *   - cancel_task(), reset(), stale completion discard, resolution/parameter
 *     change accounting, scripted faults (failure status, submit error,
 *     delay/stall, degraded-OK, bad-origin UNKNOWN), statistics and trace hook;
 *   - illustrative protocol trace: when chevc_task_desc.hints is supplied, the
 *     mock builds one P1.3-confirmed 6/7-word command message (see
 *     include/cined5500/cine_d5500_protocol.h) and emits it as trace detail
 *     bytes (CHEVC_TRACE_KIND_PROTOCOL_CMD / CHEVC_TRACE_CMD_DECODE_MSG).
 *     It is TRACE DATA ONLY: never sent anywhere, never executed.
 *
 * ============================================================================
 * FIRMWARE METADATA (load_firmware)
 * ============================================================================
 *   No proprietary firmware is bundled, copied, read or executed.
 *     - Default policy CINED5500_MOCK_FW_POLICY_HW_UNAVAILABLE (contract
 *       baseline, docs/hevc-host.md section 10): after argument
 *       validation, load_firmware() returns CHEVC_ERR_HW_UNAVAILABLE with
 *       out_info.loaded = 0, out_info.simulated = 1.
 *     - Optional CINED5500_MOCK_FW_POLICY_METADATA_ONLY: exercises caller
 *       metadata validation purely in memory against mock-declared metadata
 *       in the config (synthetic numbers, never extracted from a firmware
 *       image).  request->path is never opened; only checked non-NULL/non-empty.
 *       Success -> CHEVC_OK with out_info.loaded = 0 (NOT loaded/executed),
 *       out_info.simulated = 1, out_info.verified = bitmask of matched
 *       expectations.  Mismatch -> CHEVC_ERR_FIRMWARE with loaded = 0.
 *       NOTE: the mock does not advertise CHEVC_CAP_FIRMWARE_LOAD, so the Host
 *       chevc_session_load_firmware() rejects it before reaching this op.
 *
 * C11, C++ compatible via extern "C"; fixed-width integer fields only.
 */

#ifndef CINED5500_CINE_MOCK_BACKEND_H
#define CINED5500_CINE_MOCK_BACKEND_H

#include <stdint.h>

#include "../cinehevc/cinehevc_backend.h"
#include "cine_d5500_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CINED5500_MOCK_DISCLAIMER \
    "SIMULATED mock backend: deterministic synthetic placeholder frames only; " \
    "NOT DEVA firmware, NOT Apple D5500 hardware, no pixel decode."

/* Explicit human-readable boundary statement (static storage). */
const char *cined5500_mock_boundary_statement(void);

/* ------------------------------------------------------------------------- */
/* 1. Hard limits and defaults                                               */
/* ------------------------------------------------------------------------- */

#define CINED5500_MOCK_HARD_MAX_PENDING_TASKS 64u
#define CINED5500_MOCK_HARD_MAX_BUFFERS       256u
#define CINED5500_MOCK_HARD_MAX_SURFACES      64u
#define CINED5500_MOCK_HARD_MAX_FAULTS        16u
#define CINED5500_MOCK_HARD_MAX_COMPLETIONS   64u
#define CINED5500_MOCK_HARD_MAX_WAIT_TICKS    1000000u
#define CINED5500_MOCK_HARD_MAX_BUFFER_BYTES  (256u * 1024u * 1024u)
#define CINED5500_MOCK_HARD_MAX_SURFACE_BYTES (256u * 1024u * 1024u)
#define CINED5500_MOCK_HARD_MAX_FRAME_DIM     8192u

#define CINED5500_MOCK_DEFAULT_PENDING_TASKS  8u
#define CINED5500_MOCK_DEFAULT_BUFFERS        64u
#define CINED5500_MOCK_DEFAULT_SURFACES       22u /* mirrors Host default max_surfaces [I] */
#define CINED5500_MOCK_DEFAULT_BUFFER_BYTES   (16u * 1024u * 1024u)
#define CINED5500_MOCK_DEFAULT_FRAME_DIM      4096u
#define CINED5500_MOCK_DEFAULT_SURFACE_BYTES  (64u * 1024u * 1024u)
#define CINED5500_MOCK_DEFAULT_ALIGNMENT      64u
#define CINED5500_MOCK_MAX_ALIGNMENT          4096u

/* Completion scheduling modes. */
#define CINED5500_MOCK_COMPLETION_SYNC 0u /* submit_task queues a ready completion; poll returns it */
#define CINED5500_MOCK_COMPLETION_TICK 1u /* each poll/wait advances one logical tick; completions after tick_delay ticks */

/* Firmware metadata policies (see top comment). */
#define CINED5500_MOCK_FW_POLICY_HW_UNAVAILABLE 0u
#define CINED5500_MOCK_FW_POLICY_METADATA_ONLY  1u

/* Config flags. */
#define CINED5500_MOCK_FLAG_CANCEL_LATE_COMPLETION (UINT32_C(1) << 0)
/* ^ When set, cancel_task() on a still-pending task also enqueues one STALE
 *   completion with status CHEVC_ERR_CANCELLED (flags SIMULATED|NO_OUTPUT,
 *   surface_id 0) so Host stale-completion discard (by task_id) can be
 *   exercised.  The stale completion is cleared by reset()/destroy(). */
#define CINED5500_MOCK_KNOWN_FLAGS (CINED5500_MOCK_FLAG_CANCEL_LATE_COMPLETION)

/* Scripted fault kinds (deterministic, indexed by submit call ordinal). */
#define CINED5500_MOCK_FAULT_NONE            0u
#define CINED5500_MOCK_FAULT_COMPLETE_STATUS 1u /* complete with status=(int32)value (<0), error_detail=aux, no render/output flag */
#define CINED5500_MOCK_FAULT_SUBMIT_ERROR    2u /* submit_task returns (chevc_status)value (<0) without accepting the task */
#define CINED5500_MOCK_FAULT_DELAY_TICKS     3u /* TICK mode only: override tick delay with value >= 0 ticks; value == -1 (0xFFFFFFFF) = never completes (stall/timeout) */
#define CINED5500_MOCK_FAULT_BAD_ORIGIN      4u /* completion.origin = value; value may be 0 (UNKNOWN) or 1 (MOCK) only; D5500_HARDWARE is rejected at config validation */
#define CINED5500_MOCK_FAULT_DEGRADED_OK     5u /* complete OK with CHEVC_COMPLETION_FLAG_ERROR_DEGRADED and error_detail=aux */

typedef struct cined5500_mock_fault {
    uint32_t at_submit_index; /* 0-based submit_task call ordinal (stats.calls_submit); 0xFFFFFFFF disables */
    uint32_t kind;            /* CINED5500_MOCK_FAULT_* */
    int32_t  value;           /* status / chevc_status / ticks / origin */
    uint32_t aux;             /* error_detail or reserved (0) */
} cined5500_mock_fault;

/* ------------------------------------------------------------------------- */
/* 2. Configuration                                                          */
/* ------------------------------------------------------------------------- */

typedef struct cined5500_mock_backend_config {
    uint32_t struct_size;          /* sizeof(cined5500_mock_backend_config) */
    uint32_t completion_mode;      /* SYNC (0, default) or TICK (1) */
    uint32_t tick_delay;           /* TICK mode ticks per task; 0 -> 1 */
    uint32_t max_pending_tasks;    /* outstanding task capacity; 0 -> 8; <= 64 */
    uint32_t max_buffers;          /* live buffers; 0 -> 64; <= 256 */
    uint32_t max_surfaces;         /* live surfaces; 0 -> 22; <= 64 */
    uint32_t max_buffer_bytes;     /* per-buffer size limit; 0 -> 16 MiB */
    uint32_t max_frame_dimension;  /* per-dimension limit; 0 -> 4096; <= 8192 */
    uint32_t max_surface_bytes;    /* per-surface synthetic backing limit; 0 -> 64 MiB */
    uint32_t default_word_form;    /* 6 or 7 used for protocol trace when hints are absent/unknown; 0 -> 7 */
    uint32_t flags;                /* CINED5500_MOCK_FLAG_* */
    uint32_t reserved0[3];         /* must be 0 */

    uint32_t fault_count;          /* 0..CINED5500_MOCK_HARD_MAX_FAULTS */
    cined5500_mock_fault faults[CINED5500_MOCK_HARD_MAX_FAULTS];

    /* Metadata-only firmware policy (see top comment).  Synthetic values;
     * never real firmware bytes/hashes. */
    uint32_t firmware_policy;      /* 0 = HW_UNAVAILABLE (default), 1 = METADATA_ONLY */
    uint32_t fw_declared_fw_id;
    uint32_t fw_declared_min_mtx_mem;
    uint32_t fw_declared_flags;
    uint64_t fw_declared_size_bytes;
    uint8_t  fw_declared_sha256[32];
    char     fw_declared_version[32];
    uint32_t reserved1[3];         /* must be 0 */
} cined5500_mock_backend_config;

/* Fill *out_cfg with defaults (struct_size, SYNC mode, tick_delay=1, ...). */
void cined5500_mock_config_default(cined5500_mock_backend_config *out_cfg);

/* ------------------------------------------------------------------------- */
/* 3. Factory and mock-only inspection API                                   */
/* ------------------------------------------------------------------------- */

/*
 * Create a simulated backend instance.  cfg == NULL uses defaults.
 * On success *out_backend points at backend-owned storage (freed by
 * ops->destroy(ctx)); on failure *out_backend is NULL.
 * Invalid config -> CHEVC_ERR_INVALID_ARGUMENT; allocation failure ->
 * CHEVC_ERR_NO_MEMORY.
 */
chevc_status cined5500_mock_backend_create(const cined5500_mock_backend_config *cfg,
                                           chevc_backend **out_backend);

typedef struct cined5500_mock_stats {
    uint32_t struct_size;
    uint32_t initialized;
    uint32_t completion_mode;
    uint32_t epoch;                 /* increments on every reset() */
    uint64_t logical_ticks;         /* increments once per poll/wait call (and via advance_ticks) */
    uint64_t calls_get_capabilities;
    uint64_t calls_init;
    uint64_t calls_load_firmware;
    uint64_t calls_alloc_buffer;
    uint64_t calls_free_buffer;
    uint64_t calls_alloc_frame;
    uint64_t calls_free_frame;
    uint64_t calls_map_surface;
    uint64_t calls_unmap_surface;
    uint64_t calls_submit;          /* every submit_task call that passed pointer/struct_size checks */
    uint64_t calls_poll;
    uint64_t calls_wait;
    uint64_t calls_cancel;
    uint64_t calls_reset;
    uint64_t tasks_accepted;
    uint64_t tasks_rejected_queue_full;
    uint64_t tasks_rejected_invalid;
    uint64_t tasks_submit_script_errors;
    uint64_t tasks_completed_ok;
    uint64_t tasks_completed_error;
    uint64_t tasks_cancelled;
    uint64_t completions_delivered;
    uint64_t stale_completions_dropped;          /* queued completions discarded by reset() (or destroy leak) */
    uint64_t stale_cancelled_completions_enqueued; /* late completions created by cancel + FLAG_CANCEL_LATE_COMPLETION */
    uint64_t stale_cancelled_completions_delivered; /* stale late completions actually popped by poll/wait */
    uint64_t wait_timeouts;                      /* wait_completion() returned CHEVC_ERR_TIMEOUT */
    uint64_t resets;
    uint64_t tasks_dropped_by_reset;             /* pending tasks discarded by reset() */
    uint64_t buffers_allocated;
    uint64_t buffers_freed;
    uint64_t surfaces_allocated;
    uint64_t surfaces_freed;
    uint64_t live_buffer_bytes;
    uint64_t live_surface_bytes;
    uint64_t synthetic_frames_rendered;
    uint64_t resolution_changes;    /* accepted task geometry/format differed from previous accepted task */
    uint32_t live_buffers;
    uint32_t live_surfaces;
    uint32_t mapped_surfaces;
    uint32_t pending_tasks;         /* accepted tasks waiting for ticks */
    uint32_t queued_completions;    /* completions waiting to be polled (includes stale late completions) */
    uint32_t peak_pending_tasks;
    uint32_t peak_live_buffers;
    uint32_t peak_live_surfaces;
    uint32_t last_task_width;
    uint32_t last_task_height;
    uint32_t last_completion_status;
    uint32_t trace_events_emitted;
    uint32_t reserved;
} cined5500_mock_stats;

chevc_status cined5500_mock_get_stats(void *ctx, cined5500_mock_stats *out_stats);

typedef struct cined5500_mock_surface_info {
    uint32_t struct_size;
    uint32_t surface_id;
    uint32_t width;
    uint32_t height;
    uint32_t chroma_format_idc;
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  mapped;
    uint8_t  rendered;              /* 1 after a successful completion rendered the synthetic pattern */
    uint32_t synthetic_seed;        /* seed derived from the completed task */
    uint32_t plane_size[3];         /* synthetic placeholder plane sizes in bytes (NOT pixel format semantics) */
    uint64_t synthetic_checksum;    /* FNV-1a 64 over synthetic placeholder bytes (0 before first render) */
    uint32_t ref_count;             /* outstanding task references currently held */
    uint32_t reserved;
} cined5500_mock_surface_info;

/* Look up a live surface by id (state inspection; mock-only API). */
chevc_status cined5500_mock_get_surface_info(void *ctx, uint32_t surface_id,
                                             cined5500_mock_surface_info *out_info);

/*
 * Advance the logical tick counter by `ticks` steps (bounded by
 * CINED5500_MOCK_HARD_MAX_WAIT_TICKS), completing any pending tasks whose
 * countdown reaches zero.  In SYNC mode this only advances logical_ticks.
 * *out_completed (optional) receives the number of tasks completed by this
 * call.  Returns CHEVC_OK / CHEVC_ERR_INVALID_ARGUMENT / CHEVC_ERR_STATE
 * (not initialized) / CHEVC_ERR_LIMIT_EXCEEDED (ticks > HARD_MAX_WAIT_TICKS).
 */
chevc_status cined5500_mock_advance_ticks(void *ctx, uint32_t ticks, uint32_t *out_completed);

/* ------------------------------------------------------------------------- */
/* 4. Mock-private trace command codes (>= 0x1000, backend-owned)            */
/* ------------------------------------------------------------------------- */
/*
 * Mock events use CHEVC_TRACE_KIND_BACKEND_EVENT with evidence
 * CHEVC_EVIDENCE_INFERRED (they describe simulator actions, not hardware).
 * The illustrative command-message event uses CHEVC_TRACE_KIND_PROTOCOL_CMD +
 * CHEVC_TRACE_CMD_DECODE_MSG (0x105) with evidence CHEVC_EVIDENCE_VERIFIED
 * because its wire layout is P1.3-confirmed; the bytes are SYNTHETIC trace
 * data and are never transmitted to any firmware/hardware.
 * value0/value1 conventions are documented in docs/protocol-model.md.
 */
#define CINED5500_MOCK_TRACE_CMD_INIT            0x1001u
#define CINED5500_MOCK_TRACE_CMD_CAPABILITIES    0x1002u
#define CINED5500_MOCK_TRACE_CMD_ALLOC_BUFFER    0x1003u
#define CINED5500_MOCK_TRACE_CMD_FREE_BUFFER     0x1004u
#define CINED5500_MOCK_TRACE_CMD_ALLOC_FRAME     0x1005u
#define CINED5500_MOCK_TRACE_CMD_FREE_FRAME      0x1006u
#define CINED5500_MOCK_TRACE_CMD_MAP_SURFACE     0x1007u
#define CINED5500_MOCK_TRACE_CMD_UNMAP_SURFACE   0x1008u
#define CINED5500_MOCK_TRACE_CMD_SUBMIT          0x1009u
#define CINED5500_MOCK_TRACE_CMD_COMPLETE        0x100Au
#define CINED5500_MOCK_TRACE_CMD_DELIVER         0x100Bu
#define CINED5500_MOCK_TRACE_CMD_CANCEL          0x100Cu
#define CINED5500_MOCK_TRACE_CMD_RESET           0x100Du
#define CINED5500_MOCK_TRACE_CMD_STALE_DROPPED   0x100Eu
#define CINED5500_MOCK_TRACE_CMD_FIRMWARE        0x100Fu
#define CINED5500_MOCK_TRACE_CMD_ERROR           0x1010u
#define CINED5500_MOCK_TRACE_CMD_TICK            0x1011u
#define CINED5500_MOCK_TRACE_CMD_DESTROY         0x1012u

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CINED5500_CINE_MOCK_BACKEND_H */
