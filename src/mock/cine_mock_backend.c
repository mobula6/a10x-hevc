/* SPDX-License-Identifier: MIT */
/*
 * cine_mock_backend.c -- EXPLICITLY SIMULATED cinehevc backend vtable.
 *
 * Host-memory mock buffers, synthetic placeholder surfaces with deterministic
 * pattern + FNV-1a 64 checksum, tick/synchronous completion queue, cancel /
 * reset / stale completion discard, scripted faults, statistics and trace
 * hook.  NEVER DEVA firmware, NEVER D5500 hardware, NEVER pixel decode.
 *
 * See include/cined5500/cine_mock_backend.h and docs/protocol-model.md.
 */

#include "../../include/cined5500/cine_mock_backend.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Internal record types                                                     */
/* ------------------------------------------------------------------------- */

typedef struct mock_buffer_rec {
    uint8_t  used;
    uint8_t  reserved0[3];
    uint32_t id;
    uint32_t kind;
    uint32_t flags;
    uint32_t alignment;
    uint64_t size;
    uint8_t *raw_ptr;   /* pointer returned by malloc (for free) */
    uint8_t *ptr;       /* aligned pointer exposed as host_ptr */
    uint32_t ref_count; /* outstanding tasks referencing this buffer */
    uint32_t reserved1;
} mock_buffer_rec;

typedef struct mock_surface_rec {
    uint8_t  used;
    uint8_t  mapped;
    uint8_t  mapped_access;
    uint8_t  rendered;
    uint32_t id;
    uint32_t width;
    uint32_t height;
    uint32_t chroma_format_idc;
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  reserved0[2];
    uint32_t format;
    uint32_t flags;
    uint32_t stride[3];
    uint32_t plane_size[3];
    uint32_t plane_rows[3];
    uint64_t plane_off[3];
    uint8_t *backing;
    uint64_t backing_bytes;
    uint32_t synthetic_seed;
    uint32_t ref_count;
    uint64_t synthetic_checksum;
} mock_surface_rec;

typedef struct mock_pending_task {
    uint8_t  used;
    uint8_t  is_idr;
    uint8_t  is_reference;
    uint8_t  output_flag;
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  chroma_format_idc;
    uint8_t  nal_unit_type;
    uint32_t task_id;
    uint32_t fence_id;
    uint32_t remaining_ticks; /* UINT32_MAX = stalled forever */
    int32_t  scripted_status;
    uint32_t scripted_error_detail;
    uint32_t scripted_flags_extra;
    uint32_t completion_origin;
    uint32_t epoch;
    uint64_t sequence;
    uint64_t user_tag;
    int32_t  poc;
    uint32_t width;
    uint32_t height;
    uint32_t input_buf_id;
    uint32_t output_surface_id;
    uint32_t ref_count;
    uint32_t ref_surface_ids[CHEVC_MAX_DPB_PICTURES];
} mock_pending_task;

typedef struct mock_completion_rec {
    uint8_t  valid;
    uint8_t  is_stale;
    uint8_t  reserved0[2];
    chevc_completion completion;
    uint32_t input_buf_id;
    uint32_t output_surface_id;
    uint32_t ref_count;
    uint32_t ref_surface_ids[CHEVC_MAX_DPB_PICTURES];
} mock_completion_rec;

typedef struct mock_ctx {
    struct chevc_backend handle; /* first member: handle.ctx == this */
    cined5500_mock_backend_config cfg;
    uint32_t initialized;
    uint32_t effective_max_pending;
    uint32_t allowed_origins_mask;
    uint32_t epoch;
    uint64_t logical_ticks;
    uint64_t trace_seq;
    uint64_t next_buffer_id;
    uint64_t next_surface_id;
    uint64_t cap_flags;
    chevc_trace_hook_fn trace_hook;
    void *trace_user;
    uint32_t has_last_task;
    uint32_t last_task_width;
    uint32_t last_task_height;
    uint32_t last_task_chroma;
    uint32_t last_task_bdl;
    uint32_t last_task_bdc;
    uint32_t pending_count;
    uint32_t completion_head;
    uint32_t completion_count;
    mock_buffer_rec buffers[CINED5500_MOCK_HARD_MAX_BUFFERS];
    mock_surface_rec surfaces[CINED5500_MOCK_HARD_MAX_SURFACES];
    mock_pending_task pending[CINED5500_MOCK_HARD_MAX_PENDING_TASKS];
    mock_completion_rec completions[CINED5500_MOCK_HARD_MAX_COMPLETIONS];
    cined5500_mock_stats st;
} mock_ctx;

static const chevc_backend_ops k_mock_ops;

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

static mock_ctx *ctx_from(void *ctx)
{
    return (mock_ctx *)ctx;
}

const char *cined5500_mock_boundary_statement(void)
{
    return "SIMULATED mock backend (cinehevc vtable): deterministic synthetic placeholder frames "
           "only; NOT DEVA firmware, NOT Apple D5500 hardware, no pixel decode; never claims "
           "D5500_HARDWARE origin.";
}

static uint32_t ring_slot(uint32_t head, uint32_t offset)
{
    return (head + offset) % CINED5500_MOCK_HARD_MAX_COMPLETIONS;
}

static void mock_emit(mock_ctx *c, uint32_t kind, uint32_t cmd_code, uint32_t task_id,
                      uint32_t fence_id, int32_t status, uint32_t evidence,
                      int64_t value0, int64_t value1, const uint8_t *detail, uint32_t detail_size)
{
    chevc_trace_event ev;
    if (c == NULL || c->trace_hook == NULL) {
        return;
    }
    memset(&ev, 0, sizeof(ev));
    ev.struct_size = (uint32_t)sizeof(ev);
    ev.kind = kind;
    ev.cmd_code = cmd_code;
    ev.task_id = task_id;
    ev.fence_id = fence_id;
    ev.status = status;
    ev.evidence = evidence;
    ev.sequence = ++c->trace_seq;
    ev.timestamp_ms = c->logical_ticks;
    ev.value0 = value0;
    ev.value1 = value1;
    ev.detail_size = detail_size;
    ev.detail = (detail_size != 0u) ? detail : NULL;
    c->st.trace_events_emitted++;
    c->trace_hook(c->trace_user, &ev);
}

static void mock_emit_simple(mock_ctx *c, uint32_t cmd_code, uint32_t task_id, uint32_t fence_id,
                             int32_t status, int64_t value0, int64_t value1)
{
    mock_emit(c, CHEVC_TRACE_KIND_BACKEND_EVENT, cmd_code, task_id, fence_id, status,
              CHEVC_EVIDENCE_INFERRED, value0, value1, NULL, 0u);
}

static void mock_emit_error(mock_ctx *c, uint32_t cmd_code, uint32_t task_id, uint32_t fence_id,
                            int32_t status, int64_t value0)
{
    mock_emit(c, CHEVC_TRACE_KIND_BACKEND_EVENT, cmd_code, task_id, fence_id, status,
              CHEVC_EVIDENCE_INFERRED, value0, 0, NULL, 0u);
}

static mock_buffer_rec *find_buffer_by_id(mock_ctx *c, uint32_t id)
{
    uint32_t i;
    if (id == 0u) {
        return NULL;
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_BUFFERS; i++) {
        if (c->buffers[i].used != 0u && c->buffers[i].id == id) {
            return &c->buffers[i];
        }
    }
    return NULL;
}

static mock_surface_rec *find_surface_by_id(mock_ctx *c, uint32_t id)
{
    uint32_t i;
    if (id == 0u) {
        return NULL;
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_SURFACES; i++) {
        if (c->surfaces[i].used != 0u && c->surfaces[i].id == id) {
            return &c->surfaces[i];
        }
    }
    return NULL;
}

/* Ownership check: descriptor must point at a live record owned by this ctx. */
static mock_buffer_rec *find_buffer_by_desc(mock_ctx *c, const chevc_buffer *d)
{
    uintptr_t h;
    uintptr_t base = (uintptr_t)&c->buffers[0];
    uintptr_t end = (uintptr_t)&c->buffers[CINED5500_MOCK_HARD_MAX_BUFFERS];
    mock_buffer_rec *rec;
    if (d == NULL || d->backend_handle == NULL) {
        return NULL;
    }
    h = (uintptr_t)d->backend_handle;
    if (h < base || h >= end || ((h - base) % sizeof(mock_buffer_rec)) != 0u) {
        return NULL;
    }
    rec = (mock_buffer_rec *)d->backend_handle;
    if (rec->used == 0u || rec->id == 0u || rec->id != d->id) {
        return NULL;
    }
    if (rec->kind != d->kind || rec->size != d->size) {
        return NULL;
    }
    if (rec->ptr == NULL || rec->ptr != d->host_ptr) {
        return NULL;
    }
    if (d->host_ptr_size != rec->size) {
        return NULL;
    }
    return rec;
}

static mock_surface_rec *find_surface_by_desc(mock_ctx *c, const chevc_surface *d)
{
    uintptr_t h;
    uintptr_t base = (uintptr_t)&c->surfaces[0];
    uintptr_t end = (uintptr_t)&c->surfaces[CINED5500_MOCK_HARD_MAX_SURFACES];
    mock_surface_rec *rec;
    if (d == NULL || d->backend_handle == NULL) {
        return NULL;
    }
    h = (uintptr_t)d->backend_handle;
    if (h < base || h >= end || ((h - base) % sizeof(mock_surface_rec)) != 0u) {
        return NULL;
    }
    rec = (mock_surface_rec *)d->backend_handle;
    if (rec->used == 0u || rec->id == 0u || rec->id != d->surface_id) {
        return NULL;
    }
    if (rec->width != d->width || rec->height != d->height) {
        return NULL;
    }
    if (rec->chroma_format_idc != d->chroma_format_idc) {
        return NULL;
    }
    if (rec->bit_depth_luma != d->bit_depth_luma || rec->bit_depth_chroma != d->bit_depth_chroma) {
        return NULL;
    }
    if (d->origin != (uint32_t)CHEVC_FRAME_ORIGIN_MOCK) {
        return NULL;
    }
    return rec;
}

static void release_refs(mock_ctx *c, uint32_t input_buf_id, uint32_t output_surface_id,
                         const uint32_t *ref_ids, uint32_t ref_count)
{
    uint32_t i;
    mock_buffer_rec *brec;
    mock_surface_rec *srec;
    if (input_buf_id != 0u) {
        brec = find_buffer_by_id(c, input_buf_id);
        if (brec != NULL && brec->ref_count > 0u) {
            brec->ref_count--;
        }
    }
    if (output_surface_id != 0u) {
        srec = find_surface_by_id(c, output_surface_id);
        if (srec != NULL && srec->ref_count > 0u) {
            srec->ref_count--;
        }
    }
    for (i = 0u; i < ref_count && i < CHEVC_MAX_DPB_PICTURES; i++) {
        srec = find_surface_by_id(c, ref_ids[i]);
        if (srec != NULL && srec->ref_count > 0u) {
            srec->ref_count--;
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Synthetic placeholder pattern (NOT decoded pixels)                        */
/* ------------------------------------------------------------------------- */

static uint8_t synth_pattern_byte(uint32_t seed, uint32_t plane, uint32_t x, uint32_t y)
{
    uint32_t v = seed * UINT32_C(0x9E3779B1);
    v ^= (plane + 1u) * UINT32_C(0x85EBCA77);
    v ^= (x + 1u) * UINT32_C(0xC2B2AE3D);
    v ^= (y + 1u) * UINT32_C(0x27D4EB2F);
    v ^= v >> 15;
    v *= UINT32_C(0x85EBCA77);
    v ^= v >> 13;
    v *= UINT32_C(0xC2B2AE3D);
    v ^= v >> 16;
    return (uint8_t)(v & 0xFFu);
}

static void surface_render_synthetic(mock_surface_rec *srec, uint32_t seed)
{
    uint64_t h = UINT64_C(0xCBF29CE484222325); /* FNV-1a 64 offset basis */
    uint32_t plane;
    uint32_t row;
    uint32_t col;

    /* fold geometry into the hash so identical byte streams with different
     * geometry still produce distinct checksums */
    h ^= ((uint64_t)srec->width << 32) | (uint64_t)srec->height;
    h ^= ((uint64_t)srec->chroma_format_idc << 16) |
         ((uint64_t)srec->bit_depth_luma << 8) | (uint64_t)srec->bit_depth_chroma;
    h *= UINT64_C(0x100000001B3); /* FNV-1a 64 prime */

    for (plane = 0u; plane < 3u; plane++) {
        for (row = 0u; row < srec->plane_rows[plane]; row++) {
            uint8_t *rowp = srec->backing + srec->plane_off[plane] +
                            (uint64_t)row * (uint64_t)srec->stride[plane];
            for (col = 0u; col < srec->stride[plane]; col++) {
                uint8_t b = synth_pattern_byte(seed, plane, col, row);
                rowp[col] = b;
                h ^= (uint64_t)b;
                h *= UINT64_C(0x100000001B3);
            }
        }
    }
    srec->synthetic_seed = seed;
    srec->synthetic_checksum = h;
    srec->rendered = 1u;
}

static uint32_t task_synthetic_seed(const mock_pending_task *t)
{
    uint32_t s = (uint32_t)(t->sequence & UINT64_C(0xFFFFFFFF)) ^ (uint32_t)(t->sequence >> 32);
    s ^= t->task_id * UINT32_C(0x9E3779B1);
    s ^= (uint32_t)t->poc * UINT32_C(0x85EBCA77);
    s ^= t->width * 257u;
    s ^= t->height * 65537u;
    return s;
}

/* ------------------------------------------------------------------------- */
/* Completion transition / tick engine                                       */
/* ------------------------------------------------------------------------- */

static void complete_pending_task(mock_ctx *c, uint32_t slot)
{
    mock_pending_task *t = &c->pending[slot];
    mock_completion_rec *cr;
    mock_surface_rec *srec;
    uint32_t out_slot = ring_slot(c->completion_head, c->completion_count);
    uint32_t flags = CHEVC_COMPLETION_FLAG_SIMULATED;
    int32_t status = t->scripted_status;
    uint32_t i;

    memset(&c->completions[out_slot], 0, sizeof(c->completions[out_slot]));
    cr = &c->completions[out_slot];
    cr->valid = 1u;
    cr->is_stale = 0u;

    if (status == CHEVC_OK) {
        if ((t->scripted_flags_extra & CHEVC_COMPLETION_FLAG_ERROR_DEGRADED) != 0u) {
            flags |= CHEVC_COMPLETION_FLAG_ERROR_DEGRADED;
        }
        if (t->output_flag != 0u) {
            flags |= CHEVC_COMPLETION_FLAG_OUTPUT;
        } else {
            flags |= CHEVC_COMPLETION_FLAG_NO_OUTPUT;
        }
    } else {
        flags |= CHEVC_COMPLETION_FLAG_NO_OUTPUT;
    }

    cr->completion.struct_size = (uint32_t)sizeof(chevc_completion);
    cr->completion.status = status;
    cr->completion.task_id = t->task_id;
    cr->completion.fence_id = t->fence_id;
    cr->completion.result_code = 0u; /* mock: not a firmware result code */
    cr->completion.fw_msg_id = 0u;
    cr->completion.flags = flags;
    cr->completion.surface_id = (status == CHEVC_OK && t->output_flag != 0u) ? t->output_surface_id : 0u;
    cr->completion.poc = t->poc;
    cr->completion.origin = t->completion_origin;
    cr->completion.error_detail = t->scripted_error_detail;
    cr->completion.origin_caps = c->cap_flags;
    cr->completion.user_tag = t->user_tag;
    cr->completion.sequence = t->sequence;
    cr->completion.timestamp_ms = c->logical_ticks;

    cr->input_buf_id = t->input_buf_id;
    cr->output_surface_id = t->output_surface_id;
    cr->ref_count = t->ref_count;
    for (i = 0u; i < t->ref_count && i < CHEVC_MAX_DPB_PICTURES; i++) {
        cr->ref_surface_ids[i] = t->ref_surface_ids[i];
    }

    if (status == CHEVC_OK && t->output_flag != 0u) {
        srec = find_surface_by_id(c, t->output_surface_id);
        if (srec != NULL) {
            surface_render_synthetic(srec, task_synthetic_seed(t));
            c->st.synthetic_frames_rendered++;
        }
    }

    if (status == CHEVC_OK) {
        c->st.tasks_completed_ok++;
    } else {
        c->st.tasks_completed_error++;
    }
    c->st.last_completion_status = (uint32_t)status;

    memset(t, 0, sizeof(*t));
    c->pending_count--;
    c->completion_count++;

    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_COMPLETE, cr->completion.task_id,
                     cr->completion.fence_id, status, (int64_t)cr->completion.task_id,
                     (int64_t)cr->completion.flags);
}

static uint32_t advance_ticks_internal(mock_ctx *c, uint32_t ticks)
{
    uint32_t completed = 0u;
    uint32_t i;
    uint32_t s;

    for (i = 0u; i < ticks; i++) {
        c->logical_ticks++;
        if (c->cfg.completion_mode != CINED5500_MOCK_COMPLETION_TICK) {
            continue;
        }
        for (s = 0u; s < CINED5500_MOCK_HARD_MAX_PENDING_TASKS; s++) {
            mock_pending_task *t = &c->pending[s];
            if (t->used == 0u) {
                continue;
            }
            if (t->remaining_ticks == UINT32_MAX) {
                continue; /* scripted stall */
            }
            if (t->remaining_ticks > 0u) {
                t->remaining_ticks--;
            }
            if (t->remaining_ticks == 0u) {
                complete_pending_task(c, s);
                completed++;
            }
        }
    }
    return completed;
}

static int pop_completion(mock_ctx *c, chevc_completion *out)
{
    mock_completion_rec *cr;
    if (c->completion_count == 0u) {
        return 0;
    }
    cr = &c->completions[c->completion_head];
    *out = cr->completion;
    out->struct_size = (uint32_t)sizeof(chevc_completion);
    release_refs(c, cr->input_buf_id, cr->output_surface_id, cr->ref_surface_ids, cr->ref_count);
    if (cr->is_stale != 0u) {
        c->st.stale_cancelled_completions_delivered++;
    }
    c->st.completions_delivered++;
    c->st.last_completion_status = (uint32_t)out->status;
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_DELIVER, out->task_id, out->fence_id, out->status,
                     (int64_t)out->task_id, (int64_t)out->flags);
    memset(cr, 0, sizeof(*cr));
    c->completion_head = ring_slot(c->completion_head, 1u);
    c->completion_count--;
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Config                                                                    */
/* ------------------------------------------------------------------------- */

void cined5500_mock_config_default(cined5500_mock_backend_config *out_cfg)
{
    if (out_cfg == NULL) {
        return;
    }
    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->struct_size = (uint32_t)sizeof(*out_cfg);
    out_cfg->completion_mode = CINED5500_MOCK_COMPLETION_SYNC;
    out_cfg->tick_delay = 1u;
    out_cfg->max_pending_tasks = CINED5500_MOCK_DEFAULT_PENDING_TASKS;
    out_cfg->max_buffers = CINED5500_MOCK_DEFAULT_BUFFERS;
    out_cfg->max_surfaces = CINED5500_MOCK_DEFAULT_SURFACES;
    out_cfg->max_buffer_bytes = CINED5500_MOCK_DEFAULT_BUFFER_BYTES;
    out_cfg->max_frame_dimension = CINED5500_MOCK_DEFAULT_FRAME_DIM;
    out_cfg->max_surface_bytes = CINED5500_MOCK_DEFAULT_SURFACE_BYTES;
    out_cfg->default_word_form = CINED5500_WORDS_7;
    out_cfg->flags = 0u;
    out_cfg->fault_count = 0u;
    out_cfg->firmware_policy = CINED5500_MOCK_FW_POLICY_HW_UNAVAILABLE;
}

static chevc_status validate_fault(const cined5500_mock_backend_config *n, const cined5500_mock_fault *f)
{
    if (f->kind == CINED5500_MOCK_FAULT_NONE) {
        return CHEVC_OK;
    }
    switch (f->kind) {
    case CINED5500_MOCK_FAULT_COMPLETE_STATUS:
        if (f->value >= 0) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        break;
    case CINED5500_MOCK_FAULT_SUBMIT_ERROR:
        if (f->value >= 0) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        break;
    case CINED5500_MOCK_FAULT_DELAY_TICKS:
        if (n->completion_mode != CINED5500_MOCK_COMPLETION_TICK) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        /* -1 (0xFFFFFFFF in two's complement) is the documented stall value;
         * other negative values are rejected. */
        if (f->value < 0 && f->value != -1) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        break;
    case CINED5500_MOCK_FAULT_BAD_ORIGIN:
        /* Only UNKNOWN (0) or MOCK (1) may be injected; the mock must never
         * produce D5500_HARDWARE (3) or SOFTWARE_REFERENCE (2). */
        if (f->value != 0 && f->value != 1) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        break;
    case CINED5500_MOCK_FAULT_DEGRADED_OK:
        break;
    default:
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    return CHEVC_OK;
}

static chevc_status normalize_config(const cined5500_mock_backend_config *in,
                                     cined5500_mock_backend_config *out)
{
    cined5500_mock_backend_config n;
    uint32_t i;

    cined5500_mock_config_default(&n);
    if (in->reserved0[0] != 0u || in->reserved0[1] != 0u || in->reserved0[2] != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (in->reserved1[0] != 0u || in->reserved1[1] != 0u || in->reserved1[2] != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (in->completion_mode != CINED5500_MOCK_COMPLETION_SYNC &&
        in->completion_mode != CINED5500_MOCK_COMPLETION_TICK) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    n.completion_mode = in->completion_mode;
    if (in->tick_delay != 0u) {
        n.tick_delay = in->tick_delay;
    }
    if (in->max_pending_tasks != 0u) {
        if (in->max_pending_tasks > CINED5500_MOCK_HARD_MAX_PENDING_TASKS) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        n.max_pending_tasks = in->max_pending_tasks;
    }
    if (in->max_buffers != 0u) {
        if (in->max_buffers > CINED5500_MOCK_HARD_MAX_BUFFERS) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        n.max_buffers = in->max_buffers;
    }
    if (in->max_surfaces != 0u) {
        if (in->max_surfaces > CINED5500_MOCK_HARD_MAX_SURFACES) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        n.max_surfaces = in->max_surfaces;
    }
    if (in->max_buffer_bytes != 0u) {
        if (in->max_buffer_bytes > CINED5500_MOCK_HARD_MAX_BUFFER_BYTES) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        n.max_buffer_bytes = in->max_buffer_bytes;
    }
    if (in->max_frame_dimension != 0u) {
        if (in->max_frame_dimension > CINED5500_MOCK_HARD_MAX_FRAME_DIM) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        n.max_frame_dimension = in->max_frame_dimension;
    }
    if (in->max_surface_bytes != 0u) {
        if (in->max_surface_bytes > CINED5500_MOCK_HARD_MAX_SURFACE_BYTES) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        n.max_surface_bytes = in->max_surface_bytes;
    }
    if (in->default_word_form != 0u) {
        if (in->default_word_form != CINED5500_WORDS_6 &&
            in->default_word_form != CINED5500_WORDS_7) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        n.default_word_form = in->default_word_form;
    }
    if ((in->flags & ~CINED5500_MOCK_KNOWN_FLAGS) != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    n.flags = in->flags;
    if (in->fault_count > CINED5500_MOCK_HARD_MAX_FAULTS) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    n.fault_count = in->fault_count;
    for (i = 0u; i < in->fault_count; i++) {
        chevc_status st;
        n.faults[i] = in->faults[i];
        st = validate_fault(&n, &n.faults[i]);
        if (st != CHEVC_OK) {
            return st;
        }
    }
    if (in->firmware_policy != CINED5500_MOCK_FW_POLICY_HW_UNAVAILABLE &&
        in->firmware_policy != CINED5500_MOCK_FW_POLICY_METADATA_ONLY) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    n.firmware_policy = in->firmware_policy;
    n.fw_declared_fw_id = in->fw_declared_fw_id;
    n.fw_declared_min_mtx_mem = in->fw_declared_min_mtx_mem;
    n.fw_declared_flags = in->fw_declared_flags;
    n.fw_declared_size_bytes = in->fw_declared_size_bytes;
    memcpy(n.fw_declared_sha256, in->fw_declared_sha256, 32u);
    memcpy(n.fw_declared_version, in->fw_declared_version, 32u);
    n.fw_declared_version[31] = '\0';
    *out = n;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Factory                                                                   */
/* ------------------------------------------------------------------------- */

chevc_status cined5500_mock_backend_create(const cined5500_mock_backend_config *cfg,
                                           chevc_backend **out_backend)
{
    cined5500_mock_backend_config norm;
    chevc_status st;
    mock_ctx *c;

    if (out_backend == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    *out_backend = NULL;
    if (cfg == NULL) {
        cined5500_mock_config_default(&norm);
    } else {
        if (cfg->struct_size != (uint32_t)sizeof(*cfg)) {
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        st = normalize_config(cfg, &norm);
        if (st != CHEVC_OK) {
            return st;
        }
    }

    c = (mock_ctx *)calloc(1u, sizeof(*c));
    if (c == NULL) {
        return CHEVC_ERR_NO_MEMORY;
    }
    c->cfg = norm;
    c->effective_max_pending = norm.max_pending_tasks;
    c->cap_flags = CHEVC_CAP_MOCK | CHEVC_CAP_ASYNC_COMPLETION | CHEVC_CAP_CANCEL |
                   CHEVC_CAP_RESET | CHEVC_CAP_TRACE | CHEVC_CAP_SURFACE_MAP;
    c->st.struct_size = (uint32_t)sizeof(c->st);
    c->st.completion_mode = norm.completion_mode;
    c->handle.struct_size = (uint32_t)sizeof(c->handle);
    c->handle.abi_version = (uint32_t)CHEVC_BACKEND_ABI_VERSION;
    c->handle.ctx = c;
    c->handle.ops = &k_mock_ops;
    *out_backend = &c->handle;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Capabilities / init / firmware                                            */
/* ------------------------------------------------------------------------- */

static chevc_status mock_get_capabilities(void *ctx, chevc_backend_caps *out_caps)
{
    mock_ctx *c = ctx_from(ctx);
    static const char k_detail[] =
        "SIMULATED: synthetic placeholder frames only; not D5500 hardware/firmware; no pixel decode";

    if (c == NULL || out_caps == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_get_capabilities++;

    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->struct_size = (uint32_t)sizeof(*out_caps);
    out_caps->abi_version = (uint32_t)CHEVC_BACKEND_ABI_VERSION;
    out_caps->cap_flags = c->cap_flags;
    out_caps->frame_origin = (uint32_t)CHEVC_FRAME_ORIGIN_MOCK;
    out_caps->max_pending_tasks = c->effective_max_pending;
    out_caps->max_frame_width = c->cfg.max_frame_dimension;
    out_caps->max_frame_height = c->cfg.max_frame_dimension;
    out_caps->max_dpb_pictures = CHEVC_MAX_DPB_PICTURES;
    out_caps->max_surfaces = c->cfg.max_surfaces;
    out_caps->max_bit_depth_luma = 10u;
    out_caps->max_bit_depth_chroma = 10u;
    out_caps->requires_firmware = 0u;
    out_caps->reserved0 = 0u;
    out_caps->device_id = 0u;
    memcpy(out_caps->name, "mock", 5u);
    memcpy(out_caps->detail, k_detail, sizeof(k_detail));

    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_CAPABILITIES, 0u, 0u, CHEVC_OK,
                     (int64_t)c->cap_flags, (int64_t)out_caps->frame_origin);
    return CHEVC_OK;
}

static chevc_status mock_init(void *ctx, const chevc_backend_init_params *params)
{
    mock_ctx *c = ctx_from(ctx);
    uint32_t mask;

    if (c == NULL || params == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_init++;
    if (params->struct_size != (uint32_t)sizeof(*params)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (params->abi_version != (uint32_t)CHEVC_BACKEND_ABI_VERSION) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (params->flags != 0u || params->reserved != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    mask = params->allowed_origins_mask;
    if (mask != 0u && (mask & (UINT32_C(1) << (unsigned)CHEVC_FRAME_ORIGIN_MOCK)) == 0u) {
        if ((mask & (UINT32_C(1) << (unsigned)CHEVC_FRAME_ORIGIN_D5500_HARDWARE)) != 0u) {
            return CHEVC_ERR_HW_UNAVAILABLE;
        }
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (c->initialized != 0u) {
        /* Idempotent init: keep existing state; adopt a newly supplied hook. */
        if (params->trace_hook != NULL) {
            c->trace_hook = params->trace_hook;
            c->trace_user = params->trace_user;
        }
        return CHEVC_OK;
    }
    c->allowed_origins_mask = mask;
    if (params->max_pending_tasks != 0u && params->max_pending_tasks < c->effective_max_pending) {
        c->effective_max_pending = params->max_pending_tasks;
    }
    if (params->trace_hook != NULL) {
        c->trace_hook = params->trace_hook;
        c->trace_user = params->trace_user;
    }
    c->initialized = 1u;
    c->st.initialized = 1u;
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_INIT, 0u, 0u, CHEVC_OK,
                     (int64_t)c->effective_max_pending, (int64_t)c->cfg.completion_mode);
    return CHEVC_OK;
}

static chevc_status mock_load_firmware(void *ctx, const chevc_firmware_request *request,
                                       chevc_firmware_info *out_info)
{
    mock_ctx *c = ctx_from(ctx);
    const uint32_t allowed = CHEVC_FW_FLAG_REQUIRE_SIZE | CHEVC_FW_FLAG_VERIFY_SHA256 |
                             CHEVC_FW_FLAG_REQUIRE_FW_ID | CHEVC_FW_FLAG_REQUIRE_MIN_MTX;
    uint32_t verified = 0u;
    int failed = 0;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_load_firmware++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (request == NULL || out_info == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->struct_size = (uint32_t)sizeof(*out_info);
    out_info->loaded = 0u;
    out_info->simulated = 1u;
    if (request->struct_size != (uint32_t)sizeof(*request)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (request->path == NULL || request->path[0] == '\0') {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if ((request->flags & ~allowed) != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (request->flags == 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }

    if (c->cfg.firmware_policy == CINED5500_MOCK_FW_POLICY_HW_UNAVAILABLE) {
        mock_emit(c, CHEVC_TRACE_KIND_FIRMWARE, CINED5500_MOCK_TRACE_CMD_FIRMWARE, 0u, 0u,
                  CHEVC_ERR_HW_UNAVAILABLE, CHEVC_EVIDENCE_INFERRED, 0, 0, NULL, 0u);
        return CHEVC_ERR_HW_UNAVAILABLE;
    }

    /* METADATA_ONLY: request->path is borrowed and NEVER opened, copied or
     * read.  Only in-memory mock-declared metadata is compared. */
    if ((request->flags & CHEVC_FW_FLAG_REQUIRE_SIZE) != 0u) {
        if (request->expected_size_bytes == 0u ||
            request->expected_size_bytes != c->cfg.fw_declared_size_bytes) {
            failed = 1;
        } else {
            verified |= CHEVC_FW_VERIFY_SIZE;
        }
    }
    if (failed == 0 && (request->flags & CHEVC_FW_FLAG_VERIFY_SHA256) != 0u) {
        if (memcmp(request->expected_sha256, c->cfg.fw_declared_sha256, 32u) != 0) {
            failed = 1;
        } else {
            verified |= CHEVC_FW_VERIFY_SHA256;
        }
    }
    if (failed == 0 && (request->flags & CHEVC_FW_FLAG_REQUIRE_FW_ID) != 0u) {
        if (request->expected_fw_id == 0u || request->expected_fw_id != c->cfg.fw_declared_fw_id) {
            failed = 1;
        } else {
            verified |= CHEVC_FW_VERIFY_FW_ID;
        }
    }
    if (failed == 0 && (request->flags & CHEVC_FW_FLAG_REQUIRE_MIN_MTX) != 0u) {
        if (request->expected_min_mtx_mem == 0u ||
            request->expected_min_mtx_mem != c->cfg.fw_declared_min_mtx_mem) {
            failed = 1;
        } else {
            verified |= CHEVC_FW_VERIFY_MIN_MTX_MEM;
        }
    }
    if (failed != 0) {
        out_info->verified = 0u;
        out_info->loaded = 0u;
        out_info->simulated = 1u;
        mock_emit(c, CHEVC_TRACE_KIND_FIRMWARE, CINED5500_MOCK_TRACE_CMD_FIRMWARE, 0u, 0u,
                  CHEVC_ERR_FIRMWARE, CHEVC_EVIDENCE_INFERRED, (int64_t)request->flags, 0,
                  NULL, 0u);
        return CHEVC_ERR_FIRMWARE;
    }

    /* Metadata accepted.  NOT loaded, NOT executed: loaded stays 0. */
    out_info->loaded = 0u;
    out_info->simulated = 1u;
    out_info->verified = verified;
    out_info->fw_id = c->cfg.fw_declared_fw_id;
    out_info->min_mtx_mem = c->cfg.fw_declared_min_mtx_mem;
    out_info->descriptor_flags = c->cfg.fw_declared_flags;
    out_info->size_bytes = c->cfg.fw_declared_size_bytes;
    memcpy(out_info->sha256, c->cfg.fw_declared_sha256, 32u);
    out_info->sha256_valid = ((verified & CHEVC_FW_VERIFY_SHA256) != 0u) ? 1u : 0u;
    memcpy(out_info->version, c->cfg.fw_declared_version, 32u);
    out_info->version[31] = '\0';
    mock_emit(c, CHEVC_TRACE_KIND_FIRMWARE, CINED5500_MOCK_TRACE_CMD_FIRMWARE, 0u, 0u,
              CHEVC_OK, CHEVC_EVIDENCE_INFERRED, (int64_t)verified, 0, NULL, 0u);
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Buffers                                                                   */
/* ------------------------------------------------------------------------- */

static chevc_status mock_alloc_buffer(void *ctx, const chevc_buffer_request *request,
                                      chevc_buffer *out_buffer)
{
    mock_ctx *c = ctx_from(ctx);
    uint32_t alignment;
    uint32_t slot = CINED5500_MOCK_HARD_MAX_BUFFERS;
    uint32_t i;
    uint32_t live_count = 0u;
    uint32_t id;
    uint8_t *raw;
    uint8_t *aligned;
    mock_buffer_rec *rec;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_alloc_buffer++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (request == NULL || out_buffer == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    /* out_buffer is only written on success so a rejected request never
     * clobbers a caller's existing descriptor. */
    if (request->struct_size != (uint32_t)sizeof(*request)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (request->size == 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (request->size > (uint64_t)c->cfg.max_buffer_bytes) {
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    switch (request->kind) {
    case CHEVC_BUFFER_KIND_INPUT_BITSTREAM:
    case CHEVC_BUFFER_KIND_SCRATCH:
    case CHEVC_BUFFER_KIND_COMMAND:
    case CHEVC_BUFFER_KIND_METADATA:
    case CHEVC_BUFFER_KIND_OTHER:
        break;
    default:
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    alignment = (request->alignment != 0u) ? request->alignment : CINED5500_MOCK_DEFAULT_ALIGNMENT;
    if (alignment > CINED5500_MOCK_MAX_ALIGNMENT || (alignment & (alignment - 1u)) != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_BUFFERS; i++) {
        if (c->buffers[i].used != 0u) {
            live_count++;
        } else if (slot == CINED5500_MOCK_HARD_MAX_BUFFERS) {
            slot = i;
        }
    }
    if (live_count >= c->cfg.max_buffers || slot == CINED5500_MOCK_HARD_MAX_BUFFERS) {
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    if (request->size > (uint64_t)(SIZE_MAX - (size_t)alignment)) {
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    raw = (uint8_t *)malloc((size_t)request->size + (size_t)alignment - 1u);
    if (raw == NULL) {
        return CHEVC_ERR_NO_MEMORY;
    }
    aligned = (uint8_t *)(((uintptr_t)raw + (uintptr_t)(alignment - 1u)) &
                          ~(uintptr_t)(alignment - 1u));
    memset(aligned, 0, (size_t)request->size);

    id = (uint32_t)(++c->next_buffer_id);
    if (id == 0u) {
        id = (uint32_t)(++c->next_buffer_id);
    }
    rec = &c->buffers[slot];
    memset(rec, 0, sizeof(*rec));
    rec->used = 1u;
    rec->id = id;
    rec->kind = request->kind;
    rec->flags = (request->flags & ~CHEVC_BUF_FLAG_DEVICE_VISIBLE) |
                 CHEVC_BUF_FLAG_HOST_WRITABLE | CHEVC_BUF_FLAG_HOST_READABLE |
                 CHEVC_BUF_FLAG_CONTIGUOUS;
    rec->alignment = alignment;
    rec->size = request->size;
    rec->raw_ptr = raw;
    rec->ptr = aligned;
    rec->ref_count = 0u;

    memset(out_buffer, 0, sizeof(*out_buffer));
    out_buffer->struct_size = (uint32_t)sizeof(*out_buffer);
    out_buffer->id = id;
    out_buffer->kind = rec->kind;
    out_buffer->flags = rec->flags;
    out_buffer->size = rec->size;
    out_buffer->device_addr = 0u; /* mock has no device address */
    out_buffer->host_ptr = rec->ptr;
    out_buffer->host_ptr_size = rec->size;
    out_buffer->backend_handle = rec;

    c->st.buffers_allocated++;
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_ALLOC_BUFFER, 0u, 0u, CHEVC_OK,
                     (int64_t)id, (int64_t)request->size);
    return CHEVC_OK;
}

static chevc_status mock_free_buffer(void *ctx, chevc_buffer *buffer)
{
    mock_ctx *c = ctx_from(ctx);
    mock_buffer_rec *rec;
    uint32_t id = 0u;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_free_buffer++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (buffer == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (buffer->struct_size != (uint32_t)sizeof(*buffer)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    rec = find_buffer_by_desc(c, buffer);
    if (rec == NULL) {
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_FREE_BUFFER, 0u, 0u,
                        CHEVC_ERR_INVALID_ARGUMENT, (int64_t)buffer->id);
        return CHEVC_ERR_INVALID_ARGUMENT; /* unknown / double free / foreign */
    }
    id = rec->id;
    if (rec->ref_count != 0u) {
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_FREE_BUFFER, 0u, 0u,
                        CHEVC_ERR_STATE, (int64_t)id);
        return CHEVC_ERR_STATE; /* still referenced by an outstanding task */
    }
    free(rec->raw_ptr);
    memset(rec, 0, sizeof(*rec));
    memset(buffer, 0, sizeof(*buffer));
    buffer->struct_size = (uint32_t)sizeof(*buffer);
    c->st.buffers_freed++;
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_FREE_BUFFER, 0u, 0u, CHEVC_OK, (int64_t)id, 0);
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Surfaces                                                                  */
/* ------------------------------------------------------------------------- */

static chevc_status mock_alloc_frame(void *ctx, const chevc_frame_request *request,
                                     chevc_surface *out_surface)
{
    mock_ctx *c = ctx_from(ctx);
    uint32_t slot = CINED5500_MOCK_HARD_MAX_SURFACES;
    uint32_t i;
    uint32_t live_count = 0u;
    uint32_t id;
    uint32_t stride[3];
    uint32_t rows[3];
    uint32_t psize[3];
    uint64_t poff[3];
    uint64_t total;
    uint8_t *backing;
    mock_surface_rec *rec;
    uint32_t sflags;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_alloc_frame++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (request == NULL || out_surface == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    /* out_surface is only written on success (see mock_alloc_buffer). */
    if (request->struct_size != (uint32_t)sizeof(*request)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (request->width == 0u || request->height == 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (request->width > c->cfg.max_frame_dimension ||
        request->height > c->cfg.max_frame_dimension) {
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    if (request->chroma_format_idc != 1u && request->chroma_format_idc != 3u) {
        return CHEVC_ERR_UNSUPPORTED;
    }
    if ((request->bit_depth_luma != 8u && request->bit_depth_luma != 10u) ||
        (request->bit_depth_chroma != 8u && request->bit_depth_chroma != 10u)) {
        return CHEVC_ERR_UNSUPPORTED;
    }
    if (request->format != 0u && request->format != (uint32_t)CHEVC_PIXFMT_PLACEHOLDER) {
        return CHEVC_ERR_UNSUPPORTED; /* mock only produces PLACEHOLDER surfaces */
    }
    if ((request->flags & ~(CHEVC_FRAME_REQUEST_FLAG_REFERENCE | CHEVC_FRAME_REQUEST_FLAG_OUTPUT)) != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }

    if (request->chroma_format_idc == 1u) {
        stride[0] = request->width;
        stride[1] = (request->width + 1u) / 2u;
        stride[2] = stride[1];
        rows[0] = request->height;
        rows[1] = (request->height + 1u) / 2u;
        rows[2] = rows[1];
    } else {
        stride[0] = request->width;
        stride[1] = request->width;
        stride[2] = request->width;
        rows[0] = request->height;
        rows[1] = request->height;
        rows[2] = request->height;
    }
    psize[0] = stride[0] * rows[0];
    psize[1] = stride[1] * rows[1];
    psize[2] = stride[2] * rows[2];
    poff[0] = 0u;
    poff[1] = (uint64_t)psize[0];
    poff[2] = (uint64_t)psize[0] + (uint64_t)psize[1];
    total = (uint64_t)psize[0] + (uint64_t)psize[1] + (uint64_t)psize[2];
    if (total == 0u || total > (uint64_t)c->cfg.max_surface_bytes) {
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    if (total > (uint64_t)SIZE_MAX) {
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }

    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_SURFACES; i++) {
        if (c->surfaces[i].used != 0u) {
            live_count++;
        } else if (slot == CINED5500_MOCK_HARD_MAX_SURFACES) {
            slot = i;
        }
    }
    if (live_count >= c->cfg.max_surfaces || slot == CINED5500_MOCK_HARD_MAX_SURFACES) {
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    backing = (uint8_t *)calloc(1u, (size_t)total);
    if (backing == NULL) {
        return CHEVC_ERR_NO_MEMORY;
    }

    id = (uint32_t)(++c->next_surface_id);
    if (id == 0u) {
        id = (uint32_t)(++c->next_surface_id);
    }
    rec = &c->surfaces[slot];
    memset(rec, 0, sizeof(*rec));
    rec->used = 1u;
    rec->id = id;
    rec->width = request->width;
    rec->height = request->height;
    rec->chroma_format_idc = request->chroma_format_idc;
    rec->bit_depth_luma = request->bit_depth_luma;
    rec->bit_depth_chroma = request->bit_depth_chroma;
    rec->format = (uint32_t)CHEVC_PIXFMT_PLACEHOLDER;
    sflags = CHEVC_SURFACE_FLAG_SYNTHETIC;
    if (request->is_reference != 0u || (request->flags & CHEVC_FRAME_REQUEST_FLAG_REFERENCE) != 0u) {
        sflags |= CHEVC_SURFACE_FLAG_REFERENCE;
    }
    if (request->is_output != 0u || (request->flags & CHEVC_FRAME_REQUEST_FLAG_OUTPUT) != 0u) {
        sflags |= CHEVC_SURFACE_FLAG_OUTPUT;
    }
    rec->flags = sflags;
    for (i = 0u; i < 3u; i++) {
        rec->stride[i] = stride[i];
        rec->plane_size[i] = psize[i];
        rec->plane_rows[i] = rows[i];
        rec->plane_off[i] = poff[i];
    }
    rec->backing = backing;
    rec->backing_bytes = total;
    rec->synthetic_seed = 0u;
    rec->synthetic_checksum = 0u;
    rec->rendered = 0u;
    rec->mapped = 0u;
    rec->mapped_access = 0u;
    rec->ref_count = 0u;

    memset(out_surface, 0, sizeof(*out_surface));
    out_surface->struct_size = (uint32_t)sizeof(*out_surface);
    out_surface->surface_id = id;
    out_surface->width = request->width;
    out_surface->height = request->height;
    out_surface->stride[0] = 0u; /* not CPU-visible until map_surface() */
    out_surface->stride[1] = 0u;
    out_surface->stride[2] = 0u;
    out_surface->plane_size[0] = 0u;
    out_surface->plane_size[1] = 0u;
    out_surface->plane_size[2] = 0u;
    out_surface->plane[0] = NULL;
    out_surface->plane[1] = NULL;
    out_surface->plane[2] = NULL;
    out_surface->format = (uint32_t)CHEVC_PIXFMT_PLACEHOLDER;
    out_surface->origin = (uint32_t)CHEVC_FRAME_ORIGIN_MOCK;
    out_surface->origin_caps = c->cap_flags;
    out_surface->flags = sflags;
    out_surface->bit_depth_luma = request->bit_depth_luma;
    out_surface->bit_depth_chroma = request->bit_depth_chroma;
    out_surface->chroma_format_idc = request->chroma_format_idc;
    out_surface->mapped = 0u;
    out_surface->device_addr = 0u;
    out_surface->backend_handle = rec;

    c->st.surfaces_allocated++;
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_ALLOC_FRAME, 0u, 0u, CHEVC_OK, (int64_t)id,
                     (int64_t)(((uint64_t)request->width << 32) | (uint64_t)request->height));
    return CHEVC_OK;
}

static void surface_clear_mapping_view(mock_surface_rec *rec, chevc_surface *surface)
{
    uint32_t i;
    rec->mapped = 0u;
    rec->mapped_access = 0u;
    rec->flags &= ~CHEVC_SURFACE_FLAG_MAPPED;
    if (surface != NULL) {
        surface->mapped = 0u;
        surface->flags &= ~CHEVC_SURFACE_FLAG_MAPPED;
        for (i = 0u; i < 3u; i++) {
            surface->plane[i] = NULL;
            surface->stride[i] = 0u;
            surface->plane_size[i] = 0u;
        }
    }
}

static chevc_status mock_free_frame(void *ctx, chevc_surface *surface)
{
    mock_ctx *c = ctx_from(ctx);
    mock_surface_rec *rec;
    uint32_t id = 0u;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_free_frame++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (surface == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (surface->struct_size != (uint32_t)sizeof(*surface)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    rec = find_surface_by_desc(c, surface);
    if (rec == NULL) {
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_FREE_FRAME, 0u, 0u,
                        CHEVC_ERR_INVALID_ARGUMENT, (int64_t)surface->surface_id);
        return CHEVC_ERR_INVALID_ARGUMENT; /* unknown / double free / foreign */
    }
    id = rec->id;
    if (rec->ref_count != 0u) {
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_FREE_FRAME, 0u, 0u,
                        CHEVC_ERR_STATE, (int64_t)id);
        return CHEVC_ERR_STATE; /* still referenced by an outstanding task */
    }
    free(rec->backing);
    memset(rec, 0, sizeof(*rec));
    memset(surface, 0, sizeof(*surface));
    surface->struct_size = (uint32_t)sizeof(*surface);
    c->st.surfaces_freed++;
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_FREE_FRAME, 0u, 0u, CHEVC_OK, (int64_t)id, 0);
    return CHEVC_OK;
}

static chevc_status mock_map_surface(void *ctx, chevc_surface *surface, chevc_surface_map *out_map)
{
    mock_ctx *c = ctx_from(ctx);
    mock_surface_rec *rec;
    uint32_t access;
    uint32_t i;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_map_surface++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (surface == NULL || out_map == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (surface->struct_size != (uint32_t)sizeof(*surface)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (out_map->struct_size != 0u && out_map->struct_size != (uint32_t)sizeof(*out_map)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    access = out_map->access;
    if (access != 1u && access != 2u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    rec = find_surface_by_desc(c, surface);
    if (rec == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (rec->mapped != 0u) {
        return CHEVC_ERR_STATE;
    }
    memset(out_map, 0, sizeof(*out_map));
    out_map->struct_size = (uint32_t)sizeof(*out_map);
    out_map->access = access;
    for (i = 0u; i < 3u; i++) {
        out_map->plane[i] = rec->backing + rec->plane_off[i];
        out_map->stride[i] = rec->stride[i];
        out_map->plane_size[i] = rec->plane_size[i];
        surface->plane[i] = out_map->plane[i];
        surface->stride[i] = rec->stride[i];
        surface->plane_size[i] = rec->plane_size[i];
    }
    rec->mapped = 1u;
    rec->mapped_access = access;
    rec->flags |= CHEVC_SURFACE_FLAG_MAPPED;
    surface->mapped = 1u;
    surface->flags |= CHEVC_SURFACE_FLAG_MAPPED;
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_MAP_SURFACE, 0u, 0u, CHEVC_OK,
                     (int64_t)rec->id, (int64_t)access);
    return CHEVC_OK;
}

static chevc_status mock_unmap_surface(void *ctx, chevc_surface *surface)
{
    mock_ctx *c = ctx_from(ctx);
    mock_surface_rec *rec;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_unmap_surface++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (surface == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (surface->struct_size != (uint32_t)sizeof(*surface)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    rec = find_surface_by_desc(c, surface);
    if (rec == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (rec->mapped == 0u) {
        return CHEVC_ERR_STATE; /* not mapped */
    }
    surface_clear_mapping_view(rec, surface);
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_UNMAP_SURFACE, 0u, 0u, CHEVC_OK,
                     (int64_t)rec->id, 0);
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Task submission                                                           */
/* ------------------------------------------------------------------------- */

static void emit_protocol_trace(mock_ctx *c, const chevc_task_desc *task)
{
    cined5500_subcmd_fields sc;
    cined5500_cmd_encode_params ep;
    cined5500_cmd_message cm;
    uint8_t wire[CINED5500_CMD_MAX_WIRE_BYTES];
    size_t wire_len = 0u;
    uint32_t kind_sel = 1u; /* raw kind 1 observed for HEVC slice sub-commands -> 0x81 */
    uint32_t word_form = c->cfg.default_word_form;
    uint32_t fence = task->fence_id;
    uint32_t channel = 0u;
    uint32_t n_sub = task->slice_count;
    uint32_t is_last;

    if (c->trace_hook == NULL) {
        return;
    }
    cined5500_subcmd_fields_init(&sc);
    cined5500_cmd_encode_params_init(&ep);

    if (task->hints.struct_size == (uint32_t)sizeof(chevc_cmd_trace_hints)) {
        const chevc_cmd_trace_hints *h = &task->hints;
        kind_sel = h->container_type;
        if (h->core_b25_known != 0u) {
            word_form = (h->core_b25_7word != 0u) ? CINED5500_WORDS_7 : CINED5500_WORDS_6;
        }
        sc.kind_selector = kind_sel;
        sc.f10 = h->f10;
        sc.f14 = h->f14;
        sc.f18 = h->f18;
        sc.f1c = (h->f1c != 0u) ? h->f1c : h->trans_id;
        sc.f30 = h->f30;
        sc.f34 = h->f34;
        sc.f80 = h->f80;
        fence = h->fence_id;
        channel = h->channel;
        if (h->subcmd_count != 0u) {
            n_sub = h->subcmd_count;
        }
    } else {
        sc.kind_selector = kind_sel;
    }

    is_last = (n_sub <= 1u) ? 1u : 0u;
    ep.subcmd_index = 0u;
    ep.fence_id = fence;
    ep.channel = channel;
    ep.ctx_value = 0u;   /* opaque helper 0x67d0b70 value: UNCONFIRMED; 0 placeholder */
    ep.caller_byte = 0u; /* arg x3 byte: caller does not supply it here */
    ep.word_form = (uint8_t)word_form;
    ep.is_last = (uint8_t)is_last;
    ep.apply_write_back = 0u; /* pure trace: no simulated subcmd memory is mutated */

    if (cined5500_cmd_encode(&sc, &ep, &cm) != CHEVC_OK) {
        return;
    }
    if (cined5500_cmd_serialize_le(&cm, wire, sizeof(wire), &wire_len) != CHEVC_OK) {
        return;
    }
    mock_emit(c, (uint32_t)CHEVC_TRACE_KIND_PROTOCOL_CMD, (uint32_t)CHEVC_TRACE_CMD_DECODE_MSG,
              task->task_id, task->fence_id, CHEVC_OK, (uint32_t)CHEVC_EVIDENCE_VERIFIED,
              (int64_t)cm.nwords, (int64_t)cm.msg_type, wire, (uint32_t)wire_len);
}

static const cined5500_mock_fault *find_fault(const mock_ctx *c, uint64_t call_index)
{
    uint32_t i;
    for (i = 0u; i < c->cfg.fault_count; i++) {
        const cined5500_mock_fault *f = &c->cfg.faults[i];
        if (f->kind != CINED5500_MOCK_FAULT_NONE && (uint64_t)f->at_submit_index == call_index) {
            return f;
        }
    }
    return NULL;
}

static chevc_status mock_submit_task(void *ctx, const chevc_task_desc *task)
{
    mock_ctx *c = ctx_from(ctx);
    const cined5500_mock_fault *fault;
    mock_buffer_rec *inrec;
    mock_surface_rec *outrec;
    mock_surface_rec *refrec;
    mock_pending_task *t;
    uint64_t call_index;
    uint32_t slot = CINED5500_MOCK_HARD_MAX_PENDING_TASKS;
    uint32_t i;
    uint32_t j;
    uint32_t delay;
    uint32_t origin = (uint32_t)CHEVC_FRAME_ORIGIN_MOCK;
    int32_t scripted_status = CHEVC_OK;
    uint32_t scripted_error_detail = 0u;
    uint32_t scripted_flags_extra = 0u;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (task == NULL || task->struct_size != (uint32_t)sizeof(*task)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    call_index = c->st.calls_submit;
    c->st.calls_submit++;

    /* ---- basic field validation ------------------------------------- */
    if (task->task_id == 0u || task->input == NULL || task->output_surface == NULL ||
        task->width == 0u || task->height == 0u ||
        task->ref_count > CHEVC_MAX_DPB_PICTURES ||
        task->input_format > (uint32_t)CHEVC_NAL_FORMAT_LENGTH_PREFIX_1) {
        c->st.tasks_rejected_invalid++;
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id,
                        CHEVC_ERR_INVALID_ARGUMENT, (int64_t)call_index);
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (task->hints.struct_size != 0u) {
        if (task->hints.struct_size != (uint32_t)sizeof(chevc_cmd_trace_hints)) {
            c->st.tasks_rejected_invalid++;
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        for (i = 0u; i < 15u; i++) {
            if (task->hints.reserved[i] != 0u) {
                c->st.tasks_rejected_invalid++;
                return CHEVC_ERR_INVALID_ARGUMENT;
            }
        }
        if (task->hints.core_b25_known > 1u || task->hints.core_b25_7word > 1u ||
            task->hints.last_subcommand_rule > 1u) {
            c->st.tasks_rejected_invalid++;
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
    }

    /* ---- scripted submit error (does not enqueue) ------------------- */
    fault = find_fault(c, call_index);
    if (fault != NULL && fault->kind == CINED5500_MOCK_FAULT_SUBMIT_ERROR) {
        c->st.tasks_submit_script_errors++;
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id,
                        fault->value, (int64_t)call_index);
        return (chevc_status)fault->value;
    }

    /* ---- queue capacity --------------------------------------------- */
    if (c->pending_count + c->completion_count >= c->effective_max_pending) {
        c->st.tasks_rejected_queue_full++;
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id,
                        CHEVC_ERR_QUEUE_FULL, (int64_t)call_index);
        return CHEVC_ERR_QUEUE_FULL;
    }

    /* ---- ownership and geometry checks ------------------------------ */
    inrec = find_buffer_by_desc(c, task->input);
    if (inrec == NULL || inrec->kind != CHEVC_BUFFER_KIND_INPUT_BITSTREAM ||
        task->input_size == 0u || (uint64_t)task->input_size > inrec->size) {
        c->st.tasks_rejected_invalid++;
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id,
                        CHEVC_ERR_INVALID_ARGUMENT, (int64_t)call_index);
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    outrec = find_surface_by_desc(c, task->output_surface);
    if (outrec == NULL) {
        c->st.tasks_rejected_invalid++;
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id,
                        CHEVC_ERR_INVALID_ARGUMENT, (int64_t)call_index);
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (task->chroma_format_idc != 1u && task->chroma_format_idc != 3u) {
        c->st.tasks_rejected_invalid++;
        return CHEVC_ERR_UNSUPPORTED;
    }
    if ((task->bit_depth_luma != 8u && task->bit_depth_luma != 10u) ||
        (task->bit_depth_chroma != 8u && task->bit_depth_chroma != 10u)) {
        c->st.tasks_rejected_invalid++;
        return CHEVC_ERR_UNSUPPORTED;
    }
    if (outrec->width != task->width || outrec->height != task->height ||
        outrec->chroma_format_idc != task->chroma_format_idc ||
        outrec->bit_depth_luma != task->bit_depth_luma ||
        outrec->bit_depth_chroma != task->bit_depth_chroma) {
        c->st.tasks_rejected_invalid++;
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id,
                        CHEVC_ERR_INVALID_ARGUMENT, (int64_t)call_index);
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (outrec->ref_count != 0u) {
        c->st.tasks_rejected_invalid++;
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id,
                        CHEVC_ERR_STATE, (int64_t)call_index);
        return CHEVC_ERR_STATE; /* output surface already referenced by another task */
    }
    for (i = 0u; i < task->ref_count; i++) {
        refrec = find_surface_by_desc(c, task->ref_surfaces[i]);
        if (refrec == NULL || refrec == outrec) {
            c->st.tasks_rejected_invalid++;
            mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id,
                            CHEVC_ERR_INVALID_ARGUMENT, (int64_t)call_index);
            return CHEVC_ERR_INVALID_ARGUMENT;
        }
        for (j = 0u; j < i; j++) {
            if (task->ref_surfaces[j] != NULL &&
                task->ref_surfaces[j]->surface_id == refrec->id) {
                c->st.tasks_rejected_invalid++;
                return CHEVC_ERR_INVALID_ARGUMENT; /* duplicate reference surface */
            }
        }
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_PENDING_TASKS; i++) {
        if (c->pending[i].used != 0u && c->pending[i].task_id == task->task_id) {
            c->st.tasks_rejected_invalid++;
            return CHEVC_ERR_INVALID_ARGUMENT; /* duplicate outstanding task_id */
        }
    }
    for (i = 0u; i < c->completion_count; i++) {
        const mock_completion_rec *cr = &c->completions[ring_slot(c->completion_head, i)];
        if (cr->valid != 0u && cr->completion.task_id == task->task_id) {
            c->st.tasks_rejected_invalid++;
            return CHEVC_ERR_INVALID_ARGUMENT; /* task_id still owns a queued completion */
        }
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_PENDING_TASKS; i++) {
        if (c->pending[i].used == 0u) {
            slot = i;
            break;
        }
    }
    if (slot == CINED5500_MOCK_HARD_MAX_PENDING_TASKS) {
        c->st.tasks_rejected_queue_full++;
        return CHEVC_ERR_QUEUE_FULL;
    }

    /* ---- apply scripted completion faults --------------------------- */
    delay = (c->cfg.completion_mode == CINED5500_MOCK_COMPLETION_TICK) ? c->cfg.tick_delay : 0u;
    if (fault != NULL) {
        switch (fault->kind) {
        case CINED5500_MOCK_FAULT_DELAY_TICKS:
            delay = (fault->value == -1) ? UINT32_MAX : (uint32_t)fault->value;
            break;
        case CINED5500_MOCK_FAULT_COMPLETE_STATUS:
            scripted_status = fault->value;
            scripted_error_detail = fault->aux;
            break;
        case CINED5500_MOCK_FAULT_DEGRADED_OK:
            scripted_status = CHEVC_OK;
            scripted_flags_extra = CHEVC_COMPLETION_FLAG_ERROR_DEGRADED;
            scripted_error_detail = fault->aux;
            break;
        case CINED5500_MOCK_FAULT_BAD_ORIGIN:
            origin = (uint32_t)fault->value;
            break;
        default:
            break;
        }
    }

    /* ---- accept: take references, fill pending record ---------------- */
    inrec->ref_count++;
    outrec->ref_count++;
    for (i = 0u; i < task->ref_count; i++) {
        refrec = find_surface_by_desc(c, task->ref_surfaces[i]);
        if (refrec != NULL) {
            refrec->ref_count++;
        }
    }
    t = &c->pending[slot];
    memset(t, 0, sizeof(*t));
    t->used = 1u;
    t->is_idr = task->is_idr;
    t->is_reference = task->is_reference;
    t->output_flag = task->output_flag;
    t->bit_depth_luma = task->bit_depth_luma;
    t->bit_depth_chroma = task->bit_depth_chroma;
    t->chroma_format_idc = task->chroma_format_idc;
    t->nal_unit_type = task->nal_unit_type;
    t->task_id = task->task_id;
    t->fence_id = task->fence_id;
    t->remaining_ticks = delay;
    t->scripted_status = scripted_status;
    t->scripted_error_detail = scripted_error_detail;
    t->scripted_flags_extra = scripted_flags_extra;
    t->completion_origin = origin;
    t->epoch = c->epoch;
    t->sequence = task->sequence;
    t->user_tag = task->user_tag;
    t->poc = task->poc;
    t->width = task->width;
    t->height = task->height;
    t->input_buf_id = inrec->id;
    t->output_surface_id = outrec->id;
    t->ref_count = task->ref_count;
    for (i = 0u; i < task->ref_count; i++) {
        t->ref_surface_ids[i] = task->ref_surfaces[i]->surface_id;
    }
    c->pending_count++;
    c->st.tasks_accepted++;
    if (c->pending_count > c->st.peak_pending_tasks) {
        c->st.peak_pending_tasks = c->pending_count;
    }

    if (c->has_last_task != 0u) {
        if (c->last_task_width != task->width || c->last_task_height != task->height ||
            c->last_task_chroma != task->chroma_format_idc ||
            c->last_task_bdl != task->bit_depth_luma ||
            c->last_task_bdc != task->bit_depth_chroma) {
            c->st.resolution_changes++;
        }
    }
    c->has_last_task = 1u;
    c->last_task_width = task->width;
    c->last_task_height = task->height;
    c->st.last_task_width = task->width;
    c->st.last_task_height = task->height;
    c->last_task_chroma = task->chroma_format_idc;
    c->last_task_bdl = task->bit_depth_luma;
    c->last_task_bdc = task->bit_depth_chroma;

    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_SUBMIT, task->task_id, task->fence_id, CHEVC_OK,
                     (int64_t)task->task_id,
                     (int64_t)(((uint64_t)task->width << 32) | (uint64_t)task->height));
    emit_protocol_trace(c, task);

    if (c->cfg.completion_mode == CINED5500_MOCK_COMPLETION_SYNC) {
        complete_pending_task(c, slot);
    }
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Completion polling / waiting                                              */
/* ------------------------------------------------------------------------- */

static chevc_status mock_poll_completion(void *ctx, chevc_completion *out_completion)
{
    mock_ctx *c = ctx_from(ctx);

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_poll++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (out_completion == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    (void)advance_ticks_internal(c, 1u);
    if (pop_completion(c, out_completion) == 0) {
        return CHEVC_AGAIN;
    }
    return CHEVC_OK;
}

static chevc_status mock_wait_completion(void *ctx, uint32_t timeout_ms, chevc_completion *out_completion)
{
    mock_ctx *c = ctx_from(ctx);
    uint32_t max_iters;
    uint32_t i;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_wait++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (out_completion == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (timeout_ms == 0u) {
        /* Behaves like poll_completion(): one bounded tick step. */
        (void)advance_ticks_internal(c, 1u);
        if (pop_completion(c, out_completion) == 0) {
            return CHEVC_AGAIN;
        }
        return CHEVC_OK;
    }
    if (c->completion_count > 0u) {
        (void)pop_completion(c, out_completion);
        return CHEVC_OK;
    }
    if (c->cfg.completion_mode != CINED5500_MOCK_COMPLETION_TICK) {
        c->st.wait_timeouts++;
        mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_ERROR, 0u, 0u, CHEVC_ERR_TIMEOUT,
                        (int64_t)timeout_ms);
        return CHEVC_ERR_TIMEOUT;
    }
    max_iters = timeout_ms;
    if (max_iters > CINED5500_MOCK_HARD_MAX_WAIT_TICKS) {
        max_iters = CINED5500_MOCK_HARD_MAX_WAIT_TICKS;
    }
    for (i = 0u; i < max_iters; i++) {
        (void)advance_ticks_internal(c, 1u);
        if (c->completion_count > 0u) {
            (void)pop_completion(c, out_completion);
            return CHEVC_OK;
        }
    }
    c->st.wait_timeouts++;
    mock_emit_error(c, CINED5500_MOCK_TRACE_CMD_ERROR, 0u, 0u, CHEVC_ERR_TIMEOUT,
                    (int64_t)timeout_ms);
    return CHEVC_ERR_TIMEOUT;
}

/* ------------------------------------------------------------------------- */
/* Cancel / reset / trace hook / destroy                                     */
/* ------------------------------------------------------------------------- */

static chevc_status mock_cancel_task(void *ctx, uint32_t task_id)
{
    mock_ctx *c = ctx_from(ctx);
    uint32_t i;
    mock_pending_task *t = NULL;
    uint32_t late_enqueued = 0u;
    uint32_t fence_id = 0u;
    int32_t poc = 0;
    uint64_t sequence = 0u;
    uint64_t user_tag = 0u;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_cancel++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (task_id == 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_PENDING_TASKS; i++) {
        if (c->pending[i].used != 0u && c->pending[i].task_id == task_id) {
            t = &c->pending[i];
            break;
        }
    }
    if (t == NULL) {
        mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_CANCEL, task_id, 0u, CHEVC_ERR_NOT_FOUND,
                         (int64_t)task_id, 0);
        return CHEVC_ERR_NOT_FOUND; /* unknown, already completed or already cancelled */
    }
    fence_id = t->fence_id;
    poc = t->poc;
    sequence = t->sequence;
    user_tag = t->user_tag;
    release_refs(c, t->input_buf_id, t->output_surface_id, t->ref_surface_ids, t->ref_count);
    memset(t, 0, sizeof(*t));
    c->pending_count--;
    c->st.tasks_cancelled++;

    if ((c->cfg.flags & CINED5500_MOCK_FLAG_CANCEL_LATE_COMPLETION) != 0u &&
        c->completion_count < CINED5500_MOCK_HARD_MAX_COMPLETIONS) {
        uint32_t out_slot = ring_slot(c->completion_head, c->completion_count);
        mock_completion_rec *cr = &c->completions[out_slot];
        memset(cr, 0, sizeof(*cr));
        cr->valid = 1u;
        cr->is_stale = 1u;
        cr->completion.struct_size = (uint32_t)sizeof(chevc_completion);
        cr->completion.status = CHEVC_ERR_CANCELLED;
        cr->completion.task_id = task_id;
        cr->completion.fence_id = fence_id;
        cr->completion.result_code = 0u;
        cr->completion.fw_msg_id = 0u;
        cr->completion.flags = CHEVC_COMPLETION_FLAG_SIMULATED | CHEVC_COMPLETION_FLAG_NO_OUTPUT;
        cr->completion.surface_id = 0u;
        cr->completion.poc = poc;
        cr->completion.origin = (uint32_t)CHEVC_FRAME_ORIGIN_MOCK;
        cr->completion.error_detail = 0u;
        cr->completion.origin_caps = c->cap_flags;
        cr->completion.user_tag = user_tag;
        cr->completion.sequence = sequence;
        cr->completion.timestamp_ms = c->logical_ticks;
        c->completion_count++;
        c->st.stale_cancelled_completions_enqueued++;
        late_enqueued = 1u;
    }
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_CANCEL, task_id, fence_id, CHEVC_OK,
                     (int64_t)task_id, (int64_t)late_enqueued);
    return CHEVC_OK;
}

static chevc_status mock_reset(void *ctx, uint32_t flags)
{
    mock_ctx *c = ctx_from(ctx);
    uint32_t i;
    uint32_t dropped_pending = 0u;
    uint32_t dropped_completions = 0u;

    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->st.calls_reset++;
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (flags != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_PENDING_TASKS; i++) {
        mock_pending_task *t = &c->pending[i];
        if (t->used == 0u) {
            continue;
        }
        release_refs(c, t->input_buf_id, t->output_surface_id, t->ref_surface_ids, t->ref_count);
        memset(t, 0, sizeof(*t));
        dropped_pending++;
    }
    for (i = 0u; i < c->completion_count; i++) {
        mock_completion_rec *cr = &c->completions[ring_slot(c->completion_head, i)];
        if (cr->valid != 0u) {
            release_refs(c, cr->input_buf_id, cr->output_surface_id, cr->ref_surface_ids,
                         cr->ref_count);
            dropped_completions++;
        }
        memset(cr, 0, sizeof(*cr));
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_COMPLETIONS; i++) {
        c->completions[i].valid = 0u;
    }
    c->pending_count = 0u;
    c->completion_count = 0u;
    c->completion_head = 0u;
    c->epoch++;
    c->st.epoch = c->epoch;
    c->st.resets++;
    c->st.tasks_dropped_by_reset += dropped_pending;
    c->st.stale_completions_dropped += dropped_completions;
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_RESET, 0u, 0u, CHEVC_OK,
                     (int64_t)dropped_pending, (int64_t)dropped_completions);
    if (dropped_completions > 0u) {
        mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_STALE_DROPPED, 0u, 0u, CHEVC_OK,
                         (int64_t)dropped_completions, 0);
    }
    return CHEVC_OK;
}

static chevc_status mock_set_trace_hook(void *ctx, chevc_trace_hook_fn hook, void *user_data)
{
    mock_ctx *c = ctx_from(ctx);
    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    c->trace_hook = hook;
    c->trace_user = (hook != NULL) ? user_data : NULL;
    return CHEVC_OK;
}

static void mock_destroy(void *ctx)
{
    mock_ctx *c = ctx_from(ctx);
    uint32_t i;
    int64_t live_bufs = 0;
    int64_t live_surfs = 0;

    if (c == NULL) {
        return;
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_BUFFERS; i++) {
        if (c->buffers[i].used != 0u) {
            live_bufs++;
            free(c->buffers[i].raw_ptr);
            c->buffers[i].raw_ptr = NULL;
            c->buffers[i].ptr = NULL;
            c->buffers[i].used = 0u;
        }
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_SURFACES; i++) {
        if (c->surfaces[i].used != 0u) {
            live_surfs++;
            free(c->surfaces[i].backing);
            c->surfaces[i].backing = NULL;
            c->surfaces[i].used = 0u;
        }
    }
    /* release any queued completions (stale accounting is not observable
     * after destroy; emit counts through the trace hook first) */
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_DESTROY, 0u, 0u, CHEVC_OK, live_bufs, live_surfs);
    free(c);
}

/* ------------------------------------------------------------------------- */
/* Mock-only inspection API                                                  */
/* ------------------------------------------------------------------------- */

static void refresh_stats(mock_ctx *c)
{
    uint32_t i;
    uint32_t live_buffers = 0u;
    uint32_t live_surfaces = 0u;
    uint32_t mapped_surfaces = 0u;
    uint64_t live_buffer_bytes = 0u;
    uint64_t live_surface_bytes = 0u;
    uint32_t peak_buffers = c->st.peak_live_buffers;
    uint32_t peak_surfaces = c->st.peak_live_surfaces;

    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_BUFFERS; i++) {
        if (c->buffers[i].used != 0u) {
            live_buffers++;
            live_buffer_bytes += c->buffers[i].size;
        }
    }
    for (i = 0u; i < CINED5500_MOCK_HARD_MAX_SURFACES; i++) {
        if (c->surfaces[i].used != 0u) {
            live_surfaces++;
            live_surface_bytes += c->surfaces[i].backing_bytes;
            if (c->surfaces[i].mapped != 0u) {
                mapped_surfaces++;
            }
        }
    }
    if (live_buffers > peak_buffers) {
        peak_buffers = live_buffers;
    }
    if (live_surfaces > peak_surfaces) {
        peak_surfaces = live_surfaces;
    }
    c->st.peak_live_buffers = peak_buffers;
    c->st.peak_live_surfaces = peak_surfaces;
    c->st.live_buffers = live_buffers;
    c->st.live_surfaces = live_surfaces;
    c->st.mapped_surfaces = mapped_surfaces;
    c->st.live_buffer_bytes = live_buffer_bytes;
    c->st.live_surface_bytes = live_surface_bytes;
    c->st.initialized = c->initialized;
    c->st.completion_mode = c->cfg.completion_mode;
    c->st.epoch = c->epoch;
    c->st.logical_ticks = c->logical_ticks;
    c->st.pending_tasks = c->pending_count;
    c->st.queued_completions = c->completion_count;
}

chevc_status cined5500_mock_get_stats(void *ctx, cined5500_mock_stats *out_stats)
{
    mock_ctx *c = ctx_from(ctx);
    if (c == NULL || out_stats == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    refresh_stats(c);
    c->st.struct_size = (uint32_t)sizeof(c->st);
    *out_stats = c->st;
    return CHEVC_OK;
}

chevc_status cined5500_mock_get_surface_info(void *ctx, uint32_t surface_id,
                                             cined5500_mock_surface_info *out_info)
{
    mock_ctx *c = ctx_from(ctx);
    mock_surface_rec *rec;
    if (c == NULL || out_info == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    rec = find_surface_by_id(c, surface_id);
    if (rec == NULL) {
        return CHEVC_ERR_NOT_FOUND;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->struct_size = (uint32_t)sizeof(*out_info);
    out_info->surface_id = rec->id;
    out_info->width = rec->width;
    out_info->height = rec->height;
    out_info->chroma_format_idc = rec->chroma_format_idc;
    out_info->bit_depth_luma = rec->bit_depth_luma;
    out_info->bit_depth_chroma = rec->bit_depth_chroma;
    out_info->mapped = rec->mapped;
    out_info->rendered = rec->rendered;
    out_info->synthetic_seed = rec->synthetic_seed;
    out_info->plane_size[0] = rec->plane_size[0];
    out_info->plane_size[1] = rec->plane_size[1];
    out_info->plane_size[2] = rec->plane_size[2];
    out_info->synthetic_checksum = rec->synthetic_checksum;
    out_info->ref_count = rec->ref_count;
    return CHEVC_OK;
}

chevc_status cined5500_mock_advance_ticks(void *ctx, uint32_t ticks, uint32_t *out_completed)
{
    mock_ctx *c = ctx_from(ctx);
    uint32_t completed;
    if (c == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (c->initialized == 0u) {
        return CHEVC_ERR_STATE;
    }
    if (ticks > CINED5500_MOCK_HARD_MAX_WAIT_TICKS) {
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    completed = advance_ticks_internal(c, ticks);
    if (out_completed != NULL) {
        *out_completed = completed;
    }
    mock_emit_simple(c, CINED5500_MOCK_TRACE_CMD_TICK, 0u, 0u, CHEVC_OK, (int64_t)ticks,
                     (int64_t)completed);
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Ops table                                                                 */
/* ------------------------------------------------------------------------- */

static const chevc_backend_ops k_mock_ops = {
    (uint32_t)sizeof(chevc_backend_ops),
    (uint32_t)CHEVC_BACKEND_ABI_VERSION,
    "mock",
    mock_get_capabilities,
    mock_init,
    mock_load_firmware,
    mock_alloc_buffer,
    mock_free_buffer,
    mock_alloc_frame,
    mock_free_frame,
    mock_map_surface,
    mock_unmap_surface,
    mock_submit_task,
    mock_poll_completion,
    mock_wait_completion,
    mock_cancel_task,
    mock_reset,
    mock_set_trace_hook,
    mock_destroy
};
