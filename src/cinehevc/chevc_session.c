/* SPDX-License-Identifier: MIT */
/*
 * chevc_session.c -- Host session state machine: input -> host task queue ->
 * backend vtable -> DPB -> output frame lifecycle, plus logical timeouts,
 * cancellation, recovery and tracing.
 *
 * The Host only reaches hardware-adjacent functionality through the frozen
 * backend vtable in cinehevc_backend.h.  It never decodes pixels itself.
 */
#include <stdlib.h>
#include <string.h>

#include "chevc_internal.h"

#define CHEVC_PEND_SLACK          4u     /* slack so finish_input can drain final AUs */
#define CHEVC_MAX_INFLIGHT_CAP    64u
#define CHEVC_MAX_QUEUED_CAP      1024u
#define CHEVC_MAX_OUTPUT_CAP      256u
#define CHEVC_MAX_HELD_FRAMES     64u

typedef struct chevc_task_rec {
    uint32_t task_id;
    uint32_t fence_id;
    uint32_t au_index;
    uint32_t slice_count;
    uint32_t slice_type;
    uint64_t sequence;
    int32_t  poc;
    uint8_t  nal_unit_type;
    uint8_t  is_idr;
    uint8_t  is_irap;
    uint8_t  is_bla;
    uint8_t  is_cra;
    uint8_t  no_output_of_prior_pics_flag;
    uint8_t  is_reference;
    uint8_t  output_flag;
    uint32_t width;                 /* visible/display luma width (conformance cropped) */
    uint32_t height;                /* visible/display luma height (conformance cropped) */
    uint32_t pic_width_in_luma_samples;   /* coded pre-crop luma width */
    uint32_t pic_height_in_luma_samples;  /* coded pre-crop luma height */
    uint32_t conf_win_left_offset;
    uint32_t conf_win_right_offset;
    uint32_t conf_win_top_offset;
    uint32_t conf_win_bottom_offset;
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  chroma_format_idc;
    uint8_t  conformance_window_flag;
    uint8_t  sub_width_c;
    uint8_t  sub_height_c;
    uint16_t reserved0;
    uint32_t sps_max_num_reorder_pics;
    chevc_rps rps;
    uint8_t *au_bytes;
    uint32_t au_size;

    uint8_t  in_use;       /* inflight slot in use (pending ring ignores this) */
    uint8_t  has_input_buf;
    uint8_t  has_surface;
    uint8_t  has_dpb_slot;
    chevc_buffer input_buf;
    chevc_surface surface;
    uint32_t dpb_slot;
    uint64_t submitted_at_ms;
} chevc_task_rec;

typedef struct chevc_surface_entry {
    uint8_t  in_use;
    uint8_t  has_dpb_slot;
    uint32_t dpb_slot;
    chevc_surface surface;
} chevc_surface_entry;

typedef struct chevc_slot_meta {
    uint8_t  valid;
    uint8_t  is_keyframe;
    uint8_t  is_idr;
    uint8_t  is_reference;
    uint8_t  degraded;
    uint8_t  bit_depth_luma;
    uint8_t  bit_depth_chroma;
    uint8_t  chroma_format_idc;
    uint32_t width;                 /* visible/display luma width */
    uint32_t height;                /* visible/display luma height */
    uint32_t pic_width_in_luma_samples;
    uint32_t pic_height_in_luma_samples;
    uint32_t conf_win_left_offset;
    uint32_t conf_win_right_offset;
    uint32_t conf_win_top_offset;
    uint32_t conf_win_bottom_offset;
    uint8_t  conformance_window_flag;
    uint8_t  sub_width_c;
    uint8_t  sub_height_c;
    uint8_t  reserved_geom;
    uint32_t task_id;
    uint32_t epoch;
    uint64_t sequence;
    uint64_t completion_order;
    uint32_t origin;
    uint64_t origin_caps;
} chevc_slot_meta;

typedef struct chevc_outq_entry {
    uint32_t frame_id;
    uint32_t dpb_slot;
    uint32_t surface_id;
    uint32_t task_id;
    uint32_t poc;
    uint32_t flags;
    uint32_t epoch;
    uint32_t reserved;
    uint64_t sequence;
} chevc_outq_entry;

typedef struct chevc_held_entry {
    uint8_t  in_use;
    uint32_t frame_id;
    uint32_t dpb_slot;
    uint32_t surface_id;
} chevc_held_entry;

/*
 * Deferred backend free records (HOST-1).
 *
 * A backend may still hold references to an input buffer or output surface
 * after Host leaves ERROR (for example when a completion is already queued
 * in the backend for a sibling task and free_buffer()/free_frame() return
 * CHEVC_ERR_STATE / CHEVC_ERR_NOT_FOUND).  Such descriptors are retained
 * here verbatim and retried after backend->reset(), which releases backend
 * completion references, in chevc_session_recover() and
 * chevc_session_destroy().  The capacity is a strict upper bound:
 * 2 * max_inflight (buffer + surface per in-flight task) +
 * 2 * CHEVC_MAX_SURFACES (surface table entries) + slack.
 */
#define CHEVC_DEFERRED_FREE_CAP  (4u * CHEVC_MAX_INFLIGHT_CAP + 2u * CHEVC_MAX_SURFACES + 16u)
#define CHEVC_DEFERRED_KIND_BUFFER  1u
#define CHEVC_DEFERRED_KIND_SURFACE 2u

typedef struct chevc_deferred_free {
    uint8_t  kind;
    uint8_t  reserved[3];
    uint32_t reserved2;
    chevc_buffer buffer;
    chevc_surface surface;
} chevc_deferred_free;

struct chevc_session {
    chevc_host_config cfg;      /* deep-enough copy: backend pointer, callbacks, label */
    const chevc_backend *backend;
    chevc_limits limits;
    uint32_t state;
    chevc_backend_caps caps;
    int backend_initialized;
    int firmware_loaded;
    int trace_enabled;
    chevc_parser *parser;
    chevc_dpb *dpb;
    uint32_t max_inflight;
    uint32_t max_queued;
    uint32_t max_output_frames;
    uint32_t task_timeout_ms;
    uint32_t epoch;
    uint32_t next_task_id;
    uint32_t next_frame_id;
    uint32_t next_fence;
    uint64_t next_sequence;
    uint64_t now_ms;
    uint64_t completion_seq;
    uint64_t expected_emit_order;
    int eos_completed;
    int has_error;
    chevc_error_event last_error;

    chevc_task_rec *pending;
    uint32_t pend_cap;
    uint32_t pend_head;
    uint32_t pend_count;
    chevc_task_rec *inflight;
    uint32_t inflight_cap;

    chevc_surface_entry surfaces[CHEVC_MAX_SURFACES];
    chevc_slot_meta slot_meta[CHEVC_MAX_SURFACES];

    chevc_outq_entry *outq;
    uint32_t outq_cap;
    uint32_t outq_head;
    uint32_t outq_count;

    chevc_held_entry held[CHEVC_MAX_HELD_FRAMES];
    uint32_t held_count;

    chevc_deferred_free deferred[CHEVC_DEFERRED_FREE_CAP];
    uint32_t deferred_count;

    chevc_session_stats stats;
};

static void session_enter_error(chevc_session *s, chevc_status status, uint32_t stage,
                                uint32_t task_id, uint32_t fence_id, int64_t poc,
                                uint32_t detail, const char *msg);
static void session_release_inflight(chevc_session *s, uint32_t idx, int cancel_backend);
static void session_reap_surfaces(chevc_session *s);

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

static void pump_result_init(chevc_pump_result *r)
{
    if (r != NULL) {
        memset(r, 0, sizeof(*r));
        r->struct_size = (uint32_t)sizeof(*r);
    }
}

static uint32_t session_inflight_count(const chevc_session *s)
{
    uint32_t i;
    uint32_t n = 0;
    for (i = 0; i < s->inflight_cap; i++)
        if (s->inflight[i].in_use)
            n++;
    return n;
}

static chevc_surface_entry *session_find_surface(chevc_session *s, uint32_t surface_id)
{
    uint32_t i;
    for (i = 0; i < CHEVC_MAX_SURFACES; i++) {
        if (s->surfaces[i].in_use && s->surfaces[i].surface.surface_id == surface_id)
            return &s->surfaces[i];
    }
    return NULL;
}

/*
 * Deferred-release helpers (HOST-1): release backend buffers/surfaces without
 * losing descriptors whose free fails because the backend still references
 * them.  A descriptor is only cleared from the caller once the backend
 * accepted the free OR a verbatim copy is safely recorded in the deferred
 * list.  The deferred list is drained after backend->reset() in recover and
 * destroy.
 */
static int session_defer_buffer(chevc_session *s, const chevc_buffer *buf)
{
    uint32_t i;

    if (buf->id == 0u)
        return 1;
    for (i = 0; i < s->deferred_count; i++) {
        if (s->deferred[i].kind == CHEVC_DEFERRED_KIND_BUFFER &&
            s->deferred[i].buffer.id == buf->id)
            return 1; /* already queued */
    }
    if (s->deferred_count >= CHEVC_DEFERRED_FREE_CAP)
        return 0;
    memset(&s->deferred[s->deferred_count], 0, sizeof(s->deferred[0]));
    s->deferred[s->deferred_count].kind = CHEVC_DEFERRED_KIND_BUFFER;
    s->deferred[s->deferred_count].buffer = *buf;
    s->deferred_count++;
    return 1;
}

static int session_defer_surface(chevc_session *s, const chevc_surface *surf)
{
    uint32_t i;

    if (surf->surface_id == 0u)
        return 1;
    for (i = 0; i < s->deferred_count; i++) {
        if (s->deferred[i].kind == CHEVC_DEFERRED_KIND_SURFACE &&
            s->deferred[i].surface.surface_id == surf->surface_id)
            return 1; /* already queued */
    }
    if (s->deferred_count >= CHEVC_DEFERRED_FREE_CAP)
        return 0;
    memset(&s->deferred[s->deferred_count], 0, sizeof(s->deferred[0]));
    s->deferred[s->deferred_count].kind = CHEVC_DEFERRED_KIND_SURFACE;
    s->deferred[s->deferred_count].surface = *surf;
    s->deferred_count++;
    return 1;
}

static chevc_status session_free_buffer_tracked(chevc_session *s, chevc_buffer *buf)
{
    const chevc_backend_ops *ops = s->backend->ops;
    chevc_status st;

    if (buf->id == 0u) {
        memset(buf, 0, sizeof(*buf));
        return CHEVC_OK;
    }
    if (ops->free_buffer == NULL) {
        memset(buf, 0, sizeof(*buf));
        return CHEVC_OK;
    }
    st = ops->free_buffer(s->backend->ctx, buf);
    if (st == CHEVC_OK) {
        memset(buf, 0, sizeof(*buf));
        return CHEVC_OK;
    }
    if (session_defer_buffer(s, buf)) {
        memset(buf, 0, sizeof(*buf));
        return CHEVC_OK;
    }
    /* Deferred list exhausted (cannot happen under the capacity bound):
     * leave the descriptor with the caller for a later retry. */
    return st;
}

static chevc_status session_free_surface_tracked(chevc_session *s, chevc_surface *surf)
{
    const chevc_backend_ops *ops = s->backend->ops;
    chevc_status st;

    if (surf->surface_id == 0u) {
        memset(surf, 0, sizeof(*surf));
        return CHEVC_OK;
    }
    if (ops->free_frame == NULL) {
        memset(surf, 0, sizeof(*surf));
        return CHEVC_OK;
    }
    st = ops->free_frame(s->backend->ctx, surf);
    if (st == CHEVC_OK) {
        memset(surf, 0, sizeof(*surf));
        return CHEVC_OK;
    }
    if (session_defer_surface(s, surf)) {
        memset(surf, 0, sizeof(*surf));
        return CHEVC_OK;
    }
    return st;
}

/* Retry deferred frees after backend->reset() released backend references. */
static void session_flush_deferred(chevc_session *s)
{
    const chevc_backend_ops *ops = s->backend->ops;
    void *ctx = s->backend->ctx;
    uint32_t i;
    uint32_t keep = 0;

    for (i = 0; i < s->deferred_count; i++) {
        chevc_deferred_free *d = &s->deferred[i];
        chevc_status st = CHEVC_ERR_STATE;

        if (d->kind == CHEVC_DEFERRED_KIND_BUFFER && ops->free_buffer != NULL)
            st = ops->free_buffer(ctx, &d->buffer);
        else if (d->kind == CHEVC_DEFERRED_KIND_SURFACE && ops->free_frame != NULL)
            st = ops->free_frame(ctx, &d->surface);
        if (st != CHEVC_OK) {
            if (keep != i)
                s->deferred[keep] = *d;
            keep++;
        }
    }
    if (keep < s->deferred_count)
        memset(&s->deferred[keep], 0, (size_t)(s->deferred_count - keep) * sizeof(s->deferred[0]));
    s->deferred_count = keep;
}

static int session_is_reference_nal(uint8_t nal_unit_type)
{
    /* H.265 sub-layer non-reference VCL types: 0,2,4,6,8 (TRAIL_N, TSA_N,
     * STSA_N, RADL_N, RASL_N). */
    if (nal_unit_type <= 8u && (nal_unit_type & 1u) == 0u)
        return 0;
    return 1;
}

static void session_trace(chevc_session *s, uint32_t kind, uint32_t cmd_code,
                          uint32_t task_id, uint32_t fence_id, int32_t status,
                          int64_t v0, int64_t v1)
{
    chevc_trace_event ev;

    if (s == NULL || !s->trace_enabled || s->cfg.trace_hook == NULL)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.struct_size = (uint32_t)sizeof(ev);
    ev.kind = kind;
    ev.cmd_code = cmd_code;
    ev.task_id = task_id;
    ev.fence_id = fence_id;
    ev.status = status;
    ev.evidence = (uint32_t)chevc_trace_cmd_evidence(cmd_code);
    ev.sequence = s->next_sequence;
    ev.timestamp_ms = s->now_ms;
    ev.value0 = v0;
    ev.value1 = v1;
    s->cfg.trace_hook(s->cfg.trace_user, &ev);
}

static void session_set_state(chevc_session *s, uint32_t new_state)
{
    if (s->state == new_state)
        return;
    s->state = new_state;
    session_trace(s, CHEVC_TRACE_KIND_HOST_STATE, CHEVC_TRACE_CMD_HOST_FEED, 0, 0, CHEVC_OK,
                  (int64_t)new_state, 0);
}

static void session_record_error(chevc_session *s, chevc_status status, uint32_t stage,
                                 uint32_t task_id, uint32_t fence_id, int64_t poc,
                                 uint32_t detail, const char *msg)
{
    uint32_t i;

    memset(&s->last_error, 0, sizeof(s->last_error));
    s->last_error.struct_size = (uint32_t)sizeof(s->last_error);
    s->last_error.status = (int32_t)status;
    s->last_error.stage = stage;
    s->last_error.task_id = task_id;
    s->last_error.fence_id = fence_id;
    s->last_error.poc = poc;
    s->last_error.timestamp_ms = s->now_ms;
    s->last_error.detail_code = detail;
    if (msg != NULL) {
        for (i = 0; i + 1u < sizeof(s->last_error.message); i++) {
            if (msg[i] == '\0')
                break;
            s->last_error.message[i] = msg[i];
        }
    }
    s->has_error = 1;
}

static void session_cancel_pending(chevc_session *s)
{
    while (s->pend_count > 0u) {
        chevc_task_rec *t = &s->pending[s->pend_head];
        uint32_t tid = t->task_id;
        uint32_t fid = t->fence_id;
        if (t->has_input_buf) {
            if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
                t->has_input_buf = 0;
        }
        if (t->has_surface) {
            chevc_surface_entry *se = session_find_surface(s, t->surface.surface_id);
            if (session_free_surface_tracked(s, &t->surface) == CHEVC_OK) {
                if (se != NULL)
                    memset(se, 0, sizeof(*se));
                t->has_surface = 0;
            }
        }
        free(t->au_bytes);
        memset(t, 0, sizeof(*t));
        s->pend_head = (s->pend_head + 1u) % s->pend_cap;
        s->pend_count--;
        s->stats.tasks_cancelled++;
        session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_CANCEL, tid, fid,
                      CHEVC_ERR_CANCELLED, 0, 0);
    }
}

/*
 * Release all host/backend resources of an inflight task (it is undecoded).
 * Frees that the backend cannot complete yet (queued sibling completions may
 * still reference the buffer/surface) are parked in the deferred list and
 * retried after backend->reset().  The task record is only cleared when every
 * descriptor was either released or safely deferred.
 */
static void session_release_inflight(chevc_session *s, uint32_t idx, int cancel_backend)
{
    chevc_task_rec *t = &s->inflight[idx];
    const chevc_backend_ops *ops = s->backend->ops;
    void *ctx = s->backend->ctx;
    int pending = 0;

    if (!t->in_use)
        return;
    if (cancel_backend && ops->cancel_task != NULL)
        (void)ops->cancel_task(ctx, t->task_id);
    if (t->has_input_buf) {
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        else
            pending = 1;
    }
    free(t->au_bytes);
    t->au_bytes = NULL;
    if (t->has_dpb_slot) {
        chevc_dpb_abort_reservation(s->dpb, t->dpb_slot);
        if (t->dpb_slot < CHEVC_MAX_SURFACES)
            memset(&s->slot_meta[t->dpb_slot], 0, sizeof(s->slot_meta[t->dpb_slot]));
        t->has_dpb_slot = 0;
    }
    if (t->has_surface) {
        chevc_surface_entry *se = session_find_surface(s, t->surface.surface_id);
        if (session_free_surface_tracked(s, &t->surface) == CHEVC_OK) {
            if (se != NULL)
                memset(se, 0, sizeof(*se));
            t->has_surface = 0;
        } else {
            pending = 1;
        }
    }
    if (pending)
        return; /* keep remaining descriptors + in_use for a retry after reset */
    memset(t, 0, sizeof(*t));
}

static void session_enter_error(chevc_session *s, chevc_status status, uint32_t stage,
                                uint32_t task_id, uint32_t fence_id, int64_t poc,
                                uint32_t detail, const char *msg)
{
    uint32_t i;

    if (s->state != CHEVC_SESSION_ERROR) {
        s->state = CHEVC_SESSION_ERROR;
        session_trace(s, CHEVC_TRACE_KIND_HOST_ERROR, CHEVC_TRACE_CMD_HOST_ERROR, task_id,
                      fence_id, status, (int64_t)stage, (int64_t)status);
    }
    session_record_error(s, status, stage, task_id, fence_id, poc, detail, msg);
    session_cancel_pending(s);
    for (i = 0; i < s->inflight_cap; i++) {
        if (s->inflight[i].in_use) {
            session_release_inflight(s, i, 1);
            s->stats.tasks_cancelled++;
        }
    }
    session_reap_surfaces(s);
}

static chevc_status session_fail_parser(chevc_session *s, chevc_status st)
{
    if (st == CHEVC_OK)
        st = CHEVC_ERR_INVALID_BITSTREAM;
    session_enter_error(s, st, CHEVC_STAGE_BITSTREAM, 0, 0, INT64_MIN, 0,
                        st == CHEVC_ERR_LIMIT_EXCEEDED ? "parser limit exceeded" : "invalid bitstream");
    return st;
}

/* Free surfaces whose DPB slot no longer exists (or was reused). */
static void session_reap_surfaces(chevc_session *s)
{
    chevc_dpb_state dpst;
    uint32_t i;

    if (chevc_dpb_get_state(s->dpb, &dpst) != CHEVC_OK)
        return;
    for (i = 0; i < CHEVC_MAX_SURFACES; i++) {
        chevc_surface_entry *se = &s->surfaces[i];
        int free_it = 0;

        if (!se->in_use)
            continue;
        if (se->has_dpb_slot && se->dpb_slot < CHEVC_MAX_SURFACES &&
            dpst.slots[se->dpb_slot].in_use &&
            dpst.slots[se->dpb_slot].surface_id == se->surface.surface_id) {
            continue; /* still owned by a live DPB slot */
        }
        free_it = 1;
        if (free_it) {
            if (session_free_surface_tracked(s, &se->surface) == CHEVC_OK)
                memset(se, 0, sizeof(*se));
        }
    }
}

static chevc_status session_bump_outputs(chevc_session *s, uint32_t flush,
                                         chevc_pump_result *res, int *out_drained)
{
    if (out_drained != NULL)
        *out_drained = 0;
    for (;;) {
        chevc_dpb_output o;
        chevc_status st;
        chevc_surface_entry *se;
        chevc_slot_meta *meta;
        chevc_outq_entry *e;

        if (s->outq_count >= s->outq_cap)
            return CHEVC_OK; /* output queue backpressure */
        st = chevc_dpb_next_output(s->dpb, flush, &o);
        if (st == CHEVC_AGAIN)
            return CHEVC_OK;
        if (st == CHEVC_END_OF_STREAM) {
            if (out_drained != NULL)
                *out_drained = 1;
            return CHEVC_OK;
        }
        if (st != CHEVC_OK)
            return st;
        se = session_find_surface(s, o.surface_id);
        if (se == NULL)
            return CHEVC_ERR_PROTOCOL;
        meta = &s->slot_meta[o.slot_index];
        e = &s->outq[(s->outq_head + s->outq_count) % s->outq_cap];
        memset(e, 0, sizeof(*e));
        e->frame_id = s->next_frame_id++;
        if (s->next_frame_id == 0u)
            s->next_frame_id = 1u;
        e->dpb_slot = o.slot_index;
        e->surface_id = o.surface_id;
        e->task_id = o.task_id;
        e->poc = (uint32_t)o.poc;
        e->sequence = meta->sequence;
        e->epoch = meta->epoch;
        e->flags = 0;
        if (meta->is_keyframe)
            e->flags |= CHEVC_FRAME_FLAG_KEYFRAME;
        if (meta->is_idr)
            e->flags |= CHEVC_FRAME_FLAG_IDR;
        if (meta->is_reference)
            e->flags |= CHEVC_FRAME_FLAG_REFERENCE;
        if (meta->degraded)
            e->flags |= CHEVC_FRAME_FLAG_DEGRADED;
        if (o.flags & CHEVC_DPB_OUTPUT_FLAG_EOS_FLUSH)
            e->flags |= CHEVC_FRAME_FLAG_EOS_FLUSH;
        if (meta->epoch > 0u)
            e->flags |= CHEVC_FRAME_FLAG_AFTER_RECOVERY;
        s->outq_count++;
        if (res != NULL)
            res->frames_output_ready++;
        if (meta->completion_order != s->expected_emit_order)
            s->stats.reorder_bumps++;
        s->expected_emit_order = meta->completion_order + 1u;
        session_trace(s, CHEVC_TRACE_KIND_HOST_FRAME, CHEVC_TRACE_CMD_HOST_FRAME_OUT,
                      e->task_id, 0, CHEVC_OK, (int64_t)e->frame_id, (int64_t)o.poc);
    }
}

/* ------------------------------------------------------------------------- */
/* Completion processing                                                     */
/* ------------------------------------------------------------------------- */

static chevc_status session_process_completion(chevc_session *s, const chevc_completion *comp,
                                               chevc_pump_result *res)
{
    uint32_t i;
    uint32_t idx = 0xFFFFFFFFu;
    chevc_task_rec *t;
    chevc_status st;
    if (res != NULL)
        res->completions_processed++;
    for (i = 0; i < s->inflight_cap; i++) {
        if (s->inflight[i].in_use && s->inflight[i].task_id == comp->task_id) {
            idx = i;
            break;
        }
    }
    if (idx == 0xFFFFFFFFu) {
        /* Late/unknown completion (cancelled or reset task): discard by task_id. */
        session_trace(s, CHEVC_TRACE_KIND_BACKEND_EVENT, CHEVC_TRACE_CMD_HOST_COMPLETION,
                      comp->task_id, comp->fence_id, CHEVC_ERR_NOT_FOUND, 0, 0);
        return CHEVC_OK;
    }
    t = &s->inflight[idx];

    if (comp->status != (int32_t)CHEVC_OK) {
        chevc_status cst = (comp->status < 0) ? (chevc_status)comp->status : CHEVC_ERR_BACKEND_FAILURE;
        uint32_t tid = t->task_id, fid = t->fence_id;
        int32_t poc = t->poc;
        uint32_t detail = comp->result_code ? comp->result_code : comp->error_detail;
        session_release_inflight(s, idx, 0);
        s->stats.tasks_failed++;
        if (res != NULL)
            res->tasks_failed++;
        session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_COMPLETION, tid, fid,
                      cst, (int64_t)comp->result_code, (int64_t)comp->fw_msg_id);
        session_enter_error(s, cst, CHEVC_STAGE_BACKEND, tid, fid, (int64_t)poc, detail,
                            "task completion reported failure");
        return cst;
    }
    if (comp->origin != s->caps.frame_origin) {
        uint32_t tid = t->task_id, fid = t->fence_id;
        int32_t poc = t->poc;
        session_release_inflight(s, idx, 0);
        s->stats.tasks_failed++;
        if (res != NULL)
            res->tasks_failed++;
        session_enter_error(s, CHEVC_ERR_ORIGIN_VIOLATION, CHEVC_STAGE_BACKEND, tid, fid,
                            (int64_t)poc, comp->origin, "completion origin does not match backend capabilities");
        return CHEVC_ERR_ORIGIN_VIOLATION;
    }
    if (comp->surface_id != 0u && comp->surface_id != t->surface.surface_id) {
        uint32_t tid = t->task_id, fid = t->fence_id;
        int32_t poc = t->poc;
        session_release_inflight(s, idx, 0);
        s->stats.tasks_failed++;
        if (res != NULL)
            res->tasks_failed++;
        session_enter_error(s, CHEVC_ERR_PROTOCOL, CHEVC_STAGE_BACKEND, tid, fid, (int64_t)poc,
                            comp->surface_id, "completion surface_id mismatch");
        return CHEVC_ERR_PROTOCOL;
    }
    st = chevc_dpb_mark_decoded(s->dpb, t->dpb_slot);
    if (st != CHEVC_OK) {
        uint32_t tid = t->task_id, fid = t->fence_id;
        int32_t poc = t->poc;
        session_release_inflight(s, idx, 0);
        s->stats.tasks_failed++;
        if (res != NULL)
            res->tasks_failed++;
        session_enter_error(s, CHEVC_ERR_PROTOCOL, CHEVC_STAGE_DPB, tid, fid, (int64_t)poc, 0,
                            "mark_decoded failed");
        return CHEVC_ERR_PROTOCOL;
    }
    if (t->dpb_slot < CHEVC_MAX_SURFACES) {
        chevc_slot_meta *meta = &s->slot_meta[t->dpb_slot];
        if ((comp->flags & (CHEVC_COMPLETION_FLAG_ERROR_DEGRADED | CHEVC_COMPLETION_FLAG_FAULT)) != 0u)
            meta->degraded = 1;
        meta->completion_order = s->completion_seq++;
    }
    if (t->has_input_buf) {
        /* Tracked release: if the backend reports the buffer is still in use
         * the descriptor is queued in the deferred list, never dropped. */
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
    }
    free(t->au_bytes);
    t->au_bytes = NULL;
    s->stats.tasks_completed++;
    s->stats.frames_decoded++;
    if (res != NULL)
        res->frames_decoded++;
    session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_COMPLETION, t->task_id,
                  t->fence_id, CHEVC_OK, (int64_t)comp->result_code, (int64_t)comp->fw_msg_id);
    /* Clear the inflight slot but keep surface + DPB slot ownership with the DPB. */
    memset(t, 0, sizeof(*t));
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Dispatch                                                                  */
/* ------------------------------------------------------------------------- */

static chevc_status session_dispatch_front(chevc_session *s, uint64_t now_ms,
                                           chevc_pump_result *res, int *out_retry)
{
    chevc_task_rec *t = &s->pending[s->pend_head];
    const chevc_backend_ops *ops = s->backend->ops;
    void *ctx = s->backend->ctx;
    chevc_dpb_state dpst;
    chevc_status st;
    chevc_buffer buf;
    chevc_surface surf;
    chevc_dpb_picture_req dreq;
    chevc_frame_request freq;
    chevc_buffer_request breq;
    chevc_task_desc desc;
    const chevc_surface *refs[CHEVC_MAX_DPB_PICTURES];
    uint32_t ref_count = 0;
    uint32_t slot = 0;
    int se_idx = -1;
    int inflight_idx = -1;
    uint32_t i;
    uint32_t pass;

    *out_retry = 0;

    /* 1. Resolve reference surfaces from the current DPB (before begin_picture). */
    st = chevc_dpb_get_state(s->dpb, &dpst);
    if (st != CHEVC_OK) {
        session_enter_error(s, CHEVC_ERR_STATE, CHEVC_STAGE_DPB, t->task_id, t->fence_id,
                            (int64_t)t->poc, 0, "DPB state unavailable");
        return CHEVC_ERR_STATE;
    }
    for (pass = 0; pass < 2u; pass++) {
        uint32_t n = (pass == 0u) ? t->rps.num_negative_pics : t->rps.num_positive_pics;
        const chevc_rps_entry *arr = (pass == 0u) ? t->rps.negative : t->rps.positive;

        for (i = 0; i < n; i++) {
            int64_t target;
            uint32_t best_slot = CHEVC_MAX_SURFACES;
            uint32_t best_task = 0;
            uint32_t k;
            chevc_surface_entry *se;

            if (!arr[i].used_by_curr_pic)
                continue;
            target = (int64_t)t->poc + (int64_t)arr[i].delta_poc;
            for (k = 0; k < CHEVC_MAX_SURFACES && k < dpst.capacity_slots; k++) {
                const chevc_dpb_slot_info *sl = &dpst.slots[k];
                if (!sl->in_use || !sl->decoded || (int64_t)sl->poc != target)
                    continue;
                if (best_slot == CHEVC_MAX_SURFACES || sl->task_id >= best_task) {
                    best_slot = k;
                    best_task = sl->task_id;
                }
            }
            if (best_slot == CHEVC_MAX_SURFACES) {
                int pending_ref = 0;
                for (k = 0; k < CHEVC_MAX_SURFACES && k < dpst.capacity_slots; k++) {
                    const chevc_dpb_slot_info *sl = &dpst.slots[k];
                    if (sl->in_use && !sl->decoded && (int64_t)sl->poc == target) {
                        pending_ref = 1;
                        break;
                    }
                }
                if (pending_ref) {
                    /* Reference picture is still being decoded in flight: wait. */
                    *out_retry = 1;
                    return CHEVC_OK;
                }
                session_enter_error(s, CHEVC_ERR_STATE, CHEVC_STAGE_DPB, t->task_id, t->fence_id,
                                    (int64_t)t->poc, 0, "missing reference picture for RPS");
                return CHEVC_ERR_STATE;
            }
            se = session_find_surface(s, dpst.slots[best_slot].surface_id);
            if (se == NULL) {
                session_enter_error(s, CHEVC_ERR_STATE, CHEVC_STAGE_DPB, t->task_id, t->fence_id,
                                    (int64_t)t->poc, 0, "reference surface not found");
                return CHEVC_ERR_STATE;
            }
            if (ref_count < CHEVC_MAX_DPB_PICTURES)
                refs[ref_count++] = &se->surface;
        }
    }

    /*
     * 1b. Apply the reorder depth of this task's SPS snapshot and the RPS
     * reference marking of this picture before reserving its DPB slot: older
     * references that are not part of the current RPS are released now
     * (H.265 RPS reference picture marking timing), which frees storage for
     * the current picture at full DPB capacity.
     */
    chevc_dpb_set_reorder(s->dpb, t->sps_max_num_reorder_pics);
    st = chevc_dpb_apply_rps(s->dpb, t->poc, &t->rps);
    if (st != CHEVC_OK) {
        session_enter_error(s, st, CHEVC_STAGE_DPB, t->task_id, t->fence_id, (int64_t)t->poc, 0,
                            "RPS reference marking failed");
        return st;
    }

    /* 2. Allocate input buffer and copy the canonical AU bytes. */
    memset(&breq, 0, sizeof(breq));
    breq.struct_size = (uint32_t)sizeof(breq);
    breq.kind = CHEVC_BUFFER_KIND_INPUT_BITSTREAM;
    breq.flags = CHEVC_BUF_FLAG_HOST_WRITABLE | CHEVC_BUF_FLAG_HOST_READABLE;
    breq.alignment = 0;
    breq.size = t->au_size;
    breq.label = "au";
    memset(&buf, 0, sizeof(buf));
    st = ops->alloc_buffer(ctx, &breq, &buf);
    if (st != CHEVC_OK) {
        session_enter_error(s, st, CHEVC_STAGE_BACKEND, t->task_id, t->fence_id, (int64_t)t->poc,
                            0, "alloc_buffer failed");
        return st;
    }
    if (buf.id == 0u || buf.host_ptr == NULL || buf.host_ptr_size < (uint64_t)t->au_size) {
        if (buf.id != 0u)
            (void)session_free_buffer_tracked(s, &buf);
        session_enter_error(s, CHEVC_ERR_PROTOCOL, CHEVC_STAGE_BACKEND, t->task_id, t->fence_id,
                            (int64_t)t->poc, 0, "backend returned unusable input buffer");
        return CHEVC_ERR_PROTOCOL;
    }
    memcpy(buf.host_ptr, t->au_bytes, (size_t)t->au_size);
    t->input_buf = buf;
    t->has_input_buf = 1;

    /* 3. Allocate the output/reference surface. */
    memset(&freq, 0, sizeof(freq));
    freq.struct_size = (uint32_t)sizeof(freq);
    freq.width = t->width;              /* visible/display size (conformance cropped) */
    freq.height = t->height;
    freq.chroma_format_idc = t->chroma_format_idc;
    freq.bit_depth_luma = t->bit_depth_luma;
    freq.bit_depth_chroma = t->bit_depth_chroma;
    freq.is_reference = t->is_reference;
    freq.is_output = t->output_flag;
    freq.format = 0;
    freq.flags = (t->is_reference ? CHEVC_FRAME_REQUEST_FLAG_REFERENCE : 0u) |
                 (t->output_flag ? CHEVC_FRAME_REQUEST_FLAG_OUTPUT : 0u);
    freq.size_hint = 0;
    /* Coded pre-crop dimensions for backends that size CTB-aligned scratch. */
    freq.pic_width_in_luma_samples = t->pic_width_in_luma_samples;
    freq.pic_height_in_luma_samples = t->pic_height_in_luma_samples;
    memset(&surf, 0, sizeof(surf));
    st = ops->alloc_frame(ctx, &freq, &surf);
    if (st != CHEVC_OK) {
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        session_enter_error(s, st, CHEVC_STAGE_BACKEND, t->task_id, t->fence_id, (int64_t)t->poc,
                            0, "alloc_frame failed");
        return st;
    }
    if (surf.surface_id == 0u || surf.origin != s->caps.frame_origin) {
        chevc_status ost = (surf.surface_id == 0u) ? CHEVC_ERR_PROTOCOL : CHEVC_ERR_ORIGIN_VIOLATION;
        uint32_t bad_origin = surf.origin;
        if (surf.surface_id != 0u)
            (void)session_free_surface_tracked(s, &surf);
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        session_enter_error(s, ost, CHEVC_STAGE_BACKEND, t->task_id, t->fence_id, (int64_t)t->poc,
                            bad_origin, "alloc_frame origin/surface violation");
        return ost;
    }
    for (i = 0; i < CHEVC_MAX_SURFACES; i++) {
        if (!s->surfaces[i].in_use) {
            se_idx = (int)i;
            break;
        }
    }
    if (se_idx < 0) {
        (void)session_free_surface_tracked(s, &surf);
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        session_enter_error(s, CHEVC_ERR_LIMIT_EXCEEDED, CHEVC_STAGE_DPB, t->task_id, t->fence_id,
                            (int64_t)t->poc, 0, "surface table exhausted");
        return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    memset(&s->surfaces[se_idx], 0, sizeof(s->surfaces[se_idx]));
    s->surfaces[se_idx].in_use = 1;
    s->surfaces[se_idx].surface = surf;

    /* 4. Reserve the DPB slot. */
    memset(&dreq, 0, sizeof(dreq));
    dreq.struct_size = (uint32_t)sizeof(dreq);
    dreq.surface_id = surf.surface_id;
    dreq.task_id = t->task_id;
    dreq.poc = t->poc;
    dreq.nal_unit_type = t->nal_unit_type;
    dreq.is_idr = t->is_idr;
    dreq.is_irap = t->is_irap;
    dreq.is_bla = t->is_bla;
    dreq.is_cra = t->is_cra;
    dreq.no_output_of_prior_pics_flag = t->no_output_of_prior_pics_flag;
    dreq.is_reference = t->is_reference;
    dreq.needed_for_output = t->output_flag;
    dreq.output_flag = t->output_flag;
    st = chevc_dpb_begin_picture(s->dpb, &dreq, &slot);
    if (st == CHEVC_ERR_LIMIT_EXCEEDED) {
        /* DPB full: undo allocation and retry after outputs are released. */
        memset(&s->surfaces[se_idx], 0, sizeof(s->surfaces[se_idx]));
        (void)session_free_surface_tracked(s, &surf);
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        *out_retry = 1;
        return CHEVC_OK;
    }
    if (st != CHEVC_OK) {
        memset(&s->surfaces[se_idx], 0, sizeof(s->surfaces[se_idx]));
        (void)session_free_surface_tracked(s, &surf);
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        session_enter_error(s, st, CHEVC_STAGE_DPB, t->task_id, t->fence_id, (int64_t)t->poc, 0,
                            "dpb_begin_picture failed");
        return st;
    }
    s->surfaces[se_idx].dpb_slot = slot;
    s->surfaces[se_idx].has_dpb_slot = 1;
    t->surface = surf;
    t->has_surface = 1;
    t->dpb_slot = slot;
    t->has_dpb_slot = 1;
    {
        chevc_slot_meta *meta = &s->slot_meta[slot];
        memset(meta, 0, sizeof(*meta));
        meta->valid = 1;
        meta->is_keyframe = (t->is_idr || t->is_irap) ? 1u : 0u;
        meta->is_idr = t->is_idr;
        meta->is_reference = t->is_reference;
        meta->degraded = 0;
        meta->bit_depth_luma = t->bit_depth_luma;
        meta->bit_depth_chroma = t->bit_depth_chroma;
        meta->chroma_format_idc = t->chroma_format_idc;
        meta->width = t->width;
        meta->height = t->height;
        meta->pic_width_in_luma_samples = t->pic_width_in_luma_samples;
        meta->pic_height_in_luma_samples = t->pic_height_in_luma_samples;
        meta->conf_win_left_offset = t->conf_win_left_offset;
        meta->conf_win_right_offset = t->conf_win_right_offset;
        meta->conf_win_top_offset = t->conf_win_top_offset;
        meta->conf_win_bottom_offset = t->conf_win_bottom_offset;
        meta->conformance_window_flag = t->conformance_window_flag;
        meta->sub_width_c = t->sub_width_c;
        meta->sub_height_c = t->sub_height_c;
        meta->reserved_geom = 0;
        meta->task_id = t->task_id;
        meta->epoch = s->epoch;
        meta->sequence = t->sequence;
        meta->completion_order = 0;
        meta->origin = s->caps.frame_origin;
        meta->origin_caps = s->caps.cap_flags;
    }

    for (i = 0; i < s->inflight_cap; i++) {
        if (!s->inflight[i].in_use) {
            inflight_idx = (int)i;
            break;
        }
    }
    if (inflight_idx < 0) {
        /* Should not happen (inflight bound checked by caller). */
        chevc_dpb_abort_reservation(s->dpb, slot);
        memset(&s->slot_meta[slot], 0, sizeof(s->slot_meta[slot]));
        memset(&s->surfaces[se_idx], 0, sizeof(s->surfaces[se_idx]));
        (void)session_free_surface_tracked(s, &surf);
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        session_enter_error(s, CHEVC_ERR_STATE, CHEVC_STAGE_QUEUE, t->task_id, t->fence_id,
                            (int64_t)t->poc, 0, "no inflight slot available");
        return CHEVC_ERR_STATE;
    }

    /* 5. Build the task descriptor and submit. */
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = (uint32_t)sizeof(desc);
    desc.task_id = t->task_id;
    desc.fence_id = t->fence_id;
    desc.flags = CHEVC_TASK_FLAG_NONE;
    desc.au_index = t->au_index;
    desc.slice_count = t->slice_count;
    desc.slice_type = t->slice_type;
    desc.nal_unit_type = t->nal_unit_type;
    desc.is_idr = t->is_idr;
    desc.is_irap = t->is_irap;
    desc.is_bla = t->is_bla;
    desc.is_cra = t->is_cra;
    desc.no_output_of_prior_pics_flag = t->no_output_of_prior_pics_flag;
    desc.is_reference = t->is_reference;
    desc.output_flag = t->output_flag;
    desc.width = t->width;              /* visible/display size; == output_surface->width */
    desc.height = t->height;
    desc.bit_depth_luma = t->bit_depth_luma;
    desc.bit_depth_chroma = t->bit_depth_chroma;
    desc.chroma_format_idc = t->chroma_format_idc;
    desc.pic_width_in_luma_samples = t->pic_width_in_luma_samples;
    desc.pic_height_in_luma_samples = t->pic_height_in_luma_samples;
    desc.conf_win_left_offset = t->conf_win_left_offset;
    desc.conf_win_right_offset = t->conf_win_right_offset;
    desc.conf_win_top_offset = t->conf_win_top_offset;
    desc.conf_win_bottom_offset = t->conf_win_bottom_offset;
    desc.conformance_window_flag = t->conformance_window_flag;
    desc.sub_width_c = t->sub_width_c;
    desc.sub_height_c = t->sub_height_c;
    desc.reserved2 = 0;
    desc.sequence = t->sequence;
    desc.poc = t->poc;
    desc.timeout_hint_ms = s->task_timeout_ms;
    desc.user_tag = ((uint64_t)s->epoch << 32) | (uint64_t)t->task_id;
    desc.input = &t->input_buf;
    desc.input_format = CHEVC_NAL_FORMAT_LENGTH_PREFIX_4;
    desc.input_size = t->au_size;
    desc.output_surface = &t->surface;
    for (i = 0; i < ref_count && i < CHEVC_MAX_DPB_PICTURES; i++)
        desc.ref_surfaces[i] = refs[i];
    desc.ref_count = ref_count;
    desc.rps = t->rps;
    desc.hints.struct_size = (uint32_t)sizeof(desc.hints);
    desc.hints.fence_id = t->fence_id & 0xFFFu;
    desc.hints.channel = 0;
    desc.hints.container_type = 0; /* host does not choose a subcmd kind; semantics [UNCONFIRMED] */
    desc.hints.container_word0 = CHEVC_D5500_CONTAINER_WORD0;
    desc.hints.container_magic = CHEVC_D5500_CONTAINER_MAGIC;
    desc.hints.subcmd_opcode = CHEVC_D5500_SUBCMD_OPCODE;
    desc.hints.subcmd_len = CHEVC_D5500_SUBCMD_LEN;
    desc.hints.subcmd_count = (uint8_t)(t->slice_count > 255u ? 255u : t->slice_count);
    desc.hints.last_subcommand_rule = 1;
    desc.hints.core_b25_known = 0;
    desc.hints.core_b25_7word = 0;
    desc.hints.hevc_reg_group_mask = CHEVC_REG_GROUP_SLICE | CHEVC_REG_GROUP_ENTROPY |
                                     CHEVC_REG_GROUP_RENDER | CHEVC_REG_GROUP_SCALING;
    desc.hints.timing_budget_ms = s->task_timeout_ms;
    desc.hints.trans_id = (uint32_t)(t->sequence & 0xFFFFFFFFu);

    st = ops->submit_task(ctx, &desc);
    if (st == CHEVC_OK) {
        chevc_task_rec *it = &s->inflight[inflight_idx];
        uint32_t tid = t->task_id, fid = t->fence_id;
        int32_t poc = t->poc;
        free(t->au_bytes);
        t->au_bytes = NULL;
        *it = *t;
        memset(t, 0, sizeof(*t));
        it->in_use = 1;
        it->submitted_at_ms = now_ms;
        s->pend_head = (s->pend_head + 1u) % s->pend_cap;
        s->pend_count--;
        s->stats.tasks_submitted++;
        if (res != NULL)
            res->tasks_dispatched++;
        session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_DISPATCH, tid, fid,
                      CHEVC_OK, (int64_t)poc, (int64_t)slot);
        return CHEVC_OK;
    }
    if (st == CHEVC_ERR_QUEUE_FULL) {
        chevc_dpb_abort_reservation(s->dpb, slot);
        memset(&s->slot_meta[slot], 0, sizeof(s->slot_meta[slot]));
        memset(&s->surfaces[se_idx], 0, sizeof(s->surfaces[se_idx]));
        (void)session_free_surface_tracked(s, &surf);
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        *out_retry = 1;
        return CHEVC_OK;
    }
    {
        uint32_t tid = t->task_id, fid = t->fence_id;
        int32_t poc = t->poc;
        chevc_dpb_abort_reservation(s->dpb, slot);
        memset(&s->slot_meta[slot], 0, sizeof(s->slot_meta[slot]));
        memset(&s->surfaces[se_idx], 0, sizeof(s->surfaces[se_idx]));
        (void)session_free_surface_tracked(s, &surf);
        if (session_free_buffer_tracked(s, &t->input_buf) == CHEVC_OK)
            t->has_input_buf = 0;
        session_enter_error(s, st, (st == CHEVC_ERR_FIRMWARE) ? CHEVC_STAGE_FIRMWARE : CHEVC_STAGE_BACKEND,
                            tid, fid, (int64_t)poc, 0, "submit_task failed");
        return st;
    }
}

/* ------------------------------------------------------------------------- */
/* AU enqueue                                                                */
/* ------------------------------------------------------------------------- */

static chevc_status session_enqueue_au(chevc_session *s, const chevc_access_unit *au)
{
    const chevc_slice_info *sl;
    chevc_sps_info sps;
    chevc_rps rps;
    chevc_slice_header_ext ext;
    chevc_status st;
    uint64_t total = 0;
    uint8_t *bytes;
    size_t off = 0;
    uint32_t i;
    chevc_task_rec *t;

    if (au->slice_count == 0u || au->slices == NULL)
        return CHEVC_ERR_INVALID_BITSTREAM;
    sl = &au->slices[0];
    /*
     * HOST-3: use the immutable per-AU snapshot captured by the parser when
     * the first slice arrived.  Looking the parameters up again here would
     * bind a delayed AU (e.g. the last AU of a stream concatenated with
     * another stream that overwrites the same sps_id) to the newer stream's
     * mutable SPS slot.
     */
    memset(&sps, 0, sizeof(sps));
    memset(&rps, 0, sizeof(rps));
    st = chevc_parser_get_au_params(s->parser, &sps, NULL, &rps);
    if (st != CHEVC_OK)
        return CHEVC_ERR_INVALID_BITSTREAM;
    memset(&ext, 0, sizeof(ext));
    ext.pic_output_flag = 1;
    if (chevc_parser_get_slice_ext(s->parser, 0, &ext) != CHEVC_OK)
        ext.pic_output_flag = 1;

    for (i = 0; i < au->nal_count; i++) {
        total += 4u + (uint64_t)au->nals[i].size;
        if (total > CHEVC_HARD_MAX_AU_BYTES || total > 0xFFFFFFFFu)
            return CHEVC_ERR_LIMIT_EXCEEDED;
    }
    bytes = (uint8_t *)malloc(total ? (size_t)total : 1u);
    if (bytes == NULL)
        return CHEVC_ERR_NO_MEMORY;
    for (i = 0; i < au->nal_count; i++) {
        uint32_t l = au->nals[i].size;
        bytes[off++] = (uint8_t)(l >> 24);
        bytes[off++] = (uint8_t)(l >> 16);
        bytes[off++] = (uint8_t)(l >> 8);
        bytes[off++] = (uint8_t)l;
        if (l > 0u)
            memcpy(bytes + off, au->nals[i].data, (size_t)l);
        off += l;
    }

    if (s->pend_count >= s->pend_cap) {
        free(bytes);
        return CHEVC_ERR_STATE;
    }
    t = &s->pending[(s->pend_head + s->pend_count) % s->pend_cap];
    memset(t, 0, sizeof(*t));
    t->task_id = s->next_task_id++;
    if (s->next_task_id == 0u)
        s->next_task_id = 1u;
    t->fence_id = s->next_fence++ & 0xFFFu;
    t->au_index = (uint32_t)(au->au_index & 0xFFFFFFFFu);
    t->sequence = s->next_sequence++;
    t->poc = au->poc;
    t->slice_count = au->slice_count;
    t->slice_type = au->first_slice_type;
    t->nal_unit_type = sl->nal_unit_type;
    t->is_idr = au->is_idr;
    t->is_irap = au->is_irap;
    t->is_bla = sl->is_bla;
    t->is_cra = sl->is_cra;
    t->no_output_of_prior_pics_flag = au->no_output_of_prior_pics_flag;
    t->is_reference = (uint8_t)session_is_reference_nal(sl->nal_unit_type);
    t->output_flag = ext.pic_output_flag ? 1u : 0u;
    /*
     * HOST-2: tasks and surface allocation default to the conformance-cropped
     * visible luma size (sps.coded_width/height, e.g. 1920x1080), never the
     * CTB-aligned pre-crop coded size (pic_*_in_luma_samples, e.g. 1920x1088).
     * Coded dimensions and crop offsets travel alongside as metadata.
     */
    t->width = sps.coded_width ? sps.coded_width : sps.pic_width_in_luma_samples;
    t->height = sps.coded_height ? sps.coded_height : sps.pic_height_in_luma_samples;
    t->pic_width_in_luma_samples = sps.pic_width_in_luma_samples;
    t->pic_height_in_luma_samples = sps.pic_height_in_luma_samples;
    t->conf_win_left_offset = sps.conf_win_left_offset;
    t->conf_win_right_offset = sps.conf_win_right_offset;
    t->conf_win_top_offset = sps.conf_win_top_offset;
    t->conf_win_bottom_offset = sps.conf_win_bottom_offset;
    t->conformance_window_flag = sps.conformance_window_flag;
    t->sub_width_c = sps.sub_width_c ? sps.sub_width_c : 1u;
    t->sub_height_c = sps.sub_height_c ? sps.sub_height_c : 1u;
    t->bit_depth_luma = (uint8_t)(sps.bit_depth_luma_minus8 + 8u);
    t->bit_depth_chroma = (uint8_t)(sps.bit_depth_chroma_minus8 + 8u);
    t->chroma_format_idc = sps.chroma_format_idc;
    t->sps_max_num_reorder_pics = sps.sps_max_num_reorder_pics;
    t->rps = rps;
    t->au_bytes = bytes;
    t->au_size = (uint32_t)total;
    s->pend_count++;
    s->stats.tasks_enqueued++;
    s->stats.access_units_parsed++;
    if (s->state == CHEVC_SESSION_READY)
        session_set_state(s, CHEVC_SESSION_RUNNING);
    session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_ENQUEUE, t->task_id,
                  t->fence_id, CHEVC_OK, (int64_t)t->poc, (int64_t)t->au_size);
    return CHEVC_OK;
}

static chevc_status session_check_strict_limits(chevc_session *s)
{
    chevc_stream_info inf;

    if ((s->cfg.flags & CHEVC_HOST_FLAG_STRICT_LIMITS) == 0u)
        return CHEVC_OK;
    if (chevc_parser_get_stream_info(s->parser, &inf) != CHEVC_OK)
        return CHEVC_OK;
    if (inf.limit_violations != 0u)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    return CHEVC_OK;
}

static chevc_status session_finish_input_internal(chevc_session *s)
{
    chevc_status st;

    st = chevc_parser_finish(s->parser);
    if (st != CHEVC_OK)
        return session_fail_parser(s, st);
    for (;;) {
        chevc_access_unit au;
        chevc_status ast = chevc_parser_next_au(s->parser, &au);

        if (ast == CHEVC_OK) {
            if (s->pend_count >= s->pend_cap) {
                session_enter_error(s, CHEVC_ERR_STATE, CHEVC_STAGE_QUEUE, 0, 0, INT64_MIN, 0,
                                    "pending queue overflow at end of input");
                return CHEVC_ERR_STATE;
            }
            st = session_check_strict_limits(s);
            if (st != CHEVC_OK)
                return session_fail_parser(s, st);
            st = session_enqueue_au(s, &au);
            if (st != CHEVC_OK)
                return session_fail_parser(s, st);
            continue;
        }
        if (ast == CHEVC_NEED_MORE_DATA || ast == CHEVC_END_OF_STREAM)
            break;
        return session_fail_parser(s, ast);
    }
    st = session_check_strict_limits(s);
    if (st != CHEVC_OK)
        return session_fail_parser(s, st);
    if (s->state == CHEVC_SESSION_READY || s->state == CHEVC_SESSION_RUNNING)
        session_set_state(s, CHEVC_SESSION_DRAINING);
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Public API: create / destroy / firmware / hvcc                            */
/* ------------------------------------------------------------------------- */

static int session_backend_ops_valid(const chevc_backend_ops *ops)
{
    if (ops == NULL)
        return 0;
    if (ops->struct_size != (uint32_t)sizeof(chevc_backend_ops))
        return 0;
    if (ops->abi_version != CHEVC_BACKEND_ABI_VERSION)
        return 0;
    if (ops->name == NULL || ops->name[0] == '\0')
        return 0;
    if (ops->get_capabilities == NULL || ops->init == NULL || ops->alloc_buffer == NULL ||
        ops->free_buffer == NULL || ops->alloc_frame == NULL || ops->free_frame == NULL ||
        ops->submit_task == NULL || ops->poll_completion == NULL || ops->reset == NULL ||
        ops->destroy == NULL)
        return 0;
    return 1;
}

chevc_status chevc_session_create(const chevc_host_config *config, chevc_session **out_session)
{
    chevc_session *s;
    const chevc_backend *be;
    const chevc_backend_ops *ops;
    chevc_status st;
    chevc_backend_caps caps;
    chevc_backend_init_params ip;
    chevc_dpb_config dcfg;
    uint32_t max_inflight, max_queued, max_output;
    uint32_t hw_caps_mask = CHEVC_CAP_HW_DECODE | CHEVC_CAP_HW_VERIFIED;

    if (out_session == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_session = NULL;
    if (config == NULL || config->struct_size < (uint32_t)sizeof(chevc_host_config))
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (config->abi_version != CHEVC_ABI_VERSION)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (config->input_format > (uint32_t)CHEVC_NAL_FORMAT_LENGTH_PREFIX_1)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (config->allowed_origins_mask == 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if ((config->flags & ~(CHEVC_HOST_FLAG_STRICT_LIMITS | CHEVC_HOST_FLAG_ENABLE_TRACE |
                           CHEVC_HOST_FLAG_SOFTWARE_FALLBACK)) != 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    be = config->backend;
    if (be == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (be->struct_size != (uint32_t)sizeof(struct chevc_backend) ||
        be->abi_version != CHEVC_BACKEND_ABI_VERSION)
        return CHEVC_ERR_INVALID_ARGUMENT;
    ops = be->ops;
    if (!session_backend_ops_valid(ops))
        return CHEVC_ERR_BACKEND_UNAVAILABLE;

    memset(&caps, 0, sizeof(caps));
    caps.struct_size = (uint32_t)sizeof(caps);
    caps.abi_version = CHEVC_BACKEND_ABI_VERSION;
    st = ops->get_capabilities(be->ctx, &caps);
    if (st != CHEVC_OK)
        return (st < 0) ? st : CHEVC_ERR_BACKEND_FAILURE;
    if (caps.struct_size != (uint32_t)sizeof(caps) || caps.abi_version != CHEVC_BACKEND_ABI_VERSION ||
        caps.name[0] == '\0')
        return CHEVC_ERR_BACKEND_UNAVAILABLE;

    /* Capability / origin consistency (fail-closed). */
    if (caps.frame_origin == CHEVC_FRAME_ORIGIN_UNKNOWN ||
        caps.frame_origin > CHEVC_FRAME_ORIGIN_D5500_HARDWARE)
        return CHEVC_ERR_ORIGIN_VIOLATION;
    if (caps.frame_origin == CHEVC_FRAME_ORIGIN_MOCK && !(caps.cap_flags & CHEVC_CAP_MOCK))
        return CHEVC_ERR_ORIGIN_VIOLATION;
    if (caps.frame_origin == CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE &&
        !(caps.cap_flags & CHEVC_CAP_SOFTWARE_REFERENCE))
        return CHEVC_ERR_ORIGIN_VIOLATION;
    if (caps.frame_origin == CHEVC_FRAME_ORIGIN_D5500_HARDWARE &&
        !(caps.cap_flags & CHEVC_CAP_HW_DECODE))
        return CHEVC_ERR_ORIGIN_VIOLATION;
    if (caps.frame_origin != CHEVC_FRAME_ORIGIN_D5500_HARDWARE &&
        (caps.cap_flags & (CHEVC_CAP_HW_DECODE | CHEVC_CAP_HW_VERIFIED)) != 0u)
        return CHEVC_ERR_ORIGIN_VIOLATION;
    if ((caps.cap_flags & CHEVC_CAP_MOCK) && (caps.cap_flags & CHEVC_CAP_HW_DECODE))
        return CHEVC_ERR_ORIGIN_VIOLATION;

    if ((config->allowed_origins_mask &
         CHEVC_ORIGIN_BIT((unsigned)caps.frame_origin)) == 0u) {
        if ((config->allowed_origins_mask & ~CHEVC_ORIGIN_MASK_D5500_HARDWARE) == 0u)
            return CHEVC_ERR_HW_UNAVAILABLE;
        return CHEVC_ERR_ORIGIN_VIOLATION;
    }
    {
        uint64_t missing = config->required_caps & ~caps.cap_flags;
        if (missing != 0u) {
            if ((missing & hw_caps_mask) != 0u)
                return CHEVC_ERR_HW_UNAVAILABLE;
            return CHEVC_ERR_UNSUPPORTED;
        }
    }

    max_inflight = config->max_inflight_tasks ? config->max_inflight_tasks : CHEVC_DEFAULT_MAX_INFLIGHT_TASKS;
    max_queued = config->max_queued_tasks ? config->max_queued_tasks : CHEVC_DEFAULT_MAX_QUEUED_TASKS;
    max_output = config->max_output_frames ? config->max_output_frames : CHEVC_DEFAULT_MAX_OUTPUT_FRAMES;
    if (max_inflight > CHEVC_MAX_INFLIGHT_CAP || max_queued > CHEVC_MAX_QUEUED_CAP ||
        max_output > CHEVC_MAX_OUTPUT_CAP)
        return CHEVC_ERR_INVALID_ARGUMENT;

    s = (chevc_session *)calloc(1u, sizeof(*s));
    if (s == NULL)
        return CHEVC_ERR_NO_MEMORY;
    s->cfg = *config;
    s->backend = be;
    s->cfg.trace_hook = config->trace_hook;
    s->cfg.trace_user = config->trace_user;
    st = chevc_limits_normalize(&config->limits, &s->limits);
    if (st != CHEVC_OK) {
        free(s);
        return st;
    }
    s->state = CHEVC_SESSION_READY;
    s->caps = caps;
    s->max_inflight = max_inflight;
    s->max_queued = max_queued;
    s->max_output_frames = max_output;
    s->task_timeout_ms = config->task_timeout_ms;
    s->next_task_id = 1;
    s->next_frame_id = 1;
    s->next_fence = 0;
    s->next_sequence = 1;
    s->trace_enabled = ((config->flags & CHEVC_HOST_FLAG_ENABLE_TRACE) != 0u && config->trace_hook != NULL) ? 1 : 0;
    s->last_error.poc = INT64_MIN;

    /* Backend init (host calls init; failure propagates e.g. HW_UNAVAILABLE). */
    memset(&ip, 0, sizeof(ip));
    ip.struct_size = (uint32_t)sizeof(ip);
    ip.abi_version = CHEVC_BACKEND_ABI_VERSION;
    ip.flags = 0;
    ip.allowed_origins_mask = (uint32_t)(config->allowed_origins_mask & 0xFFFFFFFFu);
    ip.max_pending_tasks = max_inflight + max_queued;
    ip.session_label = config->label;
    ip.trace_hook = s->trace_enabled ? config->trace_hook : NULL;
    ip.trace_user = s->trace_enabled ? config->trace_user : NULL;
    st = ops->init(be->ctx, &ip);
    if (st != CHEVC_OK) {
        free(s);
        return (st < 0) ? st : CHEVC_ERR_BACKEND_FAILURE;
    }
    s->backend_initialized = 1;
    if (s->trace_enabled && ops->set_trace_hook != NULL)
        (void)ops->set_trace_hook(be->ctx, config->trace_hook, config->trace_user);

    s->pend_cap = max_queued + CHEVC_PEND_SLACK;
    s->pending = (chevc_task_rec *)calloc(s->pend_cap, sizeof(chevc_task_rec));
    s->inflight_cap = max_inflight;
    s->inflight = (chevc_task_rec *)calloc(s->inflight_cap, sizeof(chevc_task_rec));
    s->outq_cap = max_output;
    s->outq = (chevc_outq_entry *)calloc(s->outq_cap, sizeof(chevc_outq_entry));
    if (s->pending == NULL || s->inflight == NULL || s->outq == NULL) {
        free(s->pending);
        free(s->inflight);
        free(s->outq);
        free(s);
        return CHEVC_ERR_NO_MEMORY;
    }
    st = chevc_parser_create(&s->limits, &s->parser);
    if (st != CHEVC_OK) {
        free(s->pending);
        free(s->inflight);
        free(s->outq);
        free(s);
        return st;
    }
    st = chevc_parser_set_input_format(s->parser, (chevc_nal_format)config->input_format);
    if (st != CHEVC_OK) {
        chevc_parser_destroy(s->parser);
        free(s->pending);
        free(s->inflight);
        free(s->outq);
        free(s);
        return st;
    }
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.struct_size = (uint32_t)sizeof(dcfg);
    dcfg.max_dpb_pictures = s->limits.max_dpb_pictures;
    dcfg.max_surfaces = s->limits.max_surfaces;
    dcfg.max_num_reorder_pics = 0;
    dcfg.flags = 0;
    st = chevc_dpb_create(&dcfg, &s->dpb);
    if (st != CHEVC_OK) {
        chevc_parser_destroy(s->parser);
        free(s->pending);
        free(s->inflight);
        free(s->outq);
        free(s);
        return st;
    }
    s->stats.struct_size = (uint32_t)sizeof(s->stats);
    *out_session = s;
    return CHEVC_OK;
}

void chevc_session_destroy(chevc_session *session)
{
    chevc_session *s = session;
    const chevc_backend_ops *ops;
    void *ctx;
    uint32_t i;

    if (s == NULL)
        return;
    ops = s->backend->ops;
    ctx = s->backend->ctx;
    session_cancel_pending(s);
    for (i = 0; i < s->inflight_cap; i++) {
        if (s->inflight[i].in_use)
            session_release_inflight(s, i, 1);
    }
    if (ops->reset != NULL)
        (void)ops->reset(ctx, CHEVC_BACKEND_RESET_FLAG_NONE);
    /* reset() dropped backend pending/queued work and released its refs:
     * retry any inflight descriptors that could not be freed before reset. */
    for (i = 0; i < s->inflight_cap; i++) {
        if (s->inflight[i].in_use)
            session_release_inflight(s, i, 0);
    }
    session_flush_deferred(s);
    if (ops->set_trace_hook != NULL)
        (void)ops->set_trace_hook(ctx, NULL, NULL);
    /* Free all remaining surfaces (including frames still held by consumer). */
    for (i = 0; i < CHEVC_MAX_SURFACES; i++) {
        if (s->surfaces[i].in_use) {
            if (session_free_surface_tracked(s, &s->surfaces[i].surface) == CHEVC_OK)
                memset(&s->surfaces[i], 0, sizeof(s->surfaces[i]));
        }
    }
    /* Retry anything that failed above (e.g. after a failed reset). */
    session_flush_deferred(s);
    chevc_parser_destroy(s->parser);
    chevc_dpb_destroy(s->dpb);
    free(s->pending);
    free(s->inflight);
    free(s->outq);
    s->state = CHEVC_SESSION_CLOSED;
    free(s);
}

chevc_status chevc_session_load_firmware(chevc_session *session,
                                         const struct chevc_firmware_request *request,
                                         struct chevc_firmware_info *out_info)
{
    chevc_session *s = session;
    const chevc_backend_ops *ops;
    chevc_firmware_info info;
    chevc_status st;

    if (s == NULL || request == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (request->struct_size != (uint32_t)sizeof(*request) || request->path == NULL ||
        request->path[0] == '\0')
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (s->state != CHEVC_SESSION_READY)
        return CHEVC_ERR_STATE;
    ops = s->backend->ops;
    if (ops->load_firmware == NULL || !(s->caps.cap_flags & CHEVC_CAP_FIRMWARE_LOAD) ||
        !(s->caps.cap_flags & CHEVC_CAP_HW_DECODE)) {
        session_trace(s, CHEVC_TRACE_KIND_FIRMWARE, CHEVC_TRACE_CMD_NONE, 0, 0,
                      CHEVC_ERR_HW_UNAVAILABLE, 0, 0);
        return CHEVC_ERR_HW_UNAVAILABLE;
    }
    memset(&info, 0, sizeof(info));
    info.struct_size = (uint32_t)sizeof(info);
    st = ops->load_firmware(s->backend->ctx, request, &info);
    if (out_info != NULL)
        *out_info = info;
    if (st != CHEVC_OK) {
        if (st == CHEVC_ERR_FIRMWARE)
            s->firmware_loaded = 0;
        session_trace(s, CHEVC_TRACE_KIND_FIRMWARE, CHEVC_TRACE_CMD_NONE, 0, 0, st,
                      (int64_t)info.fw_id, (int64_t)info.size_bytes);
        return st;
    }
    if (info.loaded && !info.simulated)
        s->firmware_loaded = 1;
    session_trace(s, CHEVC_TRACE_KIND_FIRMWARE, CHEVC_TRACE_CMD_NONE, 0, 0, CHEVC_OK,
                  (int64_t)info.fw_id, (int64_t)info.size_bytes);
    return CHEVC_OK;
}

chevc_status chevc_session_import_hvcc(chevc_session *session, const uint8_t *data, size_t size,
                                       chevc_hvcc_info *out_info)
{
    chevc_session *s = session;
    chevc_status st;

    if (s == NULL || data == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (s->state != CHEVC_SESSION_READY)
        return CHEVC_ERR_STATE;
    st = chevc_parser_import_hvcc(s->parser, data, size, out_info);
    if (st != CHEVC_OK)
        return session_fail_parser(s, st);
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Public API: feed / finish / pump / wait / frames                          */
/* ------------------------------------------------------------------------- */

chevc_status chevc_session_feed(chevc_session *session, const uint8_t *data, size_t size,
                                size_t *consumed, uint32_t flags)
{
    chevc_session *s = session;
    size_t off = 0;
    chevc_status st;

    if (s == NULL || consumed == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *consumed = 0;
    if (size > 0u && data == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if ((flags & ~CHEVC_FEED_FLAG_END_OF_STREAM) != 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (s->state != CHEVC_SESSION_READY && s->state != CHEVC_SESSION_RUNNING)
        return CHEVC_ERR_STATE;
    s->eos_completed = 0;
    while (off < size) {
        size_t c = 0;
        uint32_t drained = 0;

        if (s->pend_count >= s->max_queued)
            break; /* pending queue backpressure */
        st = chevc_parser_feed(s->parser, data + off, size - off, &c);
        if (st != CHEVC_OK) {
            *consumed = off + c;
            return session_fail_parser(s, st);
        }
        off += c;
        s->stats.bytes_fed += (uint64_t)c;
        for (;;) {
            chevc_access_unit au;
            chevc_status ast;

            if (s->pend_count >= s->pend_cap)
                break;
            ast = chevc_parser_next_au(s->parser, &au);
            if (ast == CHEVC_OK) {
                st = session_check_strict_limits(s);
                if (st != CHEVC_OK) {
                    *consumed = off;
                    return session_fail_parser(s, st);
                }
                st = session_enqueue_au(s, &au);
                if (st != CHEVC_OK) {
                    *consumed = off;
                    return session_fail_parser(s, st);
                }
                drained++;
                continue;
            }
            if (ast != CHEVC_NEED_MORE_DATA && ast != CHEVC_END_OF_STREAM) {
                *consumed = off;
                return session_fail_parser(s, ast);
            }
            break;
        }
        if (c == 0u && drained == 0u)
            break;
    }
    *consumed = off;
    if (off == size && (flags & CHEVC_FEED_FLAG_END_OF_STREAM) != 0u && s->state != CHEVC_SESSION_ERROR) {
        st = session_finish_input_internal(s);
        if (st != CHEVC_OK)
            return st;
    }
    return CHEVC_OK;
}

chevc_status chevc_session_finish_input(chevc_session *session)
{
    chevc_session *s = session;

    if (s == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (s->state == CHEVC_SESSION_DRAINING)
        return CHEVC_OK;
    if (s->state != CHEVC_SESSION_READY && s->state != CHEVC_SESSION_RUNNING)
        return CHEVC_ERR_STATE;
    return session_finish_input_internal(s);
}

chevc_status chevc_session_pump(chevc_session *session, uint64_t now_ms, chevc_pump_result *out_result)
{
    chevc_session *s = session;
    chevc_pump_result local;
    chevc_status fatal = CHEVC_OK;
    const chevc_backend_ops *ops;
    void *ctx;
    uint32_t i;
    int drained = 0;

    pump_result_init(&local);
    if (s == NULL) {
        if (out_result != NULL)
            *out_result = local;
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    s->now_ms = now_ms;
    if (s->state == CHEVC_SESSION_CLOSED || s->state == CHEVC_SESSION_ERROR) {
        if (out_result != NULL)
            *out_result = local;
        return CHEVC_ERR_STATE;
    }
    ops = s->backend->ops;
    ctx = s->backend->ctx;

    /* Step 1: enforce logical deadlines for submitted tasks. */
    if (s->task_timeout_ms > 0u && now_ms > 0u) {
        for (i = 0; i < s->inflight_cap; i++) {
            uint32_t task_id;
            uint32_t idx;
            uint32_t k;
            chevc_task_rec *t;

            if (!s->inflight[i].in_use)
                continue;
            if (s->inflight[i].submitted_at_ms + (uint64_t)s->task_timeout_ms > now_ms)
                continue;
            task_id = s->inflight[i].task_id;
            /* Poll completions until this task completes or no completion is ready. */
            for (;;) {
                chevc_completion comp;
                chevc_status pst;
                int still = 0;

                pst = ops->poll_completion(ctx, &comp);
                if (pst == CHEVC_AGAIN)
                    break;
                if (pst != CHEVC_OK) {
                    fatal = pst;
                    session_enter_error(s, pst, CHEVC_STAGE_BACKEND, 0, 0, INT64_MIN, 0,
                                        "poll_completion failed");
                    goto done;
                }
                pst = session_process_completion(s, &comp, &local);
                if (pst != CHEVC_OK) {
                    fatal = pst;
                    goto done;
                }
                for (k = 0; k < s->inflight_cap; k++) {
                    if (s->inflight[k].in_use && s->inflight[k].task_id == task_id) {
                        still = 1;
                        break;
                    }
                }
                if (!still)
                    break;
            }
            idx = 0xFFFFFFFFu;
            for (k = 0; k < s->inflight_cap; k++) {
                if (s->inflight[k].in_use && s->inflight[k].task_id == task_id) {
                    idx = k;
                    break;
                }
            }
            if (idx == 0xFFFFFFFFu)
                continue; /* task completed during the poll loop */
            t = &s->inflight[idx];
            {
                uint32_t tid = t->task_id;
                uint32_t fid = t->fence_id;
                int32_t poc = t->poc;

                if (ops->cancel_task != NULL)
                    (void)ops->cancel_task(ctx, task_id);
                session_release_inflight(s, idx, 0);
                s->stats.tasks_timed_out++;
                local.tasks_timed_out++;
                session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_TIMEOUT, tid,
                              fid, CHEVC_ERR_TIMEOUT, (int64_t)poc, (int64_t)s->task_timeout_ms);
                session_enter_error(s, CHEVC_ERR_TIMEOUT, CHEVC_STAGE_QUEUE, tid, fid,
                                    (int64_t)poc, 0, "task deadline elapsed");
                fatal = CHEVC_ERR_TIMEOUT;
            }
            goto done;
        }
    }

    /* Step 2: dispatch pending tasks. */
    for (;;) {
        int retry = 0;
        chevc_status st;

        if (s->pend_count == 0u)
            break;
        if (session_inflight_count(s) >= s->max_inflight)
            break;
        if (s->caps.requires_firmware && !s->firmware_loaded) {
            fatal = CHEVC_ERR_FIRMWARE;
            session_enter_error(s, CHEVC_ERR_FIRMWARE, CHEVC_STAGE_FIRMWARE, 0, 0, INT64_MIN, 0,
                                "backend requires firmware but none is loaded");
            goto done;
        }
        st = session_dispatch_front(s, now_ms, &local, &retry);
        if (st != CHEVC_OK) {
            fatal = st;
            goto done;
        }
        if (retry)
            break;
    }

    /* Step 3: poll completions and bump output order. */
    for (;;) {
        chevc_completion comp;
        chevc_status pst = ops->poll_completion(ctx, &comp);

        if (pst == CHEVC_AGAIN)
            break;
        if (pst != CHEVC_OK) {
            fatal = pst;
            session_enter_error(s, pst, CHEVC_STAGE_BACKEND, 0, 0, INT64_MIN, 0,
                                "poll_completion failed");
            goto done;
        }
        pst = session_process_completion(s, &comp, &local);
        if (pst != CHEVC_OK) {
            fatal = pst;
            goto done;
        }
    }
    if (s->state != CHEVC_SESSION_ERROR) {
        chevc_status bst = session_bump_outputs(s, 0u, &local, NULL);
        if (bst != CHEVC_OK) {
            fatal = bst;
            session_enter_error(s, bst, CHEVC_STAGE_DPB, 0, 0, INT64_MIN, 0, "DPB output failed");
            goto done;
        }
    }
    session_reap_surfaces(s);

    /* Step 4: end-of-stream flush. */
    if (s->state == CHEVC_SESSION_DRAINING && s->pend_count == 0u &&
        session_inflight_count(s) == 0u) {
        chevc_status bst = session_bump_outputs(s, 1u, &local, &drained);
        if (bst != CHEVC_OK) {
            fatal = bst;
            session_enter_error(s, bst, CHEVC_STAGE_DPB, 0, 0, INT64_MIN, 0, "DPB flush failed");
            goto done;
        }
        if (drained && s->outq_count == 0u) {
            s->state = CHEVC_SESSION_READY;
            s->eos_completed = 1;
            local.drain_complete = 1;
        }
    }

done:
    session_reap_surfaces(s);
    local.queue_depth = s->pend_count;
    local.inflight = session_inflight_count(s);
    local.output_pending = s->outq_count;
    local.last_status = (int32_t)fatal;
    if (out_result != NULL)
        *out_result = local;
    return fatal;
}

chevc_status chevc_session_wait(chevc_session *session, uint32_t timeout_ms, uint64_t now_ms,
                                chevc_pump_result *out_result)
{
    chevc_session *s = session;
    chevc_pump_result local;
    chevc_status st;
    const chevc_backend_ops *ops;
    void *ctx;

    pump_result_init(&local);
    if (s == NULL) {
        if (out_result != NULL)
            *out_result = local;
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (s->state == CHEVC_SESSION_CLOSED || s->state == CHEVC_SESSION_ERROR) {
        if (out_result != NULL)
            *out_result = local;
        return CHEVC_ERR_STATE;
    }
    st = chevc_session_pump(s, now_ms, &local);
    if (st != CHEVC_OK) {
        if (out_result != NULL)
            *out_result = local;
        return st;
    }
    ops = s->backend->ops;
    ctx = s->backend->ctx;
    if (timeout_ms > 0u && session_inflight_count(s) > 0u && ops->wait_completion != NULL) {
        chevc_completion comp;
        chevc_status wst = ops->wait_completion(ctx, timeout_ms, &comp);

        if (wst == CHEVC_OK) {
            wst = session_process_completion(s, &comp, &local);
            if (wst != CHEVC_OK) {
                local.last_status = (int32_t)wst;
                local.queue_depth = s->pend_count;
                local.inflight = session_inflight_count(s);
                local.output_pending = s->outq_count;
                if (out_result != NULL)
                    *out_result = local;
                return wst;
            }
            {
                chevc_pump_result second;
                chevc_status p2 = chevc_session_pump(s, now_ms, &second);
                if (p2 != CHEVC_OK) {
                    local.last_status = second.last_status;
                    local.queue_depth = second.queue_depth;
                    local.inflight = second.inflight;
                    local.output_pending = second.output_pending;
                    if (out_result != NULL)
                        *out_result = local;
                    return p2;
                }
                local.tasks_dispatched += second.tasks_dispatched;
                local.completions_processed += second.completions_processed;
                local.frames_decoded += second.frames_decoded;
                local.frames_output_ready += second.frames_output_ready;
                local.tasks_timed_out += second.tasks_timed_out;
                local.tasks_failed += second.tasks_failed;
                local.tasks_cancelled += second.tasks_cancelled;
                local.drain_complete = second.drain_complete;
                local.queue_depth = second.queue_depth;
                local.inflight = second.inflight;
                local.output_pending = second.output_pending;
                local.last_status = second.last_status;
            }
        } else if (wst == CHEVC_ERR_TIMEOUT) {
            /* Backend wait timed out: not a host fatal condition. */
        } else {
            session_enter_error(s, wst, CHEVC_STAGE_BACKEND, 0, 0, INT64_MIN, 0,
                                "wait_completion failed");
            local.last_status = (int32_t)wst;
            if (out_result != NULL)
                *out_result = local;
            return wst;
        }
    }
    if (out_result != NULL)
        *out_result = local;
    return CHEVC_OK;
}

chevc_status chevc_session_next_frame(chevc_session *session, chevc_frame *out_frame)
{
    chevc_session *s = session;
    chevc_outq_entry *e;
    chevc_surface_entry *se;
    chevc_slot_meta *meta;
    chevc_frame f;
    uint32_t h;
    int held_idx = -1;
    uint32_t i;

    if (s == NULL || out_frame == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (s->state == CHEVC_SESSION_CLOSED)
        return CHEVC_ERR_STATE;
    if (s->outq_count == 0u) {
        if (s->state == CHEVC_SESSION_ERROR)
            return CHEVC_ERR_STATE;
        if (s->eos_completed)
            return CHEVC_END_OF_STREAM;
        return CHEVC_AGAIN;
    }
    e = &s->outq[s->outq_head];
    se = session_find_surface(s, e->surface_id);
    if (se == NULL || !se->in_use)
        return CHEVC_ERR_PROTOCOL;
    for (h = 0; h < CHEVC_MAX_HELD_FRAMES; h++) {
        if (!s->held[h].in_use) {
            held_idx = (int)h;
            break;
        }
    }
    if (held_idx < 0)
        return CHEVC_AGAIN;
    meta = &s->slot_meta[e->dpb_slot];
    memset(&f, 0, sizeof(f));
    f.struct_size = (uint32_t)sizeof(f);
    f.frame_id = e->frame_id;
    f.task_id = e->task_id;
    f.surface_id = e->surface_id;
    f.sequence = e->sequence;
    f.poc = (int32_t)e->poc;
    f.width = meta->valid && meta->width ? meta->width : se->surface.width;
    f.height = meta->valid && meta->height ? meta->height : se->surface.height;
    /*
     * HOST-2: width/height are the visible/display size; expose coded
     * pre-crop dimensions and crop parameters as metadata (fallback to the
     * visible size when a slot has no recorded geometry).
     */
    f.pic_width_in_luma_samples = (meta->valid && meta->pic_width_in_luma_samples)
                                      ? meta->pic_width_in_luma_samples
                                      : f.width;
    f.pic_height_in_luma_samples = (meta->valid && meta->pic_height_in_luma_samples)
                                       ? meta->pic_height_in_luma_samples
                                       : f.height;
    if (meta->valid) {
        f.conf_win_left_offset = meta->conf_win_left_offset;
        f.conf_win_right_offset = meta->conf_win_right_offset;
        f.conf_win_top_offset = meta->conf_win_top_offset;
        f.conf_win_bottom_offset = meta->conf_win_bottom_offset;
        f.conformance_window_flag = meta->conformance_window_flag;
        f.sub_width_c = meta->sub_width_c ? meta->sub_width_c : 1u;
        f.sub_height_c = meta->sub_height_c ? meta->sub_height_c : 1u;
    } else {
        f.conformance_window_flag = 0;
        f.sub_width_c = 1u;
        f.sub_height_c = 1u;
    }
    f.reserved2 = 0;
    for (i = 0; i < 3u; i++) {
        f.stride[i] = se->surface.stride[i];
        f.plane_size[i] = se->surface.plane_size[i];
        f.plane[i] = se->surface.plane[i];
    }
    f.format = se->surface.format;
    f.origin = s->caps.frame_origin;
    f.origin_caps = s->caps.cap_flags;
    if (f.origin == CHEVC_FRAME_ORIGIN_UNKNOWN)
        return CHEVC_ERR_ORIGIN_VIOLATION;
    f.flags = e->flags;
    if (f.origin == CHEVC_FRAME_ORIGIN_MOCK) {
        f.flags |= CHEVC_FRAME_FLAG_SYNTHETIC;
        f.is_placeholder = 1;
    }
    if ((se->surface.flags & CHEVC_SURFACE_FLAG_SYNTHETIC) != 0u) {
        f.flags |= CHEVC_FRAME_FLAG_SYNTHETIC;
        f.is_placeholder = 1;
    }
    f.epoch = e->epoch;
    f.bit_depth_luma = meta->valid ? meta->bit_depth_luma : se->surface.bit_depth_luma;
    f.bit_depth_chroma = meta->valid ? meta->bit_depth_chroma : se->surface.bit_depth_chroma;
    f.chroma_format_idc = meta->valid ? meta->chroma_format_idc : se->surface.chroma_format_idc;
    f.reserved = 0;
    f.backend_handle = se->surface.backend_handle;

    s->held[held_idx].in_use = 1;
    s->held[held_idx].frame_id = e->frame_id;
    s->held[held_idx].dpb_slot = e->dpb_slot;
    s->held[held_idx].surface_id = e->surface_id;
    s->held_count++;
    s->outq_head = (s->outq_head + 1u) % s->outq_cap;
    s->outq_count--;
    s->stats.frames_output++;
    session_trace(s, CHEVC_TRACE_KIND_HOST_FRAME, CHEVC_TRACE_CMD_HOST_FRAME_OUT, f.task_id, 0,
                  CHEVC_OK, (int64_t)f.frame_id, (int64_t)f.poc);
    *out_frame = f;
    return CHEVC_OK;
}

chevc_status chevc_session_release_frame(chevc_session *session, uint32_t frame_id)
{
    chevc_session *s = session;
    uint32_t i;
    chevc_held_entry *h = NULL;
    chevc_status st;

    if (s == NULL || frame_id == 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    for (i = 0; i < CHEVC_MAX_HELD_FRAMES; i++) {
        if (s->held[i].in_use && s->held[i].frame_id == frame_id) {
            h = &s->held[i];
            break;
        }
    }
    if (h == NULL)
        return CHEVC_ERR_NOT_FOUND;
    st = chevc_dpb_release_output(s->dpb, h->dpb_slot);
    if (st != CHEVC_OK && st != CHEVC_ERR_NOT_FOUND) {
        /* keep held entry on unexpected failure */
        return st;
    }
    session_trace(s, CHEVC_TRACE_KIND_HOST_FRAME, CHEVC_TRACE_CMD_HOST_FRAME_RELEASE,
                  (uint32_t)frame_id, 0, CHEVC_OK, (int64_t)h->dpb_slot, 0);
    memset(h, 0, sizeof(*h));
    s->held_count--;
    s->stats.frames_released++;
    session_reap_surfaces(s);
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Public API: cancel / recover / queries                                    */
/* ------------------------------------------------------------------------- */

chevc_status chevc_session_cancel_task(chevc_session *session, uint32_t task_id)
{
    chevc_session *s = session;
    const chevc_backend_ops *ops;
    void *ctx;
    uint32_t i;

    if (s == NULL || task_id == 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (s->state == CHEVC_SESSION_CLOSED || s->state == CHEVC_SESSION_ERROR)
        return CHEVC_ERR_STATE;
    ops = s->backend->ops;
    ctx = s->backend->ctx;

    /* Pending task? Cancel it and every later pending task (decode-order suffix). */
    for (i = 0; i < s->pend_count; i++) {
        uint32_t pos = (s->pend_head + i) % s->pend_cap;
        if (s->pending[pos].task_id == task_id) {
            while (s->pend_count > i) {
                uint32_t p = (s->pend_head + s->pend_count - 1u) % s->pend_cap;
                uint32_t tid = s->pending[p].task_id;
                uint32_t fid = s->pending[p].fence_id;
                free(s->pending[p].au_bytes);
                memset(&s->pending[p], 0, sizeof(s->pending[p]));
                s->pend_count--;
                s->stats.tasks_cancelled++;
                session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_CANCEL, tid, fid,
                              CHEVC_ERR_CANCELLED, 0, 0);
            }
            return CHEVC_OK;
        }
    }
    /* Inflight task? Cancel it, all pending and all other inflight tasks -> ERROR. */
    for (i = 0; i < s->inflight_cap; i++) {
        if (s->inflight[i].in_use && s->inflight[i].task_id == task_id) {
            uint32_t tid = s->inflight[i].task_id;
            uint32_t fid = s->inflight[i].fence_id;
            int32_t poc = s->inflight[i].poc;

            if (ops->cancel_task != NULL)
                (void)ops->cancel_task(ctx, task_id);
            session_release_inflight(s, i, 0);
            s->stats.tasks_cancelled++;
            session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_CANCEL, tid, fid,
                          CHEVC_ERR_CANCELLED, (int64_t)poc, 0);
            session_enter_error(s, CHEVC_ERR_CANCELLED, CHEVC_STAGE_QUEUE, tid, fid, (int64_t)poc,
                                0, "in-flight task cancelled");
            return CHEVC_OK;
        }
    }
    return CHEVC_ERR_NOT_FOUND;
}

chevc_status chevc_session_cancel_all(chevc_session *session)
{
    chevc_session *s = session;
    const chevc_backend_ops *ops;
    void *ctx;
    uint32_t i;
    uint32_t n_inflight = 0;

    if (s == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (s->state == CHEVC_SESSION_CLOSED || s->state == CHEVC_SESSION_ERROR)
        return CHEVC_ERR_STATE;
    ops = s->backend->ops;
    ctx = s->backend->ctx;
    for (i = 0; i < s->inflight_cap; i++)
        if (s->inflight[i].in_use)
            n_inflight++;
    session_cancel_pending(s);
    if (n_inflight == 0u)
        return CHEVC_OK;
    for (i = 0; i < s->inflight_cap; i++) {
        if (s->inflight[i].in_use) {
            uint32_t tid = s->inflight[i].task_id;
            uint32_t fid = s->inflight[i].fence_id;
            int32_t poc = s->inflight[i].poc;
            if (ops->cancel_task != NULL)
                (void)ops->cancel_task(ctx, tid);
            session_release_inflight(s, i, 0);
            s->stats.tasks_cancelled++;
            session_trace(s, CHEVC_TRACE_KIND_HOST_TASK, CHEVC_TRACE_CMD_HOST_CANCEL, tid, fid,
                          CHEVC_ERR_CANCELLED, (int64_t)poc, 0);
        }
    }
    session_enter_error(s, CHEVC_ERR_CANCELLED, CHEVC_STAGE_QUEUE, 0, 0, INT64_MIN, 0,
                        "all in-flight tasks cancelled");
    return CHEVC_OK;
}

chevc_status chevc_session_recover(chevc_session *session)
{
    chevc_session *s = session;
    const chevc_backend_ops *ops;
    void *ctx;
    chevc_status st;
    uint32_t i;

    if (s == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (s->state == CHEVC_SESSION_CLOSED)
        return CHEVC_ERR_STATE;
    if (s->held_count > 0u)
        return CHEVC_ERR_STATE; /* consumer must release held frames first */

    ops = s->backend->ops;
    ctx = s->backend->ctx;

    session_cancel_pending(s);
    for (i = 0; i < s->inflight_cap; i++) {
        if (s->inflight[i].in_use) {
            session_release_inflight(s, i, 1);
            s->stats.tasks_cancelled++;
        }
    }
    st = ops->reset(ctx, CHEVC_BACKEND_RESET_FLAG_NONE);
    if (st != CHEVC_OK) {
        session_enter_error(s, st, CHEVC_STAGE_RECOVERY, 0, 0, INT64_MIN, 0, "backend reset failed");
        return st;
    }
    /* backend reset dropped queued completions and released backend refs:
     * finish deferred frees and any descriptor left in an inflight slot. */
    for (i = 0; i < s->inflight_cap; i++) {
        if (s->inflight[i].in_use)
            session_release_inflight(s, i, 0);
    }
    chevc_dpb_reset(s->dpb);
    session_reap_surfaces(s);
    for (i = 0; i < CHEVC_MAX_SURFACES; i++) {
        if (s->surfaces[i].in_use) {
            if (session_free_surface_tracked(s, &s->surfaces[i].surface) == CHEVC_OK)
                memset(&s->surfaces[i], 0, sizeof(s->surfaces[i]));
        }
        memset(&s->slot_meta[i], 0, sizeof(s->slot_meta[i]));
    }
    session_flush_deferred(s);
    s->outq_head = 0;
    s->outq_count = 0;
    memset(s->held, 0, sizeof(s->held));
    s->held_count = 0;
    s->epoch++;
    s->eos_completed = 0;
    s->has_error = 0;
    memset(&s->last_error, 0, sizeof(s->last_error));
    s->last_error.poc = INT64_MIN;
    s->expected_emit_order = 0;
    s->completion_seq = 0;
    chevc_parser_reset(s->parser);
    s->state = CHEVC_SESSION_READY;
    session_trace(s, CHEVC_TRACE_KIND_HOST_STATE, CHEVC_TRACE_CMD_HOST_RECOVER, 0, 0, CHEVC_OK,
                  (int64_t)s->epoch, 0);
    return CHEVC_OK;
}

chevc_status chevc_session_get_state(const chevc_session *session, chevc_session_state *out_state)
{
    if (session == NULL || out_state == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_state = (chevc_session_state)session->state;
    return CHEVC_OK;
}

chevc_status chevc_session_get_stats(const chevc_session *session, chevc_session_stats *out_stats)
{
    const chevc_session *s = session;
    chevc_dpb_state dpst;
    uint32_t i;
    uint32_t surf_in_use = 0;

    if (s == NULL || out_stats == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_stats = s->stats;
    out_stats->struct_size = (uint32_t)sizeof(*out_stats);
    out_stats->epoch = s->epoch;
    out_stats->state = s->state;
    out_stats->pending_queue_depth = s->pend_count;
    out_stats->inflight = session_inflight_count(s);
    if (chevc_dpb_get_state(s->dpb, &dpst) == CHEVC_OK)
        out_stats->dpb_num_in_use = dpst.num_in_use;
    for (i = 0; i < CHEVC_MAX_SURFACES; i++)
        if (s->surfaces[i].in_use)
            surf_in_use++;
    out_stats->frames_in_use = surf_in_use;
    out_stats->frames_held = s->held_count;
    out_stats->output_pending = s->outq_count;
    return CHEVC_OK;
}

chevc_status chevc_session_get_last_error(const chevc_session *session, chevc_error_event *out_error)
{
    if (session == NULL || out_error == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (!session->has_error)
        return CHEVC_AGAIN;
    *out_error = session->last_error;
    out_error->struct_size = (uint32_t)sizeof(*out_error);
    return CHEVC_OK;
}
