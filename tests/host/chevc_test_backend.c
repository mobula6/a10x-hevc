/* SPDX-License-Identifier: MIT */
/*
 * chevc_test_backend.c -- scriptable MOCK backend fixture for tests/host.
 * Implements the frozen chevc_backend_ops vtable.  Never claims hardware.
 */
#include <stdlib.h>
#include <string.h>

#include "chevc_test_backend.h"

#define TB_MAX_BUF 64u
#define TB_MAX_SURF 64u
#define TB_MAX_COMP 64u
#define TB_MAX_HELD 64u
#define TB_MAX_TASK_REFS 64u

typedef struct tb_task_ref {
    int in_use;
    uint32_t task_id;
    uint32_t buf_id;
    uint32_t surf_id;
    uint32_t ref_ids[CHEVC_MAX_DPB_PICTURES];
    uint32_t ref_count;
} tb_task_ref;

typedef struct tb_buffer {
    int in_use;
    uint32_t id;
    uint8_t *mem;
    uint64_t size;
} tb_buffer;

typedef struct tb_surface {
    int in_use;
    uint32_t id;
    uint32_t fmt;
    uint32_t flags;
    uint32_t width, height;
    uint8_t bdl, bdc, chroma;
} tb_surface;

typedef struct tb_ctx {
    int initialized;
    int auto_complete;
    uint32_t next_buf_id;
    uint32_t next_surf_id;
    tb_buffer buffers[TB_MAX_BUF];
    tb_surface surfaces[TB_MAX_SURF];
    chevc_completion ready[TB_MAX_COMP];
    uint32_t ready_head;
    uint32_t ready_count;
    chevc_completion held[TB_MAX_HELD];
    uint32_t held_count;

    int32_t submit_fail_status;
    uint32_t submit_fail_count;
    int32_t comp_fail_status;
    uint32_t comp_fail_count;
    uint32_t comp_fail_result_code;
    uint32_t comp_fail_fw_msg;
    int comp_fail_at_enabled;
    uint32_t comp_fail_at_submit;
    int32_t reset_fail_status;
    uint32_t reset_fail_count;
    int32_t alloc_fail_status;
    int alloc_fail_which;
    uint32_t alloc_fail_count;
    int32_t fw_result;
    int override_origin_enabled;
    uint32_t override_origin;
    int override_frame_origin_enabled;
    uint32_t override_frame_origin;
    int requires_firmware;
    int ref_hold;                    /* HOST-1 regression: hold refs until poll/reset */
    tb_task_ref task_refs[TB_MAX_TASK_REFS];

    uint32_t submitted_count;
    uint32_t completed_count;
    uint32_t cancel_count;
    uint32_t reset_count;
    uint32_t free_buf_count;
    uint32_t free_frame_count;

    int have_last_task;
    chevc_task_desc last_task;
    uint8_t *last_input;
    uint32_t last_input_size;
    int have_last_completion;
    chevc_completion last_completion;

    chevc_trace_hook_fn trace_hook;
    void *trace_user;
    struct chevc_backend *self;
} tb_ctx;

static void tb_emit_trace(tb_ctx *c, uint32_t kind, uint32_t cmd, int32_t status,
                          uint32_t task_id, int64_t v0, int64_t v1)
{
    chevc_trace_event ev;
    if (c->trace_hook == NULL)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.struct_size = (uint32_t)sizeof(ev);
    ev.kind = kind;
    ev.cmd_code = cmd;
    ev.task_id = task_id;
    ev.status = status;
    ev.evidence = (uint32_t)CHEVC_EVIDENCE_VERIFIED;
    ev.value0 = v0;
    ev.value1 = v1;
    c->trace_hook(c->trace_user, &ev);
}

static chevc_status tb_get_caps(void *vctx, chevc_backend_caps *caps)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c == NULL || caps == NULL || caps->struct_size != (uint32_t)sizeof(*caps))
        return CHEVC_ERR_INVALID_ARGUMENT;
    memset(caps, 0, sizeof(*caps));
    caps->struct_size = (uint32_t)sizeof(*caps);
    caps->abi_version = CHEVC_BACKEND_ABI_VERSION;
    caps->cap_flags = CHEVC_CAP_MOCK | CHEVC_CAP_ASYNC_COMPLETION | CHEVC_CAP_CANCEL |
                      CHEVC_CAP_RESET | CHEVC_CAP_TRACE | CHEVC_CAP_SURFACE_MAP;
    caps->frame_origin = CHEVC_FRAME_ORIGIN_MOCK;
    caps->max_pending_tasks = TB_MAX_COMP;
    caps->max_frame_width = 4096;
    caps->max_frame_height = 4096;
    caps->max_dpb_pictures = CHEVC_MAX_DPB_PICTURES;
    caps->max_surfaces = CHEVC_MAX_SURFACES;
    caps->max_bit_depth_luma = 10;
    caps->max_bit_depth_chroma = 10;
    caps->requires_firmware = (uint8_t)(c->requires_firmware ? 1 : 0);
    caps->device_id = 0;
    memcpy(caps->name, "test-mock", 10);
    {
        static const char d[] = "host test fixture MOCK backend (origin=MOCK, synthetic placeholder, never hardware)";
        size_t n = sizeof(d) - 1u;
        if (n >= sizeof(caps->detail))
            n = sizeof(caps->detail) - 1u;
        memcpy(caps->detail, d, n);
        caps->detail[n] = '\0';
    }
    return CHEVC_OK;
}

static chevc_status tb_init(void *vctx, const chevc_backend_init_params *params)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c == NULL || params == NULL || params->struct_size != (uint32_t)sizeof(*params) ||
        params->abi_version != CHEVC_BACKEND_ABI_VERSION)
        return CHEVC_ERR_INVALID_ARGUMENT;
    c->initialized = 1;
    if (params->trace_hook != NULL) {
        c->trace_hook = params->trace_hook;
        c->trace_user = params->trace_user;
    }
    return CHEVC_OK;
}

static chevc_status tb_load_firmware(void *vctx, const chevc_firmware_request *req,
                                     chevc_firmware_info *out)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
        out->struct_size = (uint32_t)sizeof(*out);
    }
    if (c == NULL || req == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (c->fw_result != 0)
        return (chevc_status)c->fw_result;
    /* Explicitly simulated metadata-only success (never real firmware). */
    if (out != NULL) {
        out->loaded = 1;
        out->simulated = 1;
        out->verified = CHEVC_FW_VERIFY_SIZE;
        out->size_bytes = req->expected_size_bytes;
        out->fw_id = req->expected_fw_id;
    }
    return CHEVC_OK;
}

static chevc_status tb_alloc_buffer(void *vctx, const chevc_buffer_request *req, chevc_buffer *out)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i;
    if (c == NULL || req == NULL || out == NULL || req->struct_size != (uint32_t)sizeof(*req))
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (req->size > (64u * 1024u * 1024u))
        return CHEVC_ERR_LIMIT_EXCEEDED;
    if (c->alloc_fail_count > 0u && c->alloc_fail_which == 0) {
        c->alloc_fail_count--;
        return (chevc_status)c->alloc_fail_status;
    }
    for (i = 0; i < TB_MAX_BUF; i++) {
        if (!c->buffers[i].in_use) {
            uint8_t *mem = (uint8_t *)calloc(1u, (size_t)(req->size ? req->size : 1u));
            if (mem == NULL)
                return CHEVC_ERR_NO_MEMORY;
            c->buffers[i].in_use = 1;
            c->buffers[i].id = ++c->next_buf_id;
            if (c->next_buf_id == 0u)
                c->next_buf_id = ++c->next_buf_id;
            c->buffers[i].mem = mem;
            c->buffers[i].size = req->size;
            memset(out, 0, sizeof(*out));
            out->struct_size = (uint32_t)sizeof(*out);
            out->id = c->buffers[i].id;
            out->kind = req->kind;
            out->flags = CHEVC_BUF_FLAG_HOST_WRITABLE | CHEVC_BUF_FLAG_HOST_READABLE;
            out->size = req->size;
            out->device_addr = 0;
            out->host_ptr = mem;
            out->host_ptr_size = req->size;
            out->backend_handle = NULL;
            return CHEVC_OK;
        }
    }
    return CHEVC_ERR_LIMIT_EXCEEDED;
}

static tb_task_ref *tb_find_task_ref(tb_ctx *c, uint32_t task_id)
{
    uint32_t i;
    for (i = 0; i < TB_MAX_TASK_REFS; i++) {
        if (c->task_refs[i].in_use && c->task_refs[i].task_id == task_id)
            return &c->task_refs[i];
    }
    return NULL;
}

static int tb_buffer_referenced(tb_ctx *c, uint32_t id)
{
    uint32_t i;
    for (i = 0; i < TB_MAX_TASK_REFS; i++) {
        if (c->task_refs[i].in_use && c->task_refs[i].buf_id == id)
            return 1;
    }
    return 0;
}

static int tb_surface_referenced(tb_ctx *c, uint32_t id)
{
    uint32_t i, k;
    for (i = 0; i < TB_MAX_TASK_REFS; i++) {
        tb_task_ref *tr = &c->task_refs[i];
        if (!tr->in_use)
            continue;
        if (tr->surf_id == id)
            return 1;
        for (k = 0; k < tr->ref_count && k < CHEVC_MAX_DPB_PICTURES; k++)
            if (tr->ref_ids[k] == id)
                return 1;
    }
    return 0;
}

static void tb_release_task_refs(tb_ctx *c, uint32_t task_id)
{
    tb_task_ref *tr = tb_find_task_ref(c, task_id);
    if (tr != NULL)
        memset(tr, 0, sizeof(*tr));
}

static void tb_release_all_task_refs(tb_ctx *c)
{
    memset(c->task_refs, 0, sizeof(c->task_refs));
}

static chevc_status tb_free_buffer(void *vctx, chevc_buffer *buf)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i;
    if (c == NULL || buf == NULL || buf->id == 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (c->ref_hold && tb_buffer_referenced(c, buf->id))
        return CHEVC_ERR_STATE;
    for (i = 0; i < TB_MAX_BUF; i++) {
        if (c->buffers[i].in_use && c->buffers[i].id == buf->id) {
            free(c->buffers[i].mem);
            memset(&c->buffers[i], 0, sizeof(c->buffers[i]));
            c->free_buf_count++;
            buf->id = 0;
            buf->host_ptr = NULL;
            buf->host_ptr_size = 0;
            return CHEVC_OK;
        }
    }
    return CHEVC_ERR_INVALID_ARGUMENT;
}

static chevc_status tb_alloc_frame(void *vctx, const chevc_frame_request *req, chevc_surface *out)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i;
    if (c == NULL || req == NULL || out == NULL || req->struct_size != (uint32_t)sizeof(*req))
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (c->alloc_fail_count > 0u && c->alloc_fail_which == 1) {
        c->alloc_fail_count--;
        return (chevc_status)c->alloc_fail_status;
    }
    for (i = 0; i < TB_MAX_SURF; i++) {
        if (!c->surfaces[i].in_use) {
            uint32_t id = ++c->next_surf_id;
            if (id == 0u)
                id = ++c->next_surf_id;
            memset(&c->surfaces[i], 0, sizeof(c->surfaces[i]));
            c->surfaces[i].in_use = 1;
            c->surfaces[i].id = id;
            c->surfaces[i].fmt = CHEVC_PIXFMT_PLACEHOLDER;
            c->surfaces[i].flags = CHEVC_SURFACE_FLAG_SYNTHETIC |
                                   (req->is_reference ? CHEVC_SURFACE_FLAG_REFERENCE : 0u) |
                                   (req->is_output ? CHEVC_SURFACE_FLAG_OUTPUT : 0u);
            c->surfaces[i].width = req->width;
            c->surfaces[i].height = req->height;
            c->surfaces[i].bdl = req->bit_depth_luma ? req->bit_depth_luma : 8u;
            c->surfaces[i].bdc = req->bit_depth_chroma ? req->bit_depth_chroma : 8u;
            c->surfaces[i].chroma = req->chroma_format_idc ? (uint8_t)req->chroma_format_idc : 1u;

            memset(out, 0, sizeof(*out));
            out->struct_size = (uint32_t)sizeof(*out);
            out->surface_id = id;
            out->width = req->width;
            out->height = req->height;
            out->stride[0] = out->stride[1] = out->stride[2] = 0;
            out->plane_size[0] = out->plane_size[1] = out->plane_size[2] = 0;
            out->plane[0] = out->plane[1] = out->plane[2] = NULL;
            out->format = CHEVC_PIXFMT_PLACEHOLDER;
            out->origin = c->override_frame_origin_enabled ? c->override_frame_origin : CHEVC_FRAME_ORIGIN_MOCK;
            out->origin_caps = CHEVC_CAP_MOCK | CHEVC_CAP_ASYNC_COMPLETION | CHEVC_CAP_CANCEL |
                               CHEVC_CAP_RESET | CHEVC_CAP_TRACE | CHEVC_CAP_SURFACE_MAP;
            out->flags = c->surfaces[i].flags;
            out->bit_depth_luma = c->surfaces[i].bdl;
            out->bit_depth_chroma = c->surfaces[i].bdc;
            out->chroma_format_idc = c->surfaces[i].chroma;
            out->mapped = 0;
            out->device_addr = 0;
            out->backend_handle = NULL;
            return CHEVC_OK;
        }
    }
    return CHEVC_ERR_LIMIT_EXCEEDED;
}

static chevc_status tb_free_frame(void *vctx, chevc_surface *surf)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i;
    if (c == NULL || surf == NULL || surf->surface_id == 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (c->ref_hold && tb_surface_referenced(c, surf->surface_id))
        return CHEVC_ERR_STATE;
    for (i = 0; i < TB_MAX_SURF; i++) {
        if (c->surfaces[i].in_use && c->surfaces[i].id == surf->surface_id) {
            memset(&c->surfaces[i], 0, sizeof(c->surfaces[i]));
            c->free_frame_count++;
            surf->surface_id = 0;
            return CHEVC_OK;
        }
    }
    return CHEVC_ERR_INVALID_ARGUMENT;
}

static chevc_status tb_map_surface(void *vctx, chevc_surface *surf, chevc_surface_map *map)
{
    (void)vctx;
    (void)surf;
    (void)map;
    return CHEVC_ERR_NOT_IMPLEMENTED;
}

static chevc_status tb_unmap_surface(void *vctx, chevc_surface *surf)
{
    (void)vctx;
    (void)surf;
    return CHEVC_ERR_NOT_IMPLEMENTED;
}

static chevc_status tb_push_completion(tb_ctx *c, const chevc_completion *comp)
{
    if (c->ready_count >= TB_MAX_COMP)
        return CHEVC_ERR_QUEUE_FULL;
    c->ready[(c->ready_head + c->ready_count) % TB_MAX_COMP] = *comp;
    c->ready_count++;
    return CHEVC_OK;
}

static chevc_status tb_submit_task(void *vctx, const chevc_task_desc *task)
{
    tb_ctx *c = (tb_ctx *)vctx;
    chevc_completion comp;
    uint32_t ordinal;

    if (c == NULL || task == NULL || task->struct_size != (uint32_t)sizeof(*task))
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (!c->initialized)
        return CHEVC_ERR_STATE;
    if (task->input == NULL || task->input->id == 0u || task->input->host_ptr == NULL ||
        (uint64_t)task->input_size > task->input->size)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (task->output_surface == NULL || task->output_surface->surface_id == 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (task->output_surface->width != task->width || task->output_surface->height != task->height)
        return CHEVC_ERR_INVALID_ARGUMENT; /* surface alloc must match task visible dims */
    if (task->ref_count > CHEVC_MAX_DPB_PICTURES)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (c->submit_fail_count > 0u) {
        c->submit_fail_count--;
        return (chevc_status)c->submit_fail_status;
    }
    if (c->ready_count + c->held_count >= TB_MAX_COMP)
        return CHEVC_ERR_QUEUE_FULL;
    if (c->ref_hold) {
        tb_task_ref *tr = NULL;
        uint32_t k;
        for (k = 0; k < TB_MAX_TASK_REFS; k++) {
            if (!c->task_refs[k].in_use) {
                tr = &c->task_refs[k];
                break;
            }
        }
        if (tr == NULL)
            return CHEVC_ERR_QUEUE_FULL;
        memset(tr, 0, sizeof(*tr));
        tr->in_use = 1;
        tr->task_id = task->task_id;
        tr->buf_id = task->input->id;
        tr->surf_id = task->output_surface->surface_id;
        tr->ref_count = task->ref_count;
        for (k = 0; k < task->ref_count && k < CHEVC_MAX_DPB_PICTURES; k++)
            tr->ref_ids[k] = task->ref_surfaces[k] ? task->ref_surfaces[k]->surface_id : 0u;
    }

    c->last_task = *task;
    c->have_last_task = 1;
    free(c->last_input);
    c->last_input = (uint8_t *)malloc(task->input_size ? (size_t)task->input_size : 1u);
    if (c->last_input != NULL) {
        if (task->input_size)
            memcpy(c->last_input, task->input->host_ptr, (size_t)task->input_size);
        c->last_input_size = task->input_size;
    } else {
        c->last_input_size = 0;
    }
    ordinal = c->submitted_count;
    c->submitted_count++;

    memset(&comp, 0, sizeof(comp));
    comp.struct_size = (uint32_t)sizeof(comp);
    comp.status = (int32_t)CHEVC_OK;
    comp.task_id = task->task_id;
    comp.fence_id = task->fence_id;
    comp.result_code = 0;
    comp.fw_msg_id = 0;
    comp.flags = CHEVC_COMPLETION_FLAG_OUTPUT | CHEVC_COMPLETION_FLAG_SIMULATED;
    comp.surface_id = task->output_surface->surface_id;
    comp.poc = task->poc;
    comp.origin = c->override_origin_enabled ? c->override_origin : CHEVC_FRAME_ORIGIN_MOCK;
    comp.error_detail = 0;
    comp.origin_caps = CHEVC_CAP_MOCK | CHEVC_CAP_ASYNC_COMPLETION | CHEVC_CAP_CANCEL |
                       CHEVC_CAP_RESET | CHEVC_CAP_TRACE | CHEVC_CAP_SURFACE_MAP;
    comp.user_tag = task->user_tag;
    comp.sequence = task->sequence;
    comp.timestamp_ms = 0;
    if (c->comp_fail_count > 0u) {
        c->comp_fail_count--;
        comp.status = c->comp_fail_status;
        comp.result_code = c->comp_fail_result_code;
        comp.fw_msg_id = c->comp_fail_fw_msg;
        comp.error_detail = 0x55u;
    } else if (c->comp_fail_at_enabled && ordinal == c->comp_fail_at_submit) {
        comp.status = c->comp_fail_status;
        comp.result_code = c->comp_fail_result_code;
        comp.fw_msg_id = c->comp_fail_fw_msg;
        comp.error_detail = 0x55u;
    }
    tb_emit_trace(c, CHEVC_TRACE_KIND_BACKEND_EVENT, 0x1000u, CHEVC_OK, task->task_id,
                  (int64_t)task->input_size, (int64_t)task->slice_count);
    if (c->auto_complete) {
        chevc_status st = tb_push_completion(c, &comp);
        if (st != CHEVC_OK)
            return st;
    } else {
        if (c->held_count >= TB_MAX_HELD)
            return CHEVC_ERR_QUEUE_FULL;
        c->held[c->held_count++] = comp;
    }
    return CHEVC_OK;
}

static chevc_status tb_poll_completion(void *vctx, chevc_completion *out)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c == NULL || out == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (!c->initialized)
        return CHEVC_ERR_STATE;
    if (c->ready_count == 0u)
        return CHEVC_AGAIN;
    *out = c->ready[c->ready_head];
    c->ready_head = (c->ready_head + 1u) % TB_MAX_COMP;
    c->ready_count--;
    if (c->ref_hold)
        tb_release_task_refs(c, out->task_id); /* backend refs released on poll */
    c->completed_count++;
    c->last_completion = *out;
    c->have_last_completion = 1;
    return CHEVC_OK;
}

static chevc_status tb_wait_completion(void *vctx, uint32_t timeout_ms, chevc_completion *out)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c == NULL || out == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (!c->initialized)
        return CHEVC_ERR_STATE;
    if (c->ready_count > 0u)
        return tb_poll_completion(c, out);
    if (timeout_ms == 0u)
        return CHEVC_AGAIN;
    return CHEVC_ERR_TIMEOUT;
}

static chevc_status tb_cancel_task(void *vctx, uint32_t task_id)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i, j;
    if (c == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (!c->initialized)
        return CHEVC_ERR_STATE;
    if (c->ref_hold) {
        /* Like the project mock: a completion already queued is settled and
         * cannot be retracted by cancel_task (returns NOT_FOUND). */
        for (i = 0; i < c->ready_count; i++) {
            uint32_t pos = (c->ready_head + i) % TB_MAX_COMP;
            if (c->ready[pos].task_id == task_id)
                return CHEVC_ERR_NOT_FOUND;
        }
    }
    for (i = 0; i < c->ready_count; i++) {
        uint32_t pos = (c->ready_head + i) % TB_MAX_COMP;
        if (c->ready[pos].task_id == task_id) {
            if (c->ref_hold)
                tb_release_task_refs(c, task_id);
            for (j = i; j + 1u < c->ready_count; j++) {
                uint32_t p0 = (c->ready_head + j) % TB_MAX_COMP;
                uint32_t p1 = (c->ready_head + j + 1u) % TB_MAX_COMP;
                c->ready[p0] = c->ready[p1];
            }
            c->ready_count--;
            c->cancel_count++;
            return CHEVC_OK;
        }
    }
    for (i = 0; i < c->held_count; i++) {
        if (c->held[i].task_id == task_id) {
            if (c->ref_hold)
                tb_release_task_refs(c, task_id);
            for (j = i; j + 1u < c->held_count; j++)
                c->held[j] = c->held[j + 1u];
            c->held_count--;
            c->cancel_count++;
            return CHEVC_OK;
        }
    }
    return CHEVC_ERR_NOT_FOUND;
}

static chevc_status tb_reset(void *vctx, uint32_t flags)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (flags != 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (c->reset_fail_count > 0u) {
        c->reset_fail_count--;
        return (chevc_status)c->reset_fail_status;
    }
    c->ready_head = 0;
    c->ready_count = 0;
    c->held_count = 0;
    if (c->ref_hold)
        tb_release_all_task_refs(c);
    c->reset_count++;
    return CHEVC_OK;
}

static chevc_status tb_set_trace_hook(void *vctx, chevc_trace_hook_fn hook, void *user_data)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    c->trace_hook = hook;
    c->trace_user = user_data;
    return CHEVC_OK;
}

static void tb_destroy(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i;
    if (c == NULL)
        return;
    for (i = 0; i < TB_MAX_BUF; i++)
        free(c->buffers[i].mem);
    free(c->last_input);
    if (c->self != NULL)
        c->self->ops = NULL;
    free(c->self);
    free(c);
}

static const chevc_backend_ops tb_ops = {
    .struct_size = (uint32_t)sizeof(chevc_backend_ops),
    .abi_version = CHEVC_BACKEND_ABI_VERSION,
    .name = "test-mock",
    .get_capabilities = tb_get_caps,
    .init = tb_init,
    .load_firmware = tb_load_firmware,
    .alloc_buffer = tb_alloc_buffer,
    .free_buffer = tb_free_buffer,
    .alloc_frame = tb_alloc_frame,
    .free_frame = tb_free_frame,
    .map_surface = tb_map_surface,
    .unmap_surface = tb_unmap_surface,
    .submit_task = tb_submit_task,
    .poll_completion = tb_poll_completion,
    .wait_completion = tb_wait_completion,
    .cancel_task = tb_cancel_task,
    .reset = tb_reset,
    .set_trace_hook = tb_set_trace_hook,
    .destroy = tb_destroy
};

chevc_status chevc_test_backend_create(struct chevc_backend **out_backend)
{
    tb_ctx *c;
    struct chevc_backend *b;

    if (out_backend == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_backend = NULL;
    c = (tb_ctx *)calloc(1u, sizeof(*c));
    b = (struct chevc_backend *)calloc(1u, sizeof(*b));
    if (c == NULL || b == NULL) {
        free(c);
        free(b);
        return CHEVC_ERR_NO_MEMORY;
    }
    c->auto_complete = 1;
    c->fw_result = (int32_t)CHEVC_ERR_HW_UNAVAILABLE;
    c->self = b;
    b->struct_size = (uint32_t)sizeof(*b);
    b->abi_version = CHEVC_BACKEND_ABI_VERSION;
    b->ctx = c;
    b->ops = &tb_ops;
    *out_backend = b;
    return CHEVC_OK;
}

struct chevc_backend *chevc_cli_mock_provider_create(void)
{
    struct chevc_backend *b = NULL;
    if (chevc_test_backend_create(&b) != CHEVC_OK)
        return NULL;
    return b;
}

void *chevc_test_backend_ctx(struct chevc_backend *backend)
{
    return backend ? backend->ctx : NULL;
}

void chevc_test_backend_set_auto_complete(void *vctx, int enabled)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL)
        c->auto_complete = enabled ? 1 : 0;
}

void chevc_test_backend_release(void *vctx, uint32_t count)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i;
    if (c == NULL)
        return;
    for (i = 0; i < count && c->held_count > 0u; i++) {
        chevc_completion comp = c->held[0];
        uint32_t j;
        for (j = 0; j + 1u < c->held_count; j++)
            c->held[j] = c->held[j + 1u];
        c->held_count--;
        (void)tb_push_completion(c, &comp);
    }
}

void chevc_test_backend_release_all(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL)
        chevc_test_backend_release(vctx, c->held_count);
}

void chevc_test_backend_set_submit_failure(void *vctx, int32_t status, uint32_t count)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL) {
        c->submit_fail_status = status;
        c->submit_fail_count = count;
    }
}

void chevc_test_backend_set_completion_failure(void *vctx, int32_t status, uint32_t count,
                                               uint32_t result_code, uint32_t fw_msg_id)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL) {
        c->comp_fail_status = status;
        c->comp_fail_count = count;
        c->comp_fail_result_code = result_code;
        c->comp_fail_fw_msg = fw_msg_id;
    }
}

void chevc_test_backend_set_override_completion_origin(void *vctx, uint32_t origin, int enabled)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL) {
        c->override_origin = origin;
        c->override_origin_enabled = enabled ? 1 : 0;
    }
}

void chevc_test_backend_set_override_frame_origin(void *vctx, uint32_t origin, int enabled)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL) {
        c->override_frame_origin = origin;
        c->override_frame_origin_enabled = enabled ? 1 : 0;
    }
}

void chevc_test_backend_set_requires_firmware(void *vctx, int enabled)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL)
        c->requires_firmware = enabled ? 1 : 0;
}

void chevc_test_backend_set_reset_failure(void *vctx, int32_t status, uint32_t count)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL) {
        c->reset_fail_status = status;
        c->reset_fail_count = count;
    }
}

void chevc_test_backend_set_alloc_failure(void *vctx, int32_t status, int which, uint32_t count)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL) {
        c->alloc_fail_status = status;
        c->alloc_fail_which = which;
        c->alloc_fail_count = count;
    }
}

void chevc_test_backend_set_load_firmware_result(void *vctx, int32_t status)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL)
        c->fw_result = status;
}

void chevc_test_backend_set_ref_hold(void *vctx, int enabled)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL)
        c->ref_hold = enabled ? 1 : 0;
}

uint32_t chevc_test_backend_queued_completions(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    return c ? c->ready_count : 0u;
}

void chevc_test_backend_set_completion_failure_at(void *vctx, uint32_t submit_index,
                                                  int32_t status, uint32_t result_code,
                                                  uint32_t fw_msg_id)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c != NULL) {
        c->comp_fail_at_enabled = 1;
        c->comp_fail_at_submit = submit_index;
        c->comp_fail_status = status;
        c->comp_fail_result_code = result_code;
        c->comp_fail_fw_msg = fw_msg_id;
    }
}

uint32_t chevc_test_backend_submitted_count(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    return c ? c->submitted_count : 0u;
}

uint32_t chevc_test_backend_completed_count(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    return c ? c->completed_count : 0u;
}

uint32_t chevc_test_backend_cancel_count(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    return c ? c->cancel_count : 0u;
}

uint32_t chevc_test_backend_reset_count(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    return c ? c->reset_count : 0u;
}

uint32_t chevc_test_backend_free_buffer_count(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    return c ? c->free_buf_count : 0u;
}

uint32_t chevc_test_backend_free_frame_count(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    return c ? c->free_frame_count : 0u;
}

uint32_t chevc_test_backend_open_buffers(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i, n = 0;
    if (c == NULL)
        return 0u;
    for (i = 0; i < TB_MAX_BUF; i++)
        if (c->buffers[i].in_use)
            n++;
    return n;
}

uint32_t chevc_test_backend_open_frames(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    uint32_t i, n = 0;
    if (c == NULL)
        return 0u;
    for (i = 0; i < TB_MAX_SURF; i++)
        if (c->surfaces[i].in_use)
            n++;
    return n;
}

uint32_t chevc_test_backend_held_completions(void *vctx)
{
    tb_ctx *c = (tb_ctx *)vctx;
    return c ? c->held_count : 0u;
}

int chevc_test_backend_last_task(void *vctx, chevc_task_desc *out_desc)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c == NULL || out_desc == NULL || !c->have_last_task)
        return 0;
    *out_desc = c->last_task;
    return 1;
}

int chevc_test_backend_last_input(void *vctx, uint8_t *dst, uint32_t cap, uint32_t *out_len)
{
    tb_ctx *c = (tb_ctx *)vctx;
    if (c == NULL || out_len == NULL || !c->have_last_task)
        return 0;
    *out_len = c->last_input_size;
    if (dst != NULL && cap >= c->last_input_size && c->last_input != NULL)
        memcpy(dst, c->last_input, c->last_input_size);
    return 1;
}
