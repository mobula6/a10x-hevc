/* SPDX-License-Identifier: MIT */
/*
 * chevc_null_backend.c -- disabled/null backend proving the fail-closed
 * CHEVC_ERR_HW_UNAVAILABLE path.  It is NOT a mock and never produces a
 * buffer, surface, completion or frame.
 */
#include <string.h>

#include "chevc_internal.h"
#include "cinehevc/chevc_null_backend.h"

static chevc_status null_get_capabilities(void *ctx, chevc_backend_caps *out_caps)
{
    (void)ctx;
    if (out_caps == NULL || out_caps->struct_size != (uint32_t)sizeof(*out_caps))
        return CHEVC_ERR_INVALID_ARGUMENT;
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->struct_size = (uint32_t)sizeof(*out_caps);
    out_caps->abi_version = CHEVC_BACKEND_ABI_VERSION;
    out_caps->cap_flags = CHEVC_CAP_HW_DECODE | CHEVC_CAP_FIRMWARE_LOAD |
                          CHEVC_CAP_CANCEL | CHEVC_CAP_RESET;
    out_caps->frame_origin = CHEVC_FRAME_ORIGIN_D5500_HARDWARE;
    out_caps->requires_firmware = 1;
    out_caps->device_id = 0;
    out_caps->max_bit_depth_luma = 10;
    out_caps->max_bit_depth_chroma = 10;
    memcpy(out_caps->name, "null", 5);
    {
        static const char detail[] = "disabled null backend: no D5500 hardware path present";
        size_t n = sizeof(detail) - 1u;
        if (n >= sizeof(out_caps->detail))
            n = sizeof(out_caps->detail) - 1u;
        memcpy(out_caps->detail, detail, n);
        out_caps->detail[n] = '\0';
    }
    return CHEVC_OK;
}

static chevc_status null_init(void *ctx, const chevc_backend_init_params *params)
{
    (void)ctx;
    if (params == NULL || params->struct_size != (uint32_t)sizeof(*params))
        return CHEVC_ERR_INVALID_ARGUMENT;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_load_firmware(void *ctx, const chevc_firmware_request *request,
                                       chevc_firmware_info *out_info)
{
    (void)ctx;
    (void)request;
    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
        out_info->struct_size = (uint32_t)sizeof(*out_info);
    }
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_alloc_buffer(void *ctx, const chevc_buffer_request *request,
                                      chevc_buffer *out_buffer)
{
    (void)ctx;
    (void)request;
    (void)out_buffer;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_free_buffer(void *ctx, chevc_buffer *buffer)
{
    (void)ctx;
    (void)buffer;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_alloc_frame(void *ctx, const chevc_frame_request *request,
                                     chevc_surface *out_surface)
{
    (void)ctx;
    (void)request;
    (void)out_surface;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_free_frame(void *ctx, chevc_surface *surface)
{
    (void)ctx;
    (void)surface;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_map_surface(void *ctx, chevc_surface *surface, chevc_surface_map *out_map)
{
    (void)ctx;
    (void)surface;
    (void)out_map;
    return CHEVC_ERR_NOT_IMPLEMENTED;
}

static chevc_status null_unmap_surface(void *ctx, chevc_surface *surface)
{
    (void)ctx;
    (void)surface;
    return CHEVC_ERR_NOT_IMPLEMENTED;
}

static chevc_status null_submit_task(void *ctx, const chevc_task_desc *task)
{
    (void)ctx;
    (void)task;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_poll_completion(void *ctx, chevc_completion *out_completion)
{
    (void)ctx;
    (void)out_completion;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_wait_completion(void *ctx, uint32_t timeout_ms, chevc_completion *out_completion)
{
    (void)ctx;
    (void)timeout_ms;
    (void)out_completion;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_cancel_task(void *ctx, uint32_t task_id)
{
    (void)ctx;
    (void)task_id;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_reset(void *ctx, uint32_t flags)
{
    (void)ctx;
    (void)flags;
    return CHEVC_ERR_HW_UNAVAILABLE;
}

static chevc_status null_set_trace_hook(void *ctx, chevc_trace_hook_fn hook, void *user_data)
{
    (void)ctx;
    (void)hook;
    (void)user_data;
    return CHEVC_ERR_UNSUPPORTED;
}

static void null_destroy(void *ctx)
{
    (void)ctx;
}

static const chevc_backend_ops null_ops = {
    .struct_size = (uint32_t)sizeof(chevc_backend_ops),
    .abi_version = CHEVC_BACKEND_ABI_VERSION,
    .name = "null",
    .get_capabilities = null_get_capabilities,
    .init = null_init,
    .load_firmware = null_load_firmware,
    .alloc_buffer = null_alloc_buffer,
    .free_buffer = null_free_buffer,
    .alloc_frame = null_alloc_frame,
    .free_frame = null_free_frame,
    .map_surface = null_map_surface,
    .unmap_surface = null_unmap_surface,
    .submit_task = null_submit_task,
    .poll_completion = null_poll_completion,
    .wait_completion = null_wait_completion,
    .cancel_task = null_cancel_task,
    .reset = null_reset,
    .set_trace_hook = null_set_trace_hook,
    .destroy = null_destroy
};

static struct chevc_backend null_backend = {
    .struct_size = (uint32_t)sizeof(struct chevc_backend),
    .abi_version = CHEVC_BACKEND_ABI_VERSION,
    .ctx = NULL,
    .ops = &null_ops
};

const chevc_backend *chevc_null_backend_get(void)
{
    return &null_backend;
}
