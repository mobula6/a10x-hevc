/* SPDX-License-Identifier: MIT */
/*
 * chevc_test_backend.h -- scriptable MOCK backend fixture for tests/host.
 *
 * This is a TEST FIXTURE owned by tests/host, not the project mock backend
 * deliverable (the project mock lives in src/mock, a different owner).  It
 * produces origin=CHEVC_FRAME_ORIGIN_MOCK completions/surfaces only, with
 * CHEVC_COMPLETION_FLAG_SIMULATED and CHEVC_PIXFMT_PLACEHOLDER; it never
 * claims hardware decode.
 */
#ifndef CHEVC_TEST_BACKEND_H
#define CHEVC_TEST_BACKEND_H

#include "cinehevc/cinehevc.h"
#include "cinehevc/cinehevc_backend.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Strong definition of the CLI mock-provider hook (weak default in chevc_cli.c). */
struct chevc_backend *chevc_cli_mock_provider_create(void);

/* Create a scriptable mock backend (auto_complete enabled by default). */
chevc_status chevc_test_backend_create(struct chevc_backend **out_backend);
void *chevc_test_backend_ctx(struct chevc_backend *backend);

void chevc_test_backend_set_auto_complete(void *ctx, int enabled);
void chevc_test_backend_release(void *ctx, uint32_t count);
void chevc_test_backend_release_all(void *ctx);
void chevc_test_backend_set_submit_failure(void *ctx, int32_t status, uint32_t count);
void chevc_test_backend_set_completion_failure(void *ctx, int32_t status, uint32_t count,
                                               uint32_t result_code, uint32_t fw_msg_id);
void chevc_test_backend_set_override_completion_origin(void *ctx, uint32_t origin, int enabled);
void chevc_test_backend_set_override_frame_origin(void *ctx, uint32_t origin, int enabled);
void chevc_test_backend_set_requires_firmware(void *ctx, int enabled);
void chevc_test_backend_set_reset_failure(void *ctx, int32_t status, uint32_t count);
void chevc_test_backend_set_alloc_failure(void *ctx, int32_t status, int which, uint32_t count);
void chevc_test_backend_set_load_firmware_result(void *ctx, int32_t status);
/*
 * HOST-1 regression support: mimic the project mock backend's reference
 * lifetime.  While enabled, a submitted task keeps references on its input
 * buffer and output/reference surfaces until its completion is polled or the
 * backend is reset; free_buffer/free_frame then return CHEVC_ERR_STATE, and
 * cancel_task returns CHEVC_ERR_NOT_FOUND for a completion already queued.
 */
void chevc_test_backend_set_ref_hold(void *ctx, int enabled);
uint32_t chevc_test_backend_queued_completions(void *ctx);
/* Fail the completion of the task accepted at 0-based submit ordinal `submit_index`. */
void chevc_test_backend_set_completion_failure_at(void *ctx, uint32_t submit_index,
                                                  int32_t status, uint32_t result_code,
                                                  uint32_t fw_msg_id);

uint32_t chevc_test_backend_submitted_count(void *ctx);
uint32_t chevc_test_backend_completed_count(void *ctx);
uint32_t chevc_test_backend_cancel_count(void *ctx);
uint32_t chevc_test_backend_reset_count(void *ctx);
uint32_t chevc_test_backend_free_buffer_count(void *ctx);
uint32_t chevc_test_backend_free_frame_count(void *ctx);
uint32_t chevc_test_backend_open_buffers(void *ctx);
uint32_t chevc_test_backend_open_frames(void *ctx);
uint32_t chevc_test_backend_held_completions(void *ctx);
int chevc_test_backend_last_task(void *ctx, chevc_task_desc *out_desc);
int chevc_test_backend_last_input(void *ctx, uint8_t *dst, uint32_t cap, uint32_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* CHEVC_TEST_BACKEND_H */
