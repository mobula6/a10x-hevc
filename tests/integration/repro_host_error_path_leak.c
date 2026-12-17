/*
 * SPDX-License-Identifier: MIT
 *
 * repro_host_error_path_leak.c -- minimal Host-only reproducer for HOST-1.
 *
 * Links the real P2 Host (src/cinehevc) + simulated mock backend (src/mock)
 * directly, WITHOUT the CineMonitor adapter, using only public API.
 *
 * Demonstrates a Host session error/recover-path resource leak:
 *   - control (no fault): after chevc_session_destroy() mock live buffers/surfaces == 0
 *   - repro (completion failure while a second in-flight task's completion is
 *     already queued in the backend): after ERROR -> recover -> destroy, mock
 *     still reports live_buffers >= 1 / live_surfaces >= 1
 *   - boundary control (max_inflight_tasks=1): no leak (no queued sibling completion)
 *
 * The mock trace hook prints the failed FREE_BUFFER / FREE_FRAME calls
 * (CHEVC_ERR_STATE while the backend still holds completion references) and
 * the CANCEL_TASK NOT_FOUND return for the already-completed sibling task.
 *
 * Usage: repro_host_error_path_leak <p2_root>
 * Exit: 0 = no leak detected (unexpected today), 1 = leak reproduced (HOST-1 present),
 *       2 = usage/setup error.  Host/Mock source is NOT modified.
 */
#include "cinehevc/cinehevc.h"
#include "cined5500/cine_mock_backend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MOCK_TRACE_CMD_FREE_BUFFER 0x1004u
#define MOCK_TRACE_CMD_FREE_FRAME  0x1006u
#define MOCK_TRACE_CMD_CANCEL      0x100Cu

typedef struct {
    int free_buf_fail;
    int free_frame_fail;
    int cancel_not_found;
    int lines_printed;
} TraceCtx;

static void trace_cb(void *user, const chevc_trace_event *ev)
{
    TraceCtx *t = (TraceCtx *)user;
    if (!t || !ev) return;
    if (ev->cmd_code == MOCK_TRACE_CMD_FREE_BUFFER && ev->status != 0) {
        t->free_buf_fail++;
        if (t->lines_printed < 24) {
            t->lines_printed++;
            printf("  [mock trace] FREE_BUFFER status=%d (0x%x) buffer_id=%lld\n",
                   ev->status, (unsigned)ev->status, (long long)ev->value0);
        }
    } else if (ev->cmd_code == MOCK_TRACE_CMD_FREE_FRAME && ev->status != 0) {
        t->free_frame_fail++;
        if (t->lines_printed < 24) {
            t->lines_printed++;
            printf("  [mock trace] FREE_FRAME status=%d (0x%x) surface_id=%lld\n",
                   ev->status, (unsigned)ev->status, (long long)ev->value0);
        }
    } else if (ev->cmd_code == MOCK_TRACE_CMD_FREE_FRAME && ev->status == 0) {
        if (t->lines_printed < 24) {
            t->lines_printed++;
            printf("  [mock trace] FREE_FRAME OK surface_id=%lld\n", (long long)ev->value0);
        }
    } else if (ev->cmd_code == MOCK_TRACE_CMD_CANCEL && ev->status != 0) {
        if (ev->status == (int32_t)CHEVC_ERR_NOT_FOUND) t->cancel_not_found++;
        if (t->lines_printed < 24) {
            t->lines_printed++;
            printf("  [mock trace] CANCEL_TASK status=%d (0x%x) task_id=%lld\n",
                   ev->status, (unsigned)ev->status, (long long)ev->value0);
        }
    }
}

static void dump_stats(const char *tag, chevc_backend *be)
{
    cined5500_mock_stats ms;
    memset(&ms, 0, sizeof(ms));
    ms.struct_size = (uint32_t)sizeof(ms);
    if (cined5500_mock_get_stats(be->ctx, &ms) != CHEVC_OK) {
        printf("  %s: mock stats unavailable\n", tag);
        return;
    }
    printf("  %s: live_surfaces=%u live_buffers=%u live_surface_bytes=%llu mapped=%u pending=%u queued=%u | "
           "buffers=%llu/%llu surfaces=%llu/%llu | tasks acc=%llu ok=%llu err=%llu\n",
           tag, ms.live_surfaces, ms.live_buffers, (unsigned long long)ms.live_surface_bytes,
           ms.mapped_surfaces, ms.pending_tasks, ms.queued_completions,
           (unsigned long long)ms.buffers_allocated, (unsigned long long)ms.buffers_freed,
           (unsigned long long)ms.surfaces_allocated, (unsigned long long)ms.surfaces_freed,
           (unsigned long long)ms.tasks_accepted, (unsigned long long)ms.tasks_completed_ok,
           (unsigned long long)ms.tasks_completed_error);
}

typedef struct {
    int max_inflight;
    int fault_kind;   /* 0 none, 1 COMPLETE_STATUS, 2 SUBMIT_ERROR */
    int fault_index;  /* 0-based submit ordinal */
    int do_recover;
    int want_trace;
    int leaked;
    unsigned live_surfaces_after_destroy;
    unsigned live_buffers_after_destroy;
    int free_buf_fail;
    int free_frame_fail;
    int cancel_not_found;
} CaseResult;

static int run_case(const char *tag, const char *sample_data, size_t sample_size,
                    int max_inflight, int fault_kind, int fault_index, int do_recover,
                    int want_trace, CaseResult *out)
{
    memset(out, 0, sizeof(*out));
    out->max_inflight = max_inflight;
    out->fault_kind = fault_kind;
    out->fault_index = fault_index;
    out->do_recover = do_recover;

    cined5500_mock_backend_config mcfg;
    cined5500_mock_config_default(&mcfg);
    if (fault_kind == 1) {
        mcfg.fault_count = 1;
        mcfg.faults[0].at_submit_index = (uint32_t)fault_index;
        mcfg.faults[0].kind = CINED5500_MOCK_FAULT_COMPLETE_STATUS;
        mcfg.faults[0].value = (int32_t)CHEVC_ERR_BACKEND_FAILURE;
        mcfg.faults[0].aux = 0x1234u;
    } else if (fault_kind == 2) {
        mcfg.fault_count = 1;
        mcfg.faults[0].at_submit_index = (uint32_t)fault_index;
        mcfg.faults[0].kind = CINED5500_MOCK_FAULT_SUBMIT_ERROR;
        mcfg.faults[0].value = (int32_t)CHEVC_ERR_BACKEND_FAILURE;
        mcfg.faults[0].aux = 0x1234u;
    }
    chevc_backend *be = NULL;
    chevc_status st = cined5500_mock_backend_create(&mcfg, &be);
    if (st != CHEVC_OK || !be) {
        printf("CASE %s: mock_backend_create failed st=%d\n", tag, (int)st);
        return 2;
    }
    TraceCtx trace;
    memset(&trace, 0, sizeof(trace));
    if (want_trace) {
        (void)be->ops->set_trace_hook(be->ctx, trace_cb, &trace);
    }

    chevc_host_config h;
    memset(&h, 0, sizeof(h));
    h.struct_size = (uint32_t)sizeof(h);
    h.abi_version = CHEVC_ABI_VERSION;
    h.backend = be;
    h.input_format = (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B;
    h.allowed_origins_mask = (uint64_t)CHEVC_ORIGIN_MASK_MOCK;
    h.required_caps = (uint64_t)CHEVC_CAP_MOCK;
    h.max_inflight_tasks = (uint32_t)max_inflight;
    h.max_queued_tasks = 8;
    h.max_output_frames = 8;
    h.task_timeout_ms = 1000;
    h.label = "host-error-leak-repro";

    chevc_session *sess = NULL;
    st = chevc_session_create(&h, &sess);
    printf("CASE %s (max_inflight=%d fault_kind=%d fault_idx=%d recover=%d): session_create=%d\n",
           tag, max_inflight, fault_kind, fault_index, do_recover, (int)st);
    if (st != CHEVC_OK || !sess) {
        be->ops->destroy(be->ctx);
        return 2;
    }

    size_t consumed = 0;
    st = chevc_session_feed(sess, (const uint8_t *)sample_data, sample_size, &consumed, 0);
    if (st == CHEVC_OK) st = chevc_session_finish_input(sess);
    uint64_t now = 0;
    int guard = 0;
    chevc_status first_err = CHEVC_OK;
    chevc_pump_result pr;
    memset(&pr, 0, sizeof(pr));
    while (guard++ < 100000) {
        memset(&pr, 0, sizeof(pr));
        pr.struct_size = (uint32_t)sizeof(pr);
        st = chevc_session_pump(sess, now, &pr);
        if (st != CHEVC_OK) { first_err = st; break; }
        if (pr.drain_complete) break;
        now += 33;
    }
    printf("  pass1: pump result=%d tasks_failed=%u drained=%u\n", (int)first_err, pr.tasks_failed, pr.drain_complete);
    dump_stats("after error", be);
    if (do_recover) {
        st = chevc_session_recover(sess);
        chevc_session_stats ss;
        memset(&ss, 0, sizeof(ss));
        ss.struct_size = (uint32_t)sizeof(ss);
        (void)chevc_session_get_stats(sess, &ss);
        printf("  chevc_session_recover=%d session_epoch=%u\n", (int)st, ss.epoch);
        dump_stats("after recover", be);
    }
    chevc_session_destroy(sess);
    dump_stats("after session_destroy", be);

    cined5500_mock_stats ms;
    memset(&ms, 0, sizeof(ms));
    ms.struct_size = (uint32_t)sizeof(ms);
    if (cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK) {
        out->live_surfaces_after_destroy = ms.live_surfaces;
        out->live_buffers_after_destroy = ms.live_buffers;
        out->leaked = (ms.live_surfaces != 0 || ms.live_buffers != 0) ? 1 : 0;
    }
    out->free_buf_fail = trace.free_buf_fail;
    out->free_frame_fail = trace.free_frame_fail;
    out->cancel_not_found = trace.cancel_not_found;
    be->ops->destroy(be->ctx);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <p2_root>\n", argv[0]);
        return 2;
    }
    char path[1024];
    snprintf(path, sizeof(path), "%s/samples/sample_main_128x96_6f.h265", argv[1]);
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); return 2; }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len <= 0) { fclose(f); return 2; }
    char *data = (char *)malloc((size_t)len);
    if (!data) { fclose(f); return 2; }
    if (fread(data, 1, (size_t)len, f) != (size_t)len) { free(data); fclose(f); return 2; }
    fclose(f);

    printf("=== HOST-1 reproducer: Host error/recover-path resource leak (Host + Mock public API only, no adapter) ===\n");
    printf("sample: %s (%ld bytes)\n", path, len);

    CaseResult control, inflight1, repro, submit_err;
    run_case("control-normal", data, (size_t)len, 2, 0, 0, 0, 0, &control);
    run_case("boundary-inflight1-complete-error", data, (size_t)len, 1, 1, 2, 1, 1, &inflight1);
    run_case("REPRO-inflight2-complete-error", data, (size_t)len, 2, 1, 2, 1, 1, &repro);
    run_case("boundary-inflight2-submit-error", data, (size_t)len, 2, 2, 2, 1, 0, &submit_err);

    printf("\n=== summary ===\n");
    printf("control-normal:                        leaked=%d (live_surfaces=%u live_buffers=%u)\n",
           control.leaked, control.live_surfaces_after_destroy, control.live_buffers_after_destroy);
    printf("boundary-inflight1-complete-error:     leaked=%d (live_surfaces=%u live_buffers=%u)\n",
           inflight1.leaked, inflight1.live_surfaces_after_destroy, inflight1.live_buffers_after_destroy);
    printf("REPRO-inflight2-complete-error:        leaked=%d (live_surfaces=%u live_buffers=%u) "
           "free_buffer_fail=%d free_frame_fail=%d cancel_task_not_found=%d\n",
           repro.leaked, repro.live_surfaces_after_destroy, repro.live_buffers_after_destroy,
           repro.free_buf_fail, repro.free_frame_fail, repro.cancel_not_found);
    printf("boundary-inflight2-submit-error:       leaked=%d (live_surfaces=%u live_buffers=%u)\n",
           submit_err.leaked, submit_err.live_surfaces_after_destroy, submit_err.live_buffers_after_destroy);

    int verdict = 0;
    if (control.leaked) { printf("VERDICT: control failed (unexpected normal-path leak)\n"); verdict = 2; }
    else if (repro.leaked && repro.free_buf_fail >= 1 && repro.free_frame_fail >= 1) {
        printf("VERDICT: HOST-1 REPRODUCED — Host error/recover path leaks %u surface(s) + %u input buffer(s); "
               "backend FREE_BUFFER/FREE_FRAME returned CHEVC_ERR_STATE (refs still held by queued completion) "
               "and were not retried after reset.\n",
               repro.live_surfaces_after_destroy, repro.live_buffers_after_destroy);
        verdict = 1;
    } else if (!repro.leaked) {
        printf("VERDICT: no leak observed today (HOST-1 appears fixed or behavior changed)\n");
        verdict = 0;
    } else {
        printf("VERDICT: leak observed but trace did not show expected failed-free sequence\n");
        verdict = 1;
    }
    free(data);
    return verdict;
}
