/*
 * SPDX-License-Identifier: MIT
 *
 * cine_monitor_adapter.c -- CineMonitor experimental integration adapter (P2, C11).
 *
 * Host-only. Uses only the frozen P2 public contract (chevc_session_* API,
 * chevc_frame / chevc_completion / chevc_session_stats structs, enums) and
 * never touches a device, IOKit, IOSurface, Metal, audio or firmware.
 * See cine_monitor_adapter.h and docs/cinemonitor-adapter.md.
 */
#include "cine_monitor_adapter.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHEVC_CM_ADAPTER_MAGIC UINT32_C(0x434D4144) /* 'CMAD' */

struct chevc_cm_adapter {
    uint32_t magic;
    chevc_cm_adapter_config cfg;
    chevc_session *session;
    chevc_cm_frame_sink_ops sink;
    chevc_cm_backend_state state;
    chevc_cm_stats stats;
    double lat_samples[64];
    int lat_count;
    int lat_head;
};

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

static void copy_text(char *dst, size_t n, const char *src)
{
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    for (; i + 1 < n && src[i] != '\0'; i++) dst[i] = src[i];
    dst[i] = '\0';
}

static int fmt_text(char *dst, size_t n, const char *fmt, const char *a, const char *b)
{
    if (!dst || n == 0) return -1;
    int w = snprintf(dst, n, fmt, a ? a : "", b ? b : "");
    if (w < 0 || (size_t)w >= n) { dst[0] = '\0'; return -1; }
    return 0;
}

static const char *requested_name(uint32_t kind)
{
    switch (kind) {
        case CHEVC_CM_BACKEND_AUTO: return "auto";
        case CHEVC_CM_BACKEND_FFMPEG_NEON: return "ffmpeg_neon";
        case CHEVC_CM_BACKEND_D5500_HW: return "cine_d5500_hw";
        case CHEVC_CM_BACKEND_MOCK: return "mock";
        default: return "unknown";
    }
}

const char *chevc_cm_reason_name(uint32_t reason)
{
    switch (reason) {
        case CHEVC_CM_REASON_NONE: return "NONE";
        case CHEVC_CM_REASON_NOT_BUILT: return "NOT_BUILT";
        case CHEVC_CM_REASON_EXPERIMENT_LOCKED: return "EXPERIMENT_LOCKED";
        case CHEVC_CM_REASON_NO_BACKEND: return "NO_BACKEND";
        case CHEVC_CM_REASON_CAPABILITY_MISSING: return "CAPABILITY_MISSING";
        case CHEVC_CM_REASON_HW_UNAVAILABLE: return "HW_UNAVAILABLE";
        case CHEVC_CM_REASON_FIRMWARE: return "FIRMWARE";
        case CHEVC_CM_REASON_TIMEOUT: return "TIMEOUT";
        case CHEVC_CM_REASON_OUTPUT_FORMAT: return "OUTPUT_FORMAT";
        case CHEVC_CM_REASON_ORIGIN_VIOLATION: return "ORIGIN_VIOLATION";
        case CHEVC_CM_REASON_BACKEND_FAILURE: return "BACKEND_FAILURE";
        case CHEVC_CM_REASON_SESSION_ERROR: return "SESSION_ERROR";
        case CHEVC_CM_REASON_MOCK_NOT_ALLOWED: return "MOCK_NOT_ALLOWED";
        case CHEVC_CM_REASON_SOFTWARE_UNAVAILABLE: return "SOFTWARE_UNAVAILABLE";
        default: return "UNKNOWN";
    }
}

const char *chevc_cm_active_name(uint32_t active)
{
    switch (active) {
        case CHEVC_CM_ACTIVE_NONE: return "none";
        case CHEVC_CM_ACTIVE_FFMPEG_NEON: return "ffmpeg_neon";
        case CHEVC_CM_ACTIVE_D5500_HW: return "cine_d5500_hw";
        case CHEVC_CM_ACTIVE_MOCK: return "mock";
        default: return "unknown";
    }
}

const char *chevc_cm_status_name(uint32_t status)
{
    switch (status) {
        case CHEVC_CM_STATUS_UNAVAILABLE: return "unavailable";
        case CHEVC_CM_STATUS_ACTIVE: return "active";
        case CHEVC_CM_STATUS_FALLBACK: return "fallback";
        case CHEVC_CM_STATUS_ERROR: return "error";
        default: return "unknown";
    }
}

static uint32_t reason_from_status(chevc_status st, uint32_t detail_code)
{
    switch (st) {
        case CHEVC_ERR_HW_UNAVAILABLE: return CHEVC_CM_REASON_HW_UNAVAILABLE;
        case CHEVC_ERR_FIRMWARE: return CHEVC_CM_REASON_FIRMWARE;
        case CHEVC_ERR_TIMEOUT: return CHEVC_CM_REASON_TIMEOUT;
        case CHEVC_ERR_ORIGIN_VIOLATION: return CHEVC_CM_REASON_ORIGIN_VIOLATION;
        case CHEVC_ERR_UNSUPPORTED:
            /* output-format pixel format values are 1..4 (chevc_pixel_format) */
            if (detail_code >= 1u && detail_code <= 4u) return CHEVC_CM_REASON_OUTPUT_FORMAT;
            return CHEVC_CM_REASON_CAPABILITY_MISSING;
        case CHEVC_ERR_NOT_IMPLEMENTED: return CHEVC_CM_REASON_NOT_BUILT;
        case CHEVC_ERR_BACKEND_UNAVAILABLE:
        case CHEVC_ERR_BACKEND_FAILURE:
        case CHEVC_ERR_QUEUE_FULL:
        case CHEVC_ERR_NO_MEMORY:
        case CHEVC_ERR_PROTOCOL:
        case CHEVC_ERR_INVALID_ARGUMENT:
            return CHEVC_CM_REASON_BACKEND_FAILURE;
        default:
            return CHEVC_CM_REASON_SESSION_ERROR;
    }
}

static uint32_t expected_origin_for_active(uint32_t active)
{
    switch (active) {
        case CHEVC_CM_ACTIVE_MOCK: return (uint32_t)CHEVC_FRAME_ORIGIN_MOCK;
        case CHEVC_CM_ACTIVE_D5500_HW: return (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE;
        case CHEVC_CM_ACTIVE_FFMPEG_NEON: return (uint32_t)CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE;
        default: return (uint32_t)CHEVC_FRAME_ORIGIN_UNKNOWN;
    }
}

static void lat_push(chevc_cm_adapter *a, double ms)
{
    a->lat_samples[a->lat_head] = ms;
    a->lat_head = (a->lat_head + 1) & 63;
    if (a->lat_count < 64) a->lat_count++;
    a->stats.decode_avg_ms = 0.0;
    a->stats.decode_p95_ms = 0.0;
    a->stats.decode_max_ms = 0.0;
    if (a->lat_count <= 0) return;
    double tmp[64];
    double sum = 0.0;
    for (int i = 0; i < a->lat_count; i++) {
        tmp[i] = a->lat_samples[i];
        sum += tmp[i];
    }
    for (int i = 1; i < a->lat_count; i++) {
        double v = tmp[i];
        int j = i - 1;
        while (j >= 0 && tmp[j] > v) { tmp[j + 1] = tmp[j]; j--; }
        tmp[j + 1] = v;
    }
    int p95 = (int)((a->lat_count - 1) * 0.95);
    if (p95 < 0) p95 = 0;
    if (p95 >= a->lat_count) p95 = a->lat_count - 1;
    a->stats.decode_avg_ms = sum / (double)a->lat_count;
    a->stats.decode_p95_ms = tmp[p95];
    a->stats.decode_max_ms = tmp[a->lat_count - 1];
}

/* ------------------------------------------------------------------------- */
/* Session creation / software fallback                                      */
/* ------------------------------------------------------------------------- */

static chevc_status adapter_create_session(chevc_cm_adapter *a, uint64_t origins_mask, uint64_t required_caps)
{
    if (!a->cfg.backend) return CHEVC_ERR_INVALID_ARGUMENT;
    chevc_host_config hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.struct_size = (uint32_t)sizeof(hcfg);
    hcfg.abi_version = CHEVC_ABI_VERSION;
    hcfg.backend = a->cfg.backend;
    hcfg.flags = 0;
    hcfg.input_format = (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B;
    hcfg.allowed_origins_mask = origins_mask;
    hcfg.required_caps = required_caps;
    hcfg.max_inflight_tasks = a->cfg.max_inflight_tasks;
    hcfg.max_queued_tasks = a->cfg.max_queued_tasks;
    hcfg.max_output_frames = a->cfg.max_output_frames;
    hcfg.task_timeout_ms = a->cfg.task_timeout_ms;
    /* hcfg.limits left zeroed => host treats as chevc_limits_default() */
    hcfg.trace_hook = NULL;
    hcfg.trace_user = NULL;
    hcfg.label = "cinemonitor-adapter";

    chevc_session *session = NULL;
    chevc_status st = chevc_session_create(&hcfg, &session);
    if (st == CHEVC_OK && session != NULL) {
        a->session = session;
        return CHEVC_OK;
    }
    if (session != NULL) chevc_session_destroy(session);
    if (st == CHEVC_OK) return CHEVC_ERR_BACKEND_FAILURE;
    return st;
}

static void adapter_apply_software_fallback(chevc_cm_adapter *a, uint32_t reason,
                                            int32_t last_status, int invoke_cb,
                                            const char *detail)
{
    if (a->session != NULL) {
        chevc_session_destroy(a->session);
        a->session = NULL;
    }
    a->state.active = CHEVC_CM_ACTIVE_FFMPEG_NEON;
    a->state.status = CHEVC_CM_STATUS_FALLBACK;
    a->state.reason = reason;
    a->state.fallback_reason = reason;
    a->state.fallback_count += 1;
    a->state.is_hardware = 0;
    a->state.is_simulation = 0;
    a->state.zero_copy = 0;
    a->state.last_status = last_status;
    a->state.epoch += 1;
    a->state.needs_keyframe = 1;
    copy_text(a->state.active_backend_name, sizeof(a->state.active_backend_name), "ffmpeg_neon");
    copy_text(a->state.detail, sizeof(a->state.detail), detail ? detail : "switched to FFmpeg NEON software fallback");
    if (a->state.probe.attempted) {
        a->state.probe.available = 0;
        a->state.probe.reason = reason;
        a->state.probe.last_status = last_status;
    }
    a->stats.fallback_count = a->state.fallback_count;
    a->stats.is_hardware = 0;
    a->stats.zero_copy = 0;
    a->stats.epoch = a->state.epoch;
    a->stats.in_flight = 0;
    a->stats.queue_depth = 0;
    a->stats.output_pending = 0;
    a->stats.frames_held = 0;
    a->stats.last_error_status = (uint32_t)(last_status < 0 ? last_status : 0);
    if (invoke_cb) {
        chevc_cm_software_fallback_fn cb = a->cfg.on_software_fallback;
        if (cb != NULL) cb(a->cfg.software_fallback_user, reason, a->state.epoch);
    }
}

/* ------------------------------------------------------------------------- */
/* Public: lifecycle                                                         */
/* ------------------------------------------------------------------------- */

chevc_status chevc_cm_adapter_create(const chevc_cm_adapter_config *cfg, chevc_cm_adapter **out_adapter)
{
    if (!cfg || !out_adapter) return CHEVC_ERR_INVALID_ARGUMENT;
    *out_adapter = NULL;
    if (cfg->struct_size < sizeof(chevc_cm_adapter_config)) return CHEVC_ERR_INVALID_ARGUMENT;
    if (cfg->abi_version != CHEVC_CM_ADAPTER_ABI_VERSION) return CHEVC_ERR_INVALID_ARGUMENT;
    if (cfg->requested_backend > (uint32_t)CHEVC_CM_BACKEND_MOCK) return CHEVC_ERR_INVALID_ARGUMENT;

    chevc_cm_adapter *a = (chevc_cm_adapter *)calloc(1, sizeof(*a));
    if (!a) return CHEVC_ERR_NO_MEMORY;
    a->magic = CHEVC_CM_ADAPTER_MAGIC;
    a->cfg = *cfg;
    a->state.requested = cfg->requested_backend;
    a->state.active = CHEVC_CM_ACTIVE_NONE;
    a->state.status = CHEVC_CM_STATUS_UNAVAILABLE;
    a->state.reason = CHEVC_CM_REASON_NONE;
    a->state.probe.flags = cfg->flags;
    a->state.probe.reason = CHEVC_CM_REASON_NONE;
    a->stats.struct_size = (uint32_t)sizeof(chevc_cm_stats);
    copy_text(a->state.active_backend_name, sizeof(a->state.active_backend_name), "none");

    int allow_sw = (cfg->flags & CHEVC_CM_FLAG_ALLOW_SW_FALLBACK) != 0;
    uint32_t req = cfg->requested_backend;

    if (req == (uint32_t)CHEVC_CM_BACKEND_MOCK) {
        if ((cfg->flags & CHEVC_CM_FLAG_MOCK_TEST_MODE) == 0) {
            a->state.status = CHEVC_CM_STATUS_UNAVAILABLE;
            a->state.reason = CHEVC_CM_REASON_MOCK_NOT_ALLOWED;
            copy_text(a->state.detail, sizeof(a->state.detail),
                      "MOCK backend refused: CHEVC_CM_FLAG_MOCK_TEST_MODE not set");
            a->state.last_status = (int32_t)CHEVC_ERR_BACKEND_UNAVAILABLE;
            *out_adapter = a;
            return CHEVC_OK;
        }
        if (cfg->backend == NULL) {
            a->state.status = CHEVC_CM_STATUS_UNAVAILABLE;
            a->state.reason = CHEVC_CM_REASON_NO_BACKEND;
            copy_text(a->state.detail, sizeof(a->state.detail), "MOCK requested but no chevc_backend handle supplied");
            a->state.last_status = (int32_t)CHEVC_ERR_INVALID_ARGUMENT;
            *out_adapter = a;
            return CHEVC_OK;
        }
        a->state.probe.attempted = 1;
        chevc_status st = adapter_create_session(a, (uint64_t)CHEVC_ORIGIN_MASK_MOCK, (uint64_t)CHEVC_CAP_MOCK);
        a->state.probe.last_status = (int32_t)st;
        a->state.last_status = (int32_t)st;
        if (st == CHEVC_OK) {
            a->state.active = CHEVC_CM_ACTIVE_MOCK;
            a->state.status = CHEVC_CM_STATUS_ACTIVE;
            a->state.reason = CHEVC_CM_REASON_NONE;
            a->state.is_simulation = 1;
            a->state.is_hardware = 0;
            a->state.zero_copy = 0;
            copy_text(a->state.active_backend_name, sizeof(a->state.active_backend_name), "mock");
            copy_text(a->state.detail, sizeof(a->state.detail),
                      "MOCK test backend active (simulation only, NOT hardware, NOT decoded pixels)");
            a->state.probe.available = 0;
            a->state.probe.reason = CHEVC_CM_REASON_NONE;
            copy_text(a->state.probe.detail, sizeof(a->state.probe.detail), "mock test-only session active");
        } else {
            a->state.status = CHEVC_CM_STATUS_UNAVAILABLE;
            a->state.reason = reason_from_status(st, 0);
            snprintf(a->state.detail, sizeof(a->state.detail),
                     "mock chevc_session_create failed (status=%d)", (int)st);
        }
        *out_adapter = a;
        return CHEVC_OK;
    }

    if (req == (uint32_t)CHEVC_CM_BACKEND_FFMPEG_NEON) {
        if (allow_sw) {
            a->state.active = CHEVC_CM_ACTIVE_FFMPEG_NEON;
            a->state.status = CHEVC_CM_STATUS_ACTIVE;
            a->state.reason = CHEVC_CM_REASON_NONE;
            copy_text(a->state.active_backend_name, sizeof(a->state.active_backend_name), "ffmpeg_neon");
            copy_text(a->state.detail, sizeof(a->state.detail),
                      "FFmpeg NEON software path explicitly requested (CineMonitor existing decoder)");
            a->state.last_status = (int32_t)CHEVC_OK;
        } else {
            a->state.status = CHEVC_CM_STATUS_UNAVAILABLE;
            a->state.reason = CHEVC_CM_REASON_SOFTWARE_UNAVAILABLE;
            copy_text(a->state.detail, sizeof(a->state.detail),
                      "FFmpeg NEON requested but CHEVC_CM_FLAG_ALLOW_SW_FALLBACK not set");
            a->state.last_status = (int32_t)CHEVC_ERR_BACKEND_UNAVAILABLE;
        }
        *out_adapter = a;
        return CHEVC_OK;
    }

    /* AUTO or D5500_HW: try hardware path first via public chevc_session_create(). */
    uint32_t hw_reason = CHEVC_CM_REASON_NOT_BUILT;
    int32_t hw_last = (int32_t)CHEVC_ERR_HW_UNAVAILABLE;
    char hw_detail[160];
    copy_text(hw_detail, sizeof(hw_detail),
              "no chevc_backend hardware handle supplied; real D5500 path not built in this round");

    if (cfg->backend != NULL) {
        a->state.probe.attempted = 1;
        chevc_status st = adapter_create_session(a, (uint64_t)CHEVC_ORIGIN_MASK_D5500_HARDWARE,
                                                 (uint64_t)CHEVC_CAP_HW_DECODE);
        a->state.probe.last_status = (int32_t)st;
        a->state.last_status = (int32_t)st;
        if (st == CHEVC_OK) {
            if ((cfg->flags & CHEVC_CM_FLAG_ALLOW_HW_ACTIVE) == 0) {
                /* Refuse to claim hardware-active unless explicitly unlocked for an approved
                 * independent experiment. Even a success from a test double is not HW evidence. */
                if (a->session != NULL) {
                    chevc_session_destroy(a->session);
                    a->session = NULL;
                }
                hw_reason = CHEVC_CM_REASON_EXPERIMENT_LOCKED;
                hw_last = (int32_t)CHEVC_ERR_HW_UNAVAILABLE;
                copy_text(hw_detail, sizeof(hw_detail),
                          "HW claim locked: CHEVC_CM_FLAG_ALLOW_HW_ACTIVE not set (default P2 stock environment)");
            } else {
                a->state.active = CHEVC_CM_ACTIVE_D5500_HW;
                a->state.status = CHEVC_CM_STATUS_ACTIVE;
                a->state.reason = CHEVC_CM_REASON_NONE;
                a->state.is_hardware = 0; /* flips to 1 only after first real D5500_HARDWARE frame */
                a->state.is_simulation = 0;
                a->state.zero_copy = 0;   /* host placeholder; real IOSurface not implemented */
                copy_text(a->state.active_backend_name, sizeof(a->state.active_backend_name), "cine_d5500_hw");
                copy_text(a->state.detail, sizeof(a->state.detail),
                          "D5500 HW backend session active (independent experiment only); is_hardware=0 until first hardware frame");
                a->state.probe.attempted = 1;
                a->state.probe.available = 1;
                a->state.probe.reason = CHEVC_CM_REASON_NONE;
                a->state.probe.last_status = (int32_t)CHEVC_OK;
                copy_text(a->state.probe.detail, sizeof(a->state.probe.detail),
                          "hardware-capable backend accepted by chevc_session_create (HW mask + HW_DECODE); host simulation/experiment only");
                *out_adapter = a;
                return CHEVC_OK;
            }
        } else {
            hw_reason = reason_from_status(st, 0);
            hw_last = (int32_t)st;
            snprintf(hw_detail, sizeof(hw_detail),
                     "chevc_session_create(HW mask=CHEVC_ORIGIN_MASK_D5500_HARDWARE, caps=CHEVC_CAP_HW_DECODE) returned %d (%s)",
                     (int)st, chevc_cm_reason_name(hw_reason));
        }
    }

    a->state.probe.available = 0;
    a->state.probe.reason = hw_reason;
    a->state.probe.last_status = hw_last;
    copy_text(a->state.probe.detail, sizeof(a->state.probe.detail), hw_detail);

    if (allow_sw) {
        adapter_apply_software_fallback(a, hw_reason, hw_last, 1, hw_detail);
    } else {
        a->state.active = CHEVC_CM_ACTIVE_NONE;
        a->state.status = CHEVC_CM_STATUS_UNAVAILABLE;
        a->state.reason = hw_reason;
        a->state.last_status = hw_last;
        a->state.is_hardware = 0;
        a->state.is_simulation = 0;
        a->state.zero_copy = 0;
        copy_text(a->state.active_backend_name, sizeof(a->state.active_backend_name), "none");
        copy_text(a->state.detail, sizeof(a->state.detail), hw_detail);
    }
    *out_adapter = a;
    return CHEVC_OK;
}

void chevc_cm_adapter_destroy(chevc_cm_adapter **adapter)
{
    if (!adapter || !*adapter) return;
    chevc_cm_adapter *a = *adapter;
    if (a->magic != CHEVC_CM_ADAPTER_MAGIC) return;
    if (a->session != NULL) {
        chevc_session_destroy(a->session);
        a->session = NULL;
    }
    a->magic = 0;
    free(a);
    *adapter = NULL;
}

/* ------------------------------------------------------------------------- */
/* Wiring                                                                    */
/* ------------------------------------------------------------------------- */

void chevc_cm_adapter_set_frame_sink(chevc_cm_adapter *adapter, const chevc_cm_frame_sink_ops *sink)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return;
    if (sink) adapter->sink = *sink;
    else memset(&adapter->sink, 0, sizeof(adapter->sink));
}

void chevc_cm_adapter_set_software_fallback(chevc_cm_adapter *adapter,
                                            chevc_cm_software_fallback_fn cb, void *user)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return;
    adapter->cfg.on_software_fallback = cb;
    adapter->cfg.software_fallback_user = user;
}

/* ------------------------------------------------------------------------- */
/* Host session driving                                                      */
/* ------------------------------------------------------------------------- */

chevc_status chevc_cm_adapter_feed(chevc_cm_adapter *adapter, const uint8_t *data, size_t size,
                                   size_t *out_consumed, uint32_t flags)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return CHEVC_ERR_INVALID_ARGUMENT;
    if (!adapter->session) return CHEVC_ERR_STATE;
    chevc_status st = chevc_session_feed(adapter->session, data, size, out_consumed, flags);
    if (st != CHEVC_OK) {
        uint32_t detail = 0;
        chevc_error_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.struct_size = (uint32_t)sizeof(ev);
        if (chevc_session_get_last_error(adapter->session, &ev) == CHEVC_OK) detail = ev.detail_code;
        (void)chevc_cm_adapter_handle_error(adapter, st, detail);
    }
    return st;
}

chevc_status chevc_cm_adapter_finish_input(chevc_cm_adapter *adapter)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return CHEVC_ERR_INVALID_ARGUMENT;
    if (!adapter->session) return CHEVC_ERR_STATE;
    chevc_status st = chevc_session_finish_input(adapter->session);
    if (st != CHEVC_OK) (void)chevc_cm_adapter_handle_error(adapter, st, 0);
    return st;
}

chevc_status chevc_cm_adapter_pump(chevc_cm_adapter *adapter, uint64_t now_ms,
                                   chevc_pump_result *out_pump)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return CHEVC_ERR_INVALID_ARGUMENT;
    if (!adapter->session) {
        if (adapter->state.active == CHEVC_CM_ACTIVE_FFMPEG_NEON) return CHEVC_OK;
        return CHEVC_ERR_STATE;
    }
    chevc_pump_result pr;
    memset(&pr, 0, sizeof(pr));
    pr.struct_size = (uint32_t)sizeof(pr);
    chevc_status st = chevc_session_pump(adapter->session, now_ms, &pr);
    if (out_pump) *out_pump = pr;

    if (st == CHEVC_OK) {
        for (int guard = 0; guard < 32; guard++) {
            chevc_session *s = adapter->session;
            if (!s) break;
            chevc_frame fr;
            memset(&fr, 0, sizeof(fr));
            fr.struct_size = (uint32_t)sizeof(fr);
            chevc_status ns = chevc_session_next_frame(s, &fr);
            if (ns != CHEVC_OK) break;
            chevc_status ds = chevc_cm_adapter_deliver_frame(adapter, &fr);
            chevc_session_release_frame(s, fr.frame_id);
            if (ds != CHEVC_OK) {
                (void)chevc_cm_adapter_handle_error(adapter, ds, fr.format);
                if (!adapter->session) break;
            }
        }
    }
    chevc_session *s2 = adapter->session;
    if (s2) {
        chevc_session_stats sst;
        memset(&sst, 0, sizeof(sst));
        sst.struct_size = (uint32_t)sizeof(sst);
        if (chevc_session_get_stats(s2, &sst) == CHEVC_OK) {
            chevc_cm_adapter_apply_session_stats(adapter, &sst);
        }
    }
    if (st != CHEVC_OK) {
        uint32_t detail = 0;
        chevc_session *s3 = adapter->session;
        if (s3) {
            chevc_error_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.struct_size = (uint32_t)sizeof(ev);
            if (chevc_session_get_last_error(s3, &ev) == CHEVC_OK) detail = ev.detail_code;
        }
        adapter->stats.frames_failed += 1;
        if (st == CHEVC_ERR_TIMEOUT) adapter->stats.frames_timed_out += 1;
        (void)chevc_cm_adapter_handle_error(adapter, st, detail);
    } else {
        adapter->state.last_status = (int32_t)CHEVC_OK;
    }
    return st;
}

chevc_status chevc_cm_adapter_reset(chevc_cm_adapter *adapter)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return CHEVC_ERR_INVALID_ARGUMENT;
    if (adapter->state.active == CHEVC_CM_ACTIVE_NONE &&
        adapter->state.status == CHEVC_CM_STATUS_UNAVAILABLE) {
        return CHEVC_ERR_STATE;
    }
    adapter->stats.reset_count += 1;
    adapter->state.epoch += 1;
    adapter->state.needs_keyframe = 1;
    adapter->state.is_hardware = 0;
    adapter->stats.is_hardware = 0;
    adapter->stats.epoch = adapter->state.epoch;
    adapter->stats.window_frames_output = 0;
    adapter->stats.in_flight = 0;
    adapter->stats.queue_depth = 0;
    adapter->stats.output_pending = 0;
    adapter->stats.frames_held = 0;
    adapter->stats.last_error_status = 0;
    adapter->stats.last_error_detail = 0;
    adapter->state.last_status = (int32_t)CHEVC_OK;

    if (adapter->session != NULL) {
        chevc_status st = chevc_session_recover(adapter->session);
        if (st != CHEVC_OK) {
            (void)chevc_cm_adapter_handle_error(adapter, st, 0);
            return st;
        }
        if (adapter->state.status == CHEVC_CM_STATUS_ERROR) adapter->state.status = CHEVC_CM_STATUS_ACTIVE;
        adapter->state.reason = CHEVC_CM_REASON_NONE;
        adapter->state.last_status = (int32_t)CHEVC_OK;
        chevc_session_stats sst;
        memset(&sst, 0, sizeof(sst));
        sst.struct_size = (uint32_t)sizeof(sst);
        if (chevc_session_get_stats(adapter->session, &sst) == CHEVC_OK) {
            /* keep adapter epoch in lockstep with the Host session epoch */
            adapter->state.epoch = sst.epoch;
            adapter->stats.epoch = sst.epoch;
        }
        return CHEVC_OK;
    }
    if (adapter->state.active == CHEVC_CM_ACTIVE_FFMPEG_NEON) {
        adapter->state.status = (adapter->state.fallback_count > 0)
            ? CHEVC_CM_STATUS_FALLBACK : CHEVC_CM_STATUS_ACTIVE;
        adapter->state.last_status = (int32_t)CHEVC_OK;
        return CHEVC_OK;
    }
    return CHEVC_ERR_STATE;
}

/* ------------------------------------------------------------------------- */
/* Frame output mapping                                                      */
/* ------------------------------------------------------------------------- */

static void fill_common_desc(chevc_cm_frame_sink_desc *d, const chevc_frame *f)
{
    memset(d, 0, sizeof(*d));
    d->struct_size = (uint32_t)sizeof(*d);
    d->width = f->width;
    d->height = f->height;
    d->frame_flags = f->flags;
    d->frame_id = f->frame_id;
    d->task_id = f->task_id;
    d->surface_id = f->surface_id;
    d->sequence = f->sequence;
    d->poc = f->poc;
    d->epoch = f->epoch;
    d->bit_depth_luma = f->bit_depth_luma;
    d->bit_depth_chroma = f->bit_depth_chroma;
    d->chroma_format_idc = f->chroma_format_idc;
    d->pts_us = 0;
    for (int i = 0; i < 3; i++) {
        d->stride[i] = f->stride[i];
        d->plane_size[i] = f->plane_size[i];
        d->plane[i] = f->plane[i];
    }
}

chevc_status chevc_cm_adapter_deliver_frame(chevc_cm_adapter *adapter, const chevc_frame *frame)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC || !frame) return CHEVC_ERR_INVALID_ARGUMENT;
    if (frame->struct_size < sizeof(chevc_frame)) return CHEVC_ERR_INVALID_ARGUMENT;

    if (adapter->state.active == CHEVC_CM_ACTIVE_NONE ||
        (adapter->state.status != CHEVC_CM_STATUS_ACTIVE && adapter->state.status != CHEVC_CM_STATUS_FALLBACK)) {
        adapter->stats.frames_rejected += 1;
        return CHEVC_ERR_STATE;
    }
    if (adapter->state.status == CHEVC_CM_STATUS_FALLBACK &&
        adapter->state.active != CHEVC_CM_ACTIVE_FFMPEG_NEON) {
        adapter->stats.frames_rejected += 1;
        return CHEVC_ERR_STATE;
    }
    if (frame->epoch != adapter->state.epoch) {
        adapter->stats.frames_stale_dropped += 1;
        return CHEVC_ERR_STATE;
    }
    if (frame->width == 0 || frame->height == 0) {
        adapter->stats.frames_rejected += 1;
        return CHEVC_ERR_INVALID_ARGUMENT;
    }

    chevc_cm_frame_sink_desc d;
    fill_common_desc(&d, frame);

    if (adapter->state.active == CHEVC_CM_ACTIVE_MOCK) {
        if (frame->origin != (uint32_t)CHEVC_FRAME_ORIGIN_MOCK) {
            /* MOCK backend must never present hardware/software-reference origin. */
            adapter->stats.frames_rejected += 1;
            adapter->stats.last_error_status = (uint32_t)CHEVC_ERR_ORIGIN_VIOLATION;
            return CHEVC_ERR_ORIGIN_VIOLATION;
        }
        d.kind = (uint32_t)CHEVC_CM_SINK_KIND_SYNTHETIC_PLACEHOLDER;
        d.pixel_format = frame->format;
        d.origin = (uint32_t)CHEVC_FRAME_ORIGIN_MOCK;
        d.origin_caps = frame->origin_caps;
        d.is_placeholder = 1; /* mock is never decoded pixels */
        d.is_simulation = 1;
        d.is_hardware_pixels = 0;
        d.zero_copy = 0;
        d.surface_backing = (uint32_t)CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER;
        d.placeholder_surface_id = frame->surface_id ? frame->surface_id : 1u;
    } else if (adapter->state.active == CHEVC_CM_ACTIVE_D5500_HW) {
        if (frame->origin != (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE) {
            adapter->stats.frames_rejected += 1;
            adapter->stats.last_error_status = (uint32_t)CHEVC_ERR_ORIGIN_VIOLATION;
            return CHEVC_ERR_ORIGIN_VIOLATION;
        }
        if ((frame->origin_caps & (uint64_t)CHEVC_CAP_HW_DECODE) == 0) {
            adapter->stats.frames_rejected += 1;
            adapter->stats.last_error_status = (uint32_t)CHEVC_ERR_ORIGIN_VIOLATION;
            return CHEVC_ERR_ORIGIN_VIOLATION;
        }
        if (frame->is_placeholder != 0 || (frame->flags & (uint32_t)CHEVC_FRAME_FLAG_SYNTHETIC) != 0) {
            adapter->stats.frames_rejected += 1;
            adapter->stats.last_error_status = (uint32_t)CHEVC_ERR_ORIGIN_VIOLATION;
            return CHEVC_ERR_ORIGIN_VIOLATION;
        }
        if (frame->format != (uint32_t)CHEVC_PIXFMT_NV12 ||
            frame->bit_depth_luma != 8 || frame->bit_depth_chroma != 8 ||
            frame->chroma_format_idc != 1) {
            /* CineMonitor Metal renderer supports only 8-bit 4:2:0 NV12 / 3-plane YUV420P. */
            adapter->stats.frames_rejected += 1;
            adapter->stats.last_error_status = (uint32_t)CHEVC_ERR_UNSUPPORTED;
            adapter->stats.last_error_detail = frame->format;
            return CHEVC_ERR_UNSUPPORTED;
        }
        d.kind = (uint32_t)CHEVC_CM_SINK_KIND_NV12_420V_PLACEHOLDER;
        d.pixel_format = (uint32_t)CHEVC_PIXFMT_NV12;
        d.origin = (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE;
        d.origin_caps = frame->origin_caps;
        d.is_placeholder = 0;
        d.is_simulation = 0;
        d.is_hardware_pixels = 1;
        d.zero_copy = 0; /* real CVPixelBuffer/IOSurface is NOT implemented on host */
        d.surface_backing = (uint32_t)CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER;
        uint32_t pid = 0x80000000u | (frame->surface_id & 0x7fffffffu);
        d.placeholder_surface_id = pid ? pid : 0x80000001u;
        d.plane[2] = NULL;
        d.stride[2] = 0;
        d.plane_size[2] = 0;
    } else if (adapter->state.active == CHEVC_CM_ACTIVE_FFMPEG_NEON) {
        if (frame->origin != (uint32_t)CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE) {
            adapter->stats.frames_rejected += 1;
            adapter->stats.last_error_status = (uint32_t)CHEVC_ERR_ORIGIN_VIOLATION;
            return CHEVC_ERR_ORIGIN_VIOLATION;
        }
        if (frame->format != (uint32_t)CHEVC_PIXFMT_NV12 ||
            frame->bit_depth_luma != 8 || frame->bit_depth_chroma != 8 ||
            frame->chroma_format_idc != 1) {
            adapter->stats.frames_rejected += 1;
            adapter->stats.last_error_status = (uint32_t)CHEVC_ERR_UNSUPPORTED;
            adapter->stats.last_error_detail = frame->format;
            return CHEVC_ERR_UNSUPPORTED;
        }
        d.kind = (uint32_t)CHEVC_CM_SINK_KIND_NV12_420V_PLACEHOLDER;
        d.pixel_format = (uint32_t)CHEVC_PIXFMT_NV12;
        d.origin = (uint32_t)CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE;
        d.origin_caps = frame->origin_caps;
        d.is_placeholder = 0;
        d.is_simulation = 0;
        d.is_hardware_pixels = 0;
        d.zero_copy = 0;
        d.surface_backing = (uint32_t)CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER;
        uint32_t pid = 0x40000000u | (frame->surface_id & 0x3fffffffu);
        d.placeholder_surface_id = pid ? pid : 0x40000001u;
        d.plane[2] = NULL;
        d.stride[2] = 0;
        d.plane_size[2] = 0;
    } else {
        adapter->stats.frames_rejected += 1;
        return CHEVC_ERR_STATE;
    }

    int accepted = 1;
    if (adapter->sink.on_frame != NULL) {
        accepted = (adapter->sink.on_frame(adapter->sink.user, &d) == 0) ? 1 : 0;
    }
    if (!accepted) {
        adapter->stats.frames_dropped_sink += 1;
        return CHEVC_OK;
    }
    adapter->stats.frames_delivered += 1;
    adapter->stats.window_frames_output += 1;
    if (adapter->state.active == CHEVC_CM_ACTIVE_D5500_HW) {
        if (adapter->state.is_hardware == 0) {
            adapter->state.is_hardware = 1;
            adapter->stats.is_hardware = 1;
            copy_text(adapter->state.detail, sizeof(adapter->state.detail),
                      "first D5500_HARDWARE frame delivered (independent experiment/simulation only); zero_copy=0 host placeholder");
        }
    }
    return CHEVC_OK;
}

chevc_status chevc_cm_adapter_deliver_sw_yuv420p(chevc_cm_adapter *adapter,
                                                 const chevc_cm_sw_plane_frame *frame)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC || !frame) return CHEVC_ERR_INVALID_ARGUMENT;
    if (frame->struct_size < sizeof(chevc_cm_sw_plane_frame)) return CHEVC_ERR_INVALID_ARGUMENT;
    if (adapter->state.active != CHEVC_CM_ACTIVE_FFMPEG_NEON ||
        (adapter->state.status != CHEVC_CM_STATUS_ACTIVE &&
         adapter->state.status != CHEVC_CM_STATUS_FALLBACK)) {
        adapter->stats.frames_rejected += 1;
        return CHEVC_ERR_STATE;
    }
    if (frame->epoch != adapter->state.epoch) {
        adapter->stats.frames_stale_dropped += 1;
        return CHEVC_ERR_STATE;
    }
    if (!frame->plane_y || !frame->plane_u || !frame->plane_v ||
        frame->width <= 0 || frame->height <= 0 ||
        frame->stride_y <= 0 || frame->stride_u <= 0 || frame->stride_v <= 0) {
        adapter->stats.frames_rejected += 1;
        return CHEVC_ERR_INVALID_ARGUMENT;
    }

    chevc_cm_frame_sink_desc d;
    memset(&d, 0, sizeof(d));
    d.struct_size = (uint32_t)sizeof(d);
    d.kind = (uint32_t)CHEVC_CM_SINK_KIND_YUV420P_3PLANE;
    d.width = (uint32_t)frame->width;
    d.height = (uint32_t)frame->height;
    d.pixel_format = (uint32_t)CHEVC_PIXFMT_UNKNOWN; /* 3-plane YUV420P is identified by kind */
    d.origin = (uint32_t)CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE;
    d.origin_caps = 0;
    d.is_placeholder = frame->is_synthetic_test_data ? 1u : 0u;
    d.is_simulation = frame->is_synthetic_test_data ? 1u : 0u;
    d.is_hardware_pixels = 0;
    d.zero_copy = 0; /* CineMonitor FFmpeg path copies via replaceRegion (CMMetalRenderer.m:316-364) */
    d.surface_backing = (uint32_t)CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER;
    d.placeholder_surface_id = 0;
    d.epoch = frame->epoch;
    d.pts_us = frame->pts_us;
    int cw = (frame->width + 1) / 2;
    int ch = (frame->height + 1) / 2;
    d.stride[0] = (uint32_t)frame->stride_y;
    d.stride[1] = (uint32_t)frame->stride_u;
    d.stride[2] = (uint32_t)frame->stride_v;
    d.plane[0] = frame->plane_y;
    d.plane[1] = frame->plane_u;
    d.plane[2] = frame->plane_v;
    d.plane_size[0] = (uint32_t)(frame->stride_y * frame->height);
    d.plane_size[1] = (uint32_t)(frame->stride_u * ch);
    d.plane_size[2] = (uint32_t)(frame->stride_v * ch);
    d.bit_depth_luma = 8;
    d.bit_depth_chroma = 8;
    d.chroma_format_idc = 1;
    (void)cw;

    int accepted = 1;
    if (adapter->sink.on_frame != NULL) {
        accepted = (adapter->sink.on_frame(adapter->sink.user, &d) == 0) ? 1 : 0;
    }
    if (!accepted) {
        adapter->stats.frames_dropped_sink += 1;
        return CHEVC_OK;
    }
    adapter->stats.frames_delivered += 1;
    adapter->stats.window_frames_output += 1;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Stats / error / recovery observability                                    */
/* ------------------------------------------------------------------------- */

void chevc_cm_adapter_note_submitted(chevc_cm_adapter *adapter)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return;
    adapter->stats.frames_submitted += 1;
    adapter->stats.in_flight += 1;
    if (adapter->stats.in_flight > adapter->stats.max_in_flight) {
        adapter->stats.max_in_flight = adapter->stats.in_flight;
    }
}

uint32_t chevc_cm_adapter_note_completion(chevc_cm_adapter *adapter, const chevc_completion *completion,
                                          uint32_t latency_ms)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC || !completion) return CHEVC_CM_ACTION_NONE;
    if (adapter->stats.in_flight > 0) adapter->stats.in_flight -= 1;
    lat_push(adapter, (double)latency_ms);
    if ((double)latency_ms > adapter->stats.submit_to_complete_max_ms) {
        adapter->stats.submit_to_complete_max_ms = (double)latency_ms;
    }
    adapter->stats.last_result_code = completion->result_code;
    adapter->stats.last_fw_msg_id = completion->fw_msg_id;

    uint32_t expected_origin = expected_origin_for_active(adapter->state.active);
    if (completion->origin != expected_origin) {
        adapter->stats.frames_failed += 1;
        adapter->stats.hw_error_count += 1;
        return chevc_cm_adapter_handle_error(adapter, CHEVC_ERR_ORIGIN_VIOLATION, completion->error_detail);
    }
    if ((completion->flags & (uint32_t)CHEVC_COMPLETION_FLAG_SIMULATED) != 0) {
        if (adapter->state.active != CHEVC_CM_ACTIVE_MOCK) {
            adapter->stats.frames_failed += 1;
            adapter->stats.hw_error_count += 1;
            return chevc_cm_adapter_handle_error(adapter, CHEVC_ERR_ORIGIN_VIOLATION, completion->result_code);
        }
        adapter->state.is_simulation = 1;
    }
    if (completion->status != CHEVC_OK) {
        adapter->stats.frames_failed += 1;
        if (completion->status == CHEVC_ERR_TIMEOUT) adapter->stats.frames_timed_out += 1;
        return chevc_cm_adapter_handle_error(adapter, (chevc_status)completion->status, completion->error_detail);
    }
    if ((completion->flags & (uint32_t)CHEVC_COMPLETION_FLAG_FAULT) != 0) {
        adapter->stats.frames_corrupt += 1;
        adapter->stats.frames_failed += 1;
        adapter->stats.hw_error_count += 1;
        return chevc_cm_adapter_handle_error(adapter, CHEVC_ERR_BACKEND_FAILURE, completion->result_code);
    }
    if ((completion->flags & (uint32_t)CHEVC_COMPLETION_FLAG_ERROR_DEGRADED) != 0) {
        adapter->stats.frames_corrupt += 1;
    } else {
        adapter->stats.frames_completed += 1;
    }
    return CHEVC_CM_ACTION_CONTINUE;
}

uint32_t chevc_cm_adapter_handle_error(chevc_cm_adapter *adapter, chevc_status status, uint32_t detail_code)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return CHEVC_CM_ACTION_NONE;
    if (status == CHEVC_OK || status == CHEVC_NEED_MORE_DATA || status == CHEVC_AGAIN ||
        status == CHEVC_END_OF_STREAM) {
        return CHEVC_CM_ACTION_CONTINUE;
    }
    uint32_t reason = reason_from_status(status, detail_code);
    adapter->stats.last_error_status = (uint32_t)(int32_t)status;
    adapter->stats.last_error_detail = detail_code;
    adapter->state.last_status = (int32_t)status;

    uint32_t active = adapter->state.active;
    if (active == CHEVC_CM_ACTIVE_D5500_HW) {
        adapter->stats.hw_error_count += 1;
        if ((adapter->cfg.flags & CHEVC_CM_FLAG_ALLOW_SW_FALLBACK) != 0) {
            adapter_apply_software_fallback(adapter, reason, (int32_t)status, 1,
                                            "HW error -> switched to FFmpeg NEON software fallback; needs_keyframe=1");
            return CHEVC_CM_ACTION_FALLBACK;
        }
        adapter->state.status = CHEVC_CM_STATUS_ERROR;
        adapter->state.reason = reason;
        adapter->state.is_hardware = 0;
        adapter->state.needs_keyframe = 1;
        adapter->stats.is_hardware = 0;
        copy_text(adapter->state.detail, sizeof(adapter->state.detail),
                  "HW error without software fallback: ERROR; reset()/chevc_session_recover() required");
        return CHEVC_CM_ACTION_FAIL;
    }
    if (active == CHEVC_CM_ACTIVE_MOCK) {
        adapter->state.status = CHEVC_CM_STATUS_ERROR;
        adapter->state.reason = reason;
        adapter->state.is_simulation = 1;
        adapter->state.is_hardware = 0;
        adapter->state.needs_keyframe = 1;
        /* Keep the session alive: Host session is in ERROR and recover() is valid there. */
        copy_text(adapter->state.detail, sizeof(adapter->state.detail),
                  "MOCK test session error (simulation only; no hardware fallback; reset() may recover)");
        return CHEVC_CM_ACTION_FAIL;
    }
    if (active == CHEVC_CM_ACTIVE_FFMPEG_NEON) {
        adapter->state.status = CHEVC_CM_STATUS_ERROR;
        adapter->state.reason = reason;
        adapter->state.is_hardware = 0;
        adapter->state.needs_keyframe = 1;
        adapter->state.epoch += 1;
        adapter->stats.epoch = adapter->state.epoch;
        copy_text(adapter->state.detail, sizeof(adapter->state.detail),
                  "software FFmpeg NEON path error (enter ERROR; needs_keyframe=1)");
        return CHEVC_CM_ACTION_FAIL;
    }
    adapter->state.status = CHEVC_CM_STATUS_UNAVAILABLE;
    adapter->state.reason = reason;
    return CHEVC_CM_ACTION_FAIL;
}

void chevc_cm_adapter_apply_session_stats(chevc_cm_adapter *adapter, const chevc_session_stats *session_stats)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC || !session_stats) return;
    adapter->stats.queue_depth = session_stats->pending_queue_depth;
    adapter->stats.in_flight = session_stats->inflight;
    if (adapter->stats.in_flight > adapter->stats.max_in_flight) {
        adapter->stats.max_in_flight = adapter->stats.in_flight;
    }
    adapter->stats.output_pending = session_stats->output_pending;
    adapter->stats.frames_held = session_stats->frames_held;
    adapter->stats.dpb_in_use = session_stats->dpb_num_in_use;
    adapter->stats.pool_surfaces_used = session_stats->frames_in_use;
    if (session_stats->tasks_submitted > adapter->stats.frames_submitted) {
        adapter->stats.frames_submitted = session_stats->tasks_submitted;
    }
    if (session_stats->tasks_completed > adapter->stats.frames_completed) {
        adapter->stats.frames_completed = session_stats->tasks_completed;
    }
    if (session_stats->tasks_failed > adapter->stats.frames_failed) {
        adapter->stats.frames_failed = session_stats->tasks_failed;
    }
    if (session_stats->tasks_timed_out > adapter->stats.frames_timed_out) {
        adapter->stats.frames_timed_out = session_stats->tasks_timed_out;
    }
    if (session_stats->tasks_cancelled > adapter->stats.frames_cancelled) {
        adapter->stats.frames_cancelled = session_stats->tasks_cancelled;
    }
    if (session_stats->epoch > adapter->state.epoch) {
        adapter->state.epoch = session_stats->epoch;
        adapter->stats.epoch = session_stats->epoch;
    }
}

void chevc_cm_adapter_get_state(const chevc_cm_adapter *adapter, chevc_cm_backend_state *out_state)
{
    if (!out_state) return;
    memset(out_state, 0, sizeof(*out_state));
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return;
    *out_state = adapter->state;
}

void chevc_cm_adapter_get_stats(const chevc_cm_adapter *adapter, chevc_cm_stats *out_stats)
{
    if (!out_stats) return;
    memset(out_stats, 0, sizeof(*out_stats));
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) {
        out_stats->struct_size = (uint32_t)sizeof(chevc_cm_stats);
        return;
    }
    *out_stats = adapter->stats;
    out_stats->struct_size = (uint32_t)sizeof(chevc_cm_stats);
    out_stats->is_hardware = adapter->state.is_hardware;
    out_stats->zero_copy = adapter->state.zero_copy;
    out_stats->epoch = adapter->state.epoch;
    out_stats->fallback_count = adapter->state.fallback_count;
}

void chevc_cm_adapter_reset_window(chevc_cm_adapter *adapter)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC) return;
    adapter->stats.window_frames_output = 0;
}

/* ------------------------------------------------------------------------- */
/* Diagnostics / truth table                                                 */
/* ------------------------------------------------------------------------- */

int chevc_cm_describe_codec_path(const chevc_cm_backend_state *state, char *buf, size_t buf_size)
{
    if (!state || !buf || buf_size == 0) return -1;
    const char *rname = chevc_cm_reason_name(state->reason);

    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_MOCK && state->status == (uint32_t)CHEVC_CM_STATUS_ACTIVE) {
        return fmt_text(buf, buf_size, "HEVC Main (MOCK - NOT hardware) + Opus 48kHz%s", "", "");
    }
    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_D5500_HW && state->status == (uint32_t)CHEVC_CM_STATUS_ACTIVE) {
        if (state->is_hardware) {
            return fmt_text(buf, buf_size, "HEVC Main (CineD5500 HW) + Opus 48kHz%s", "", "");
        }
        return fmt_text(buf, buf_size, "HEVC Main (CineD5500 backend pending first hardware frame) + Opus 48kHz%s", "", "");
    }
    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_FFMPEG_NEON && state->status == (uint32_t)CHEVC_CM_STATUS_FALLBACK) {
        return fmt_text(buf, buf_size, "HEVC Main (FFmpeg NEON fallback, HW unavailable: %s) + Opus 48kHz%s", rname, "");
    }
    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_FFMPEG_NEON && state->status == (uint32_t)CHEVC_CM_STATUS_ACTIVE) {
        return fmt_text(buf, buf_size, "HEVC Main (FFmpeg NEON, software) + Opus 48kHz%s", "", "");
    }
    if (state->status == (uint32_t)CHEVC_CM_STATUS_ERROR) {
        return fmt_text(buf, buf_size, "HEVC Main (decoder error: %s) + Opus 48kHz%s", rname, "");
    }
    return fmt_text(buf, buf_size, "HEVC Main (decoder unavailable: %s) + Opus 48kHz%s", rname, "");
}

int chevc_cm_describe_badge(const chevc_cm_backend_state *state, char *buf, size_t buf_size)
{
    if (!state || !buf || buf_size == 0) return -1;
    const char *rname = chevc_cm_reason_name(state->reason);
    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_MOCK && state->status == (uint32_t)CHEVC_CM_STATUS_ACTIVE) {
        return fmt_text(buf, buf_size, "HEVC MOCK (NOT hardware)%s%s", "", "");
    }
    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_D5500_HW && state->status == (uint32_t)CHEVC_CM_STATUS_ACTIVE) {
        if (state->is_hardware) return fmt_text(buf, buf_size, "HEVC HW%s%s", "", "");
        return fmt_text(buf, buf_size, "HEVC --%s%s", "", "");
    }
    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_FFMPEG_NEON && state->status == (uint32_t)CHEVC_CM_STATUS_ACTIVE) {
        return fmt_text(buf, buf_size, "HEVC SW%s%s", "", "");
    }
    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_FFMPEG_NEON && state->status == (uint32_t)CHEVC_CM_STATUS_FALLBACK) {
        return fmt_text(buf, buf_size, "HEVC SW (fallback, HW unavailable: %s)%s", rname, "");
    }
    if (state->status == (uint32_t)CHEVC_CM_STATUS_ERROR) {
        return fmt_text(buf, buf_size, "HEVC error: %s%s", rname, "");
    }
    return fmt_text(buf, buf_size, "HEVC unavailable: %s%s", rname, "");
}

int chevc_cm_format_diag(const chevc_cm_adapter *adapter, char *buf, size_t buf_size)
{
    if (!adapter || adapter->magic != CHEVC_CM_ADAPTER_MAGIC || !buf || buf_size == 0) return -1;
    const chevc_cm_backend_state *st = &adapter->state;
    const chevc_cm_stats *s = &adapter->stats;
    int w = snprintf(buf, buf_size,
                     "[DIAG_EVT] backend requested=%s; active=%s; status=%s; is_hardware=%u simulation=%u zero_copy=%u; "
                     "reason=%s; probe(attempted=%u available=%u reason=%s last_status=%d); "
                     "fallback_count=%u fallback_reason=%s epoch=%u needs_keyframe=%u; "
                     "frames(submitted=%llu completed=%llu delivered=%llu dropped_sink=%llu rejected=%llu stale=%llu "
                     "corrupt=%llu failed=%llu timed_out=%llu) latency(avg=%.2f p95=%.2f max=%.2f) "
                     "in_flight=%u q=%u last_status=%d last_result=0x%x",
                     requested_name(st->requested), chevc_cm_active_name(st->active),
                     chevc_cm_status_name(st->status), st->is_hardware, st->is_simulation, st->zero_copy,
                     chevc_cm_reason_name(st->reason),
                     st->probe.attempted, st->probe.available, chevc_cm_reason_name(st->probe.reason),
                     st->probe.last_status,
                     st->fallback_count, chevc_cm_reason_name(st->fallback_reason), st->epoch, st->needs_keyframe,
                     (unsigned long long)s->frames_submitted, (unsigned long long)s->frames_completed,
                     (unsigned long long)s->frames_delivered, (unsigned long long)s->frames_dropped_sink,
                     (unsigned long long)s->frames_rejected, (unsigned long long)s->frames_stale_dropped,
                     (unsigned long long)s->frames_corrupt, (unsigned long long)s->frames_failed,
                     (unsigned long long)s->frames_timed_out,
                     s->decode_avg_ms, s->decode_p95_ms, s->decode_max_ms,
                     s->in_flight, s->queue_depth, st->last_status, s->last_result_code);
    if (w < 0 || (size_t)w >= buf_size) {
        buf[0] = '\0';
        return -1;
    }
    return 0;
}

static int contains_ci(const char *haystack_lower, const char *needle_lower)
{
    if (!haystack_lower || !needle_lower) return 0;
    return strstr(haystack_lower, needle_lower) != NULL;
}

int chevc_cm_text_is_truthful(const char *text, const chevc_cm_backend_state *state)
{
    if (!text || !state) return 0;
    char low[1024];
    size_t n = strlen(text);
    if (n >= sizeof(low)) n = sizeof(low) - 1;
    for (size_t i = 0; i < n; i++) low[i] = (char)tolower((unsigned char)text[i]);
    low[n] = '\0';

    int real_hw = (state->active == (uint32_t)CHEVC_CM_ACTIVE_D5500_HW &&
                   state->status == (uint32_t)CHEVC_CM_STATUS_ACTIVE &&
                   state->is_hardware == 1);

    if (real_hw) {
        return contains_ci(low, "hw") ? 1 : 0;
    }

    /* Forbidden combinations when real hardware is NOT active. */
    static const char *const forbidden[] = {
        "hw decoder active", "hw decoder", "hw active", "hw-active", "hwdecoder active",
        "hardware decode active", "hardware decoding active", "hw decode active",
        "cined5500 hw", "d5500 hw", "hevc hw", "hardware active"
    };
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        if (contains_ci(low, forbidden[i])) return 0;
    }

    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_MOCK &&
        state->status == (uint32_t)CHEVC_CM_STATUS_ACTIVE) {
        if (!contains_ci(low, "mock")) return 0;
        if (!contains_ci(low, "not hardware") && !contains_ci(low, "not_hardware") &&
            !(contains_ci(low, "simulation=1") && contains_ci(low, "is_hardware=0"))) return 0;
    }
    if (state->active == (uint32_t)CHEVC_CM_ACTIVE_FFMPEG_NEON &&
        state->status == (uint32_t)CHEVC_CM_STATUS_FALLBACK) {
        if (!contains_ci(low, "fallback")) return 0;
        if (!contains_ci(low, "hw unavailable") && !contains_ci(low, "hw_unavailable")) return 0;
        char rn[64];
        size_t k = 0;
        const char *r = chevc_cm_reason_name(state->reason);
        for (; r[k] != '\0' && k + 1 < sizeof(rn); k++) rn[k] = (char)tolower((unsigned char)r[k]);
        rn[k] = '\0';
        if (!contains_ci(low, rn)) return 0;
    }
    if (state->status == (uint32_t)CHEVC_CM_STATUS_UNAVAILABLE) {
        if (!contains_ci(low, "unavailable")) return 0;
        char rn[64];
        size_t k = 0;
        const char *r = chevc_cm_reason_name(state->reason);
        for (; r[k] != '\0' && k + 1 < sizeof(rn); k++) rn[k] = (char)tolower((unsigned char)r[k]);
        rn[k] = '\0';
        if (!contains_ci(low, rn)) return 0;
    }
    if (state->status == (uint32_t)CHEVC_CM_STATUS_ERROR) {
        if (!contains_ci(low, "error")) return 0;
    }
    return 1;
}
