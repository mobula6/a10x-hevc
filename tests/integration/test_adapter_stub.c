/*
 * SPDX-License-Identifier: MIT
 *
 * test_adapter_stub.c -- host unit tests for src/integration/cine_monitor_adapter.c
 *
 * Uses LOCAL TEST DOUBLES for the Host public API (chevc_session_*) and a
 * dummy opaque chevc_backend handle.  The real Host/Mock implementations are
 * NOT required (may be absent or incomplete in phase 1/2).
 *
 * IMPORTANT: this is a host simulation.  Nothing here proves or represents
 * real A10X / AppleD5500 hardware or iOS 10.3.3 decode; the "hardware active"
 * path is exercised ONLY with a stub host returning success, clearly marked
 * as a simulation test.
 */
#include "cine_monitor_adapter.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ========================================================================= */
/* Local Host test doubles (chevc_session_* public API symbols)              */
/* ========================================================================= */

typedef struct {
    chevc_status create_status;
    int create_calls;
    uint64_t last_origins_mask;
    uint64_t last_required_caps;
    const chevc_backend *last_backend;
    int destroy_calls;

    chevc_status feed_status;
    int feed_calls;
    chevc_status finish_status;
    int finish_calls;

    chevc_status pump_status;
    int pump_calls;
    uint64_t last_now_ms;
    chevc_pump_result pump_result;

    chevc_status recover_status;
    int recover_calls;

    chevc_frame frames[8];
    int frame_count;
    int frame_next;
    int release_calls;
    uint32_t last_released_frame_id;

    chevc_session_stats stats;
    int has_error;
    chevc_error_event last_error;
} StubHost;

static StubHost g_host;
static int g_session_token = 0;

static void host_reset(void)
{
    memset(&g_host, 0, sizeof(g_host));
    g_host.create_status = CHEVC_OK;
    g_host.feed_status = CHEVC_OK;
    g_host.finish_status = CHEVC_OK;
    g_host.pump_status = CHEVC_OK;
    g_host.recover_status = CHEVC_OK;
    g_host.stats.struct_size = (uint32_t)sizeof(chevc_session_stats);
    g_host.last_error.struct_size = (uint32_t)sizeof(chevc_error_event);
}

chevc_status chevc_session_create(const chevc_host_config *config, chevc_session **out_session)
{
    g_host.create_calls++;
    if (!config) return CHEVC_ERR_INVALID_ARGUMENT;
    g_host.last_origins_mask = config->allowed_origins_mask;
    g_host.last_required_caps = config->required_caps;
    g_host.last_backend = config->backend;
    if (g_host.create_status != CHEVC_OK) {
        if (out_session) *out_session = NULL;
        return g_host.create_status;
    }
    if (out_session) *out_session = (chevc_session *)(void *)&g_session_token;
    return CHEVC_OK;
}

void chevc_session_destroy(chevc_session *session)
{
    (void)session;
    g_host.destroy_calls++;
}

chevc_status chevc_session_feed(chevc_session *session, const uint8_t *data, size_t size,
                                size_t *consumed, uint32_t flags)
{
    (void)session;
    (void)data;
    (void)flags;
    g_host.feed_calls++;
    if (consumed) *consumed = (g_host.feed_status == CHEVC_OK) ? size : 0;
    return g_host.feed_status;
}

chevc_status chevc_session_finish_input(chevc_session *session)
{
    (void)session;
    g_host.finish_calls++;
    return g_host.finish_status;
}

chevc_status chevc_session_pump(chevc_session *session, uint64_t now_ms, chevc_pump_result *out_result)
{
    (void)session;
    g_host.pump_calls++;
    g_host.last_now_ms = now_ms;
    if (out_result) *out_result = g_host.pump_result;
    return g_host.pump_status;
}

chevc_status chevc_session_next_frame(chevc_session *session, chevc_frame *out_frame)
{
    (void)session;
    if (!out_frame) return CHEVC_ERR_INVALID_ARGUMENT;
    if (g_host.frame_next >= g_host.frame_count) return CHEVC_AGAIN;
    *out_frame = g_host.frames[g_host.frame_next++];
    return CHEVC_OK;
}

chevc_status chevc_session_release_frame(chevc_session *session, uint32_t frame_id)
{
    (void)session;
    g_host.release_calls++;
    g_host.last_released_frame_id = frame_id;
    return CHEVC_OK;
}

chevc_status chevc_session_recover(chevc_session *session)
{
    (void)session;
    g_host.recover_calls++;
    if (g_host.recover_status == CHEVC_OK) {
        g_host.stats.epoch += 1;
        g_host.stats.pending_queue_depth = 0;
        g_host.stats.inflight = 0;
        g_host.stats.output_pending = 0;
        g_host.stats.frames_held = 0;
        g_host.stats.frames_in_use = 0;
        g_host.stats.dpb_num_in_use = 0;
        g_host.frame_count = 0;
        g_host.frame_next = 0;
    }
    return g_host.recover_status;
}

chevc_status chevc_session_get_stats(const chevc_session *session, chevc_session_stats *out_stats)
{
    (void)session;
    if (!out_stats) return CHEVC_ERR_INVALID_ARGUMENT;
    *out_stats = g_host.stats;
    return CHEVC_OK;
}

chevc_status chevc_session_get_last_error(const chevc_session *session, chevc_error_event *out_error)
{
    (void)session;
    if (!g_host.has_error || !out_error) return CHEVC_AGAIN;
    *out_error = g_host.last_error;
    return CHEVC_OK;
}

/* Dummy opaque backend handle (adapter never dereferences it; stub host only records it). */
static chevc_backend_ops g_fake_ops;
static const chevc_backend g_fake_backend = {
    .struct_size = (uint32_t)sizeof(chevc_backend),
    .abi_version = CHEVC_BACKEND_ABI_VERSION,
    .ctx = NULL,
    .ops = &g_fake_ops
};

/* ========================================================================= */
/* Test helpers                                                              */
/* ========================================================================= */

static int g_checks = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (cond) { printf("[PASS] %s\n", msg); } \
    else { g_fail++; printf("[FAIL] %s (line %d)\n", msg, __LINE__); } \
} while (0)

typedef struct {
    int count;
    chevc_cm_frame_sink_desc last;
    int return_value;
} SinkCapture;

static int sink_cb(void *user, const chevc_cm_frame_sink_desc *frame)
{
    SinkCapture *c = (SinkCapture *)user;
    c->last = *frame;
    c->count++;
    return c->return_value;
}

typedef struct {
    int calls;
    uint32_t last_reason;
    uint32_t last_epoch;
} FallbackCapture;

static void fallback_cb(void *user, uint32_t reason, uint32_t epoch)
{
    FallbackCapture *f = (FallbackCapture *)user;
    f->calls++;
    f->last_reason = reason;
    f->last_epoch = epoch;
}

static chevc_cm_adapter_config base_cfg(uint32_t req, uint32_t flags, const chevc_backend *be)
{
    chevc_cm_adapter_config c;
    memset(&c, 0, sizeof(c));
    c.struct_size = (uint32_t)sizeof(c);
    c.abi_version = CHEVC_CM_ADAPTER_ABI_VERSION;
    c.requested_backend = req;
    c.flags = flags;
    c.backend = be;
    return c;
}

static uint8_t g_plane_y[64 * 64];
static uint8_t g_plane_uv[64 * 32];
static uint8_t g_plane_u[32 * 32];
static uint8_t g_plane_v[32 * 32];

static chevc_frame make_frame(uint32_t origin, uint32_t format, uint32_t w, uint32_t h, uint32_t epoch)
{
    chevc_frame f;
    memset(&f, 0, sizeof(f));
    f.struct_size = (uint32_t)sizeof(chevc_frame);
    f.frame_id = 11;
    f.task_id = 22;
    f.surface_id = 7;
    f.sequence = 1;
    f.poc = 0;
    f.width = w;
    f.height = h;
    f.format = format;
    f.origin = origin;
    f.origin_caps = (uint64_t)CHEVC_CAP_HW_DECODE;
    f.flags = 0;
    f.epoch = epoch;
    f.bit_depth_luma = 8;
    f.bit_depth_chroma = 8;
    f.chroma_format_idc = 1;
    f.stride[0] = w;
    f.stride[1] = w;
    f.stride[2] = 0;
    f.plane_size[0] = w * h;
    f.plane_size[1] = w * (h / 2);
    f.plane_size[2] = 0;
    f.plane[0] = g_plane_y;
    f.plane[1] = g_plane_uv;
    f.plane[2] = NULL;
    return f;
}

static int has_forbidden(const char *text)
{
    static const char *const bad[] = {
        "hw decoder active", "hw decoder", "hw active", "hw-active", "hwdecoder active",
        "hardware decode active", "hardware decoding active", "hw decode active",
        "cined5500 hw", "d5500 hw", "hevc hw", "hardware active"
    };
    char low[1024];
    size_t n = strlen(text);
    if (n >= sizeof(low)) n = sizeof(low) - 1;
    for (size_t i = 0; i < n; i++) low[i] = (char)tolower((unsigned char)text[i]);
    low[n] = '\0';
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (strstr(low, bad[i]) != NULL) return 1;
    }
    return 0;
}

static int contains_ci(const char *text, const char *needle)
{
    char low[1024];
    char nl[64];
    size_t n = strlen(text);
    if (n >= sizeof(low)) n = sizeof(low) - 1;
    for (size_t i = 0; i < n; i++) low[i] = (char)tolower((unsigned char)text[i]);
    low[n] = '\0';
    size_t m = strlen(needle);
    if (m >= sizeof(nl)) m = sizeof(nl) - 1;
    for (size_t i = 0; i < m; i++) nl[i] = (char)tolower((unsigned char)needle[i]);
    nl[m] = '\0';
    return strstr(low, nl) != NULL;
}

static int approx(double a, double b)
{
    double d = a - b;
    if (d < 0) d = -d;
    return d < 1e-6;
}

/* ========================================================================= */
/* Tests                                                                     */
/* ========================================================================= */

static void test_default_hw_unavailable(void)
{
    host_reset();
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_AUTO, 0, NULL);
    chevc_cm_adapter *a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK && a != NULL, "AUTO default: create OK");
    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(a, &st);
    CHECK(g_host.create_calls == 0, "AUTO default no backend: no chevc_session_create attempted");
    CHECK(st.active == CHEVC_CM_ACTIVE_NONE && st.status == CHEVC_CM_STATUS_UNAVAILABLE,
          "AUTO default: active=none status=unavailable");
    CHECK(st.reason == CHEVC_CM_REASON_NOT_BUILT && st.is_hardware == 0,
          "AUTO default: reason=NOT_BUILT is_hardware=0");
    char path[256], badge[64], diag[768];
    CHECK(chevc_cm_describe_codec_path(&st, path, sizeof(path)) == 0, "AUTO default: codec_path formatted");
    CHECK(contains_ci(path, "unavailable") && contains_ci(path, "NOT_BUILT"),
          "AUTO default: codec_path contains unavailable + NOT_BUILT");
    CHECK(!has_forbidden(path) && chevc_cm_text_is_truthful(path, &st) == 1,
          "AUTO default: codec_path truthful, no false HW active");
    CHECK(chevc_cm_describe_badge(&st, badge, sizeof(badge)) == 0 &&
          strcmp(badge, "HEVC unavailable: NOT_BUILT") == 0 &&
          !has_forbidden(badge) && chevc_cm_text_is_truthful(badge, &st) == 1,
          "AUTO default: badge HEVC unavailable: NOT_BUILT, truthful");
    CHECK(chevc_cm_format_diag(a, diag, sizeof(diag)) == 0, "AUTO default: diag line formatted");
    CHECK(strstr(diag, "active=none") != NULL && strstr(diag, "status=unavailable") != NULL &&
          strstr(diag, "is_hardware=0") != NULL,
          "AUTO default: diag shows active=none status=unavailable is_hardware=0");
    CHECK(!has_forbidden(diag) && chevc_cm_text_is_truthful(diag, &st) == 1,
          "AUTO default: diag truthful");
    chevc_cm_adapter_destroy(&a);
    CHECK(a == NULL, "AUTO default: destroy clears handle");
}

static void test_hw_request_paths(void)
{
    /* D5500_HW requested, no backend handle */
    host_reset();
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_D5500_HW, 0, NULL);
    chevc_cm_adapter *a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "HW no backend: create OK");
    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(a, &st);
    CHECK(st.active == CHEVC_CM_ACTIVE_NONE && st.status == CHEVC_CM_STATUS_UNAVAILABLE &&
          st.reason == CHEVC_CM_REASON_NOT_BUILT && st.is_hardware == 0,
          "HW no backend: unavailable NOT_BUILT, is_hardware=0");
    CHECK(st.probe.attempted == 0 && g_host.create_calls == 0,
          "HW no backend: probe not attempted (no handle)");
    chevc_cm_adapter_destroy(&a);

    /* D5500_HW requested with backend handle; stub host reports CHEVC_ERR_HW_UNAVAILABLE
     * exactly like the frozen contract does for a mock/non-HW backend under HW mask. */
    host_reset();
    g_host.create_status = CHEVC_ERR_HW_UNAVAILABLE;
    cfg = base_cfg(CHEVC_CM_BACKEND_D5500_HW, 0, &g_fake_backend);
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "HW+HW_UNAVAILABLE: create OK");
    chevc_cm_adapter_get_state(a, &st);
    CHECK(g_host.create_calls == 1 &&
          g_host.last_origins_mask == (uint64_t)CHEVC_ORIGIN_MASK_D5500_HARDWARE &&
          g_host.last_required_caps == (uint64_t)CHEVC_CAP_HW_DECODE &&
          g_host.last_backend == &g_fake_backend,
          "HW request: chevc_session_create called with allowed_origins_mask=D5500_HARDWARE + required_caps=HW_DECODE");
    CHECK(st.active == CHEVC_CM_ACTIVE_NONE && st.status == CHEVC_CM_STATUS_UNAVAILABLE &&
          st.reason == CHEVC_CM_REASON_HW_UNAVAILABLE && st.is_hardware == 0,
          "HW+HW_UNAVAILABLE: unavailable HW_UNAVAILABLE, is_hardware=0");
    CHECK(st.probe.attempted == 1 && st.probe.available == 0 &&
          st.probe.reason == CHEVC_CM_REASON_HW_UNAVAILABLE && st.probe.last_status == (int32_t)CHEVC_ERR_HW_UNAVAILABLE,
          "HW+HW_UNAVAILABLE: probe snapshot attempted/available/reason/last_status correct");
    char path[256];
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    CHECK(contains_ci(path, "unavailable") && contains_ci(path, "HW_UNAVAILABLE") &&
          !has_forbidden(path) && chevc_cm_text_is_truthful(path, &st) == 1,
          "HW+HW_UNAVAILABLE: codec_path unavailable HW_UNAVAILABLE truthful");
    chevc_cm_adapter_destroy(&a);
}

static void test_hw_request_sw_fallback(void)
{
    host_reset();
    g_host.create_status = CHEVC_ERR_HW_UNAVAILABLE;
    FallbackCapture fb;
    memset(&fb, 0, sizeof(fb));
    SinkCapture sink;
    memset(&sink, 0, sizeof(sink));
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_D5500_HW,
                                           CHEVC_CM_FLAG_ALLOW_SW_FALLBACK, &g_fake_backend);
    cfg.on_software_fallback = fallback_cb;
    cfg.software_fallback_user = &fb;
    chevc_cm_adapter *a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "HW fallback: create OK");
    chevc_cm_frame_sink_ops sops = { &sink, sink_cb };
    chevc_cm_adapter_set_frame_sink(a, &sops);

    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(a, &st);
    CHECK(st.active == CHEVC_CM_ACTIVE_FFMPEG_NEON && st.status == CHEVC_CM_STATUS_FALLBACK,
          "HW fallback: active=ffmpeg_neon status=fallback");
    CHECK(st.is_hardware == 0 && st.zero_copy == 0 && st.fallback_count == 1 &&
          st.fallback_reason == CHEVC_CM_REASON_HW_UNAVAILABLE,
          "HW fallback: is_hardware=0 zero_copy=0 fallback_count=1 reason=HW_UNAVAILABLE");
    CHECK(st.epoch == 1 && st.needs_keyframe == 1, "HW fallback: epoch=1 needs_keyframe=1");
    CHECK(fb.calls == 1 && fb.last_reason == CHEVC_CM_REASON_HW_UNAVAILABLE && fb.last_epoch == 1,
          "HW fallback: software fallback callback invoked once (reason, epoch)");
    CHECK(g_host.create_calls == 1, "HW fallback: session_create attempted once before fallback");

    char path[256], badge[64];
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    chevc_cm_describe_badge(&st, badge, sizeof(badge));
    CHECK(contains_ci(path, "fallback") && contains_ci(path, "HW unavailable") &&
          contains_ci(path, "HW_UNAVAILABLE") && contains_ci(path, "FFmpeg NEON"),
          "HW fallback: codec_path shows fallback + HW unavailable + reason");
    CHECK(!has_forbidden(path) && chevc_cm_text_is_truthful(path, &st) == 1,
          "HW fallback: codec_path truthful (no HW active)");
    CHECK(strcmp(badge, "HEVC SW (fallback, HW unavailable: HW_UNAVAILABLE)") == 0 &&
          !has_forbidden(badge) && chevc_cm_text_is_truthful(badge, &st) == 1,
          "HW fallback: badge shows fallback + HW unavailable + reason, truthful");

    /* Software 3-plane YUV420P frame (CineMonitor FFmpeg NEON contract mirror). */
    memset(g_plane_y, 0x40, sizeof(g_plane_y));
    memset(g_plane_u, 0x80, sizeof(g_plane_u));
    memset(g_plane_v, 0x80, sizeof(g_plane_v));
    chevc_cm_sw_plane_frame swf;
    memset(&swf, 0, sizeof(swf));
    swf.struct_size = (uint32_t)sizeof(swf);
    swf.plane_y = g_plane_y;
    swf.plane_u = g_plane_u;
    swf.plane_v = g_plane_v;
    swf.stride_y = 64;
    swf.stride_u = 32;
    swf.stride_v = 32;
    swf.width = 64;
    swf.height = 64;
    swf.pts_us = 33333;
    swf.epoch = st.epoch;
    swf.is_synthetic_test_data = 1;
    CHECK(chevc_cm_adapter_deliver_sw_yuv420p(a, &swf) == CHEVC_OK && sink.count == 1,
          "HW fallback: software 3-plane frame delivered to sink");
    CHECK(sink.last.kind == CHEVC_CM_SINK_KIND_YUV420P_3PLANE &&
          sink.last.origin == (uint32_t)CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE &&
          sink.last.is_hardware_pixels == 0 && sink.last.zero_copy == 0 &&
          sink.last.surface_backing == (uint32_t)CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER &&
          sink.last.is_placeholder == 1 && sink.last.is_simulation == 1,
          "HW fallback: sink desc labelled YUV420P_3PLANE/SOFTWARE_REFERENCE/host placeholder, not HW");
    chevc_cm_stats stats;
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.frames_delivered == 1 && stats.window_frames_output == 1 && stats.fallback_count == 1,
          "HW fallback: delivered/window stats updated");
    /* stale epoch frame rejected */
    swf.epoch = 0;
    CHECK(chevc_cm_adapter_deliver_sw_yuv420p(a, &swf) == CHEVC_ERR_STATE, "HW fallback: stale epoch frame rejected");
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.frames_stale_dropped == 1 && stats.frames_rejected == 0, "HW fallback: stale counter (not rejected)");
    /* reset */
    CHECK(chevc_cm_adapter_reset(a) == CHEVC_OK, "HW fallback: reset OK");
    chevc_cm_adapter_get_state(a, &st);
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(st.epoch == 2 && st.needs_keyframe == 1 && st.status == CHEVC_CM_STATUS_FALLBACK &&
          st.is_hardware == 0, "HW fallback: reset bumps epoch, keeps fallback, needs_keyframe=1");
    CHECK(stats.reset_count == 1 && stats.window_frames_output == 0, "HW fallback: reset clears window, reset_count=1");
    chevc_cm_adapter_destroy(&a);
}

static void test_auto_and_experiment_locked(void)
{
    /* AUTO with backend: HW session_create returns HW_UNAVAILABLE -> fallback with callback */
    host_reset();
    g_host.create_status = CHEVC_ERR_HW_UNAVAILABLE;
    FallbackCapture fb;
    memset(&fb, 0, sizeof(fb));
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_AUTO, CHEVC_CM_FLAG_ALLOW_SW_FALLBACK, &g_fake_backend);
    cfg.on_software_fallback = fallback_cb;
    cfg.software_fallback_user = &fb;
    chevc_cm_adapter *a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "AUTO+fallback: create OK");
    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(a, &st);
    CHECK(g_host.create_calls == 1 && g_host.last_origins_mask == (uint64_t)CHEVC_ORIGIN_MASK_D5500_HARDWARE &&
          g_host.last_required_caps == (uint64_t)CHEVC_CAP_HW_DECODE,
          "AUTO+fallback: tried HW session first with HW mask/caps");
    CHECK(st.active == CHEVC_CM_ACTIVE_FFMPEG_NEON && st.status == CHEVC_CM_STATUS_FALLBACK &&
          st.reason == CHEVC_CM_REASON_HW_UNAVAILABLE && st.is_hardware == 0 &&
          st.fallback_count == 1 && fb.calls == 1,
          "AUTO+fallback: ended in FFMPEG_NEON fallback with HW_UNAVAILABLE, callback once");
    chevc_cm_adapter_destroy(&a);

    /* Even if a stub/test double returns OK from chevc_session_create(HW mask), the adapter
     * refuses to claim hardware-active unless CHEVC_CM_FLAG_ALLOW_HW_ACTIVE is explicitly set. */
    host_reset();
    g_host.create_status = CHEVC_OK;
    cfg = base_cfg(CHEVC_CM_BACKEND_D5500_HW, 0, &g_fake_backend);
    a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "HW locked: create OK");
    chevc_cm_adapter_get_state(a, &st);
    CHECK(st.active == CHEVC_CM_ACTIVE_NONE && st.status == CHEVC_CM_STATUS_UNAVAILABLE &&
          st.reason == CHEVC_CM_REASON_EXPERIMENT_LOCKED && st.is_hardware == 0,
          "HW locked (default flags): active=none unavailable EXPERIMENT_LOCKED, is_hardware=0");
    CHECK(g_host.create_calls == 1 && g_host.destroy_calls == 1,
          "HW locked (default flags): probed session destroyed immediately, never reported active");
    char path[256];
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    CHECK(contains_ci(path, "unavailable") && contains_ci(path, "EXPERIMENT_LOCKED") &&
          !has_forbidden(path) && chevc_cm_text_is_truthful(path, &st) == 1,
          "HW locked: codec_path unavailable EXPERIMENT_LOCKED truthful");
    chevc_cm_adapter_destroy(&a);

    /* Same locked case with ALLOW_SW_FALLBACK -> fallback reason EXPERIMENT_LOCKED */
    host_reset();
    g_host.create_status = CHEVC_OK;
    memset(&fb, 0, sizeof(fb));
    cfg = base_cfg(CHEVC_CM_BACKEND_D5500_HW, CHEVC_CM_FLAG_ALLOW_SW_FALLBACK, &g_fake_backend);
    cfg.on_software_fallback = fallback_cb;
    cfg.software_fallback_user = &fb;
    a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "HW locked+fallback: create OK");
    chevc_cm_adapter_get_state(a, &st);
    CHECK(st.status == CHEVC_CM_STATUS_FALLBACK && st.active == CHEVC_CM_ACTIVE_FFMPEG_NEON &&
          st.reason == CHEVC_CM_REASON_EXPERIMENT_LOCKED && st.fallback_reason == CHEVC_CM_REASON_EXPERIMENT_LOCKED &&
          st.is_hardware == 0 && fb.calls == 1 && fb.last_reason == CHEVC_CM_REASON_EXPERIMENT_LOCKED,
          "HW locked+fallback: fallback to FFmpeg NEON with EXPERIMENT_LOCKED reason");
    chevc_cm_adapter_destroy(&a);
}

/* SIMULATION-ONLY test: stub host + dummy backend simulate a hardware-capable path to
 * exercise state machine/labels. Not hardware evidence; the flags are explicit. */
static void test_simulation_hw_path_transitions(void)
{
    host_reset();
    g_host.create_status = CHEVC_OK;
    FallbackCapture fb;
    memset(&fb, 0, sizeof(fb));
    SinkCapture sink;
    memset(&sink, 0, sizeof(sink));
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_D5500_HW,
                                           CHEVC_CM_FLAG_ALLOW_HW_ACTIVE | CHEVC_CM_FLAG_ALLOW_SW_FALLBACK,
                                           &g_fake_backend);
    cfg.on_software_fallback = fallback_cb;
    cfg.software_fallback_user = &fb;
    chevc_cm_adapter *a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "sim-HW: create OK (stub host)");
    chevc_cm_frame_sink_ops sops = { &sink, sink_cb };
    chevc_cm_adapter_set_frame_sink(a, &sops);
    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(a, &st);
    CHECK(st.active == CHEVC_CM_ACTIVE_D5500_HW && st.status == CHEVC_CM_STATUS_ACTIVE &&
          st.is_hardware == 0 && st.probe.available == 1,
          "sim-HW: active=D5500_HW, is_hardware=0 until first hardware-origin frame");
    char path[256];
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    CHECK(contains_ci(path, "pending") && !has_forbidden(path) &&
          !contains_ci(path, "cined5500 hw") && chevc_cm_text_is_truthful(path, &st) == 1,
          "sim-HW: pending text does not claim HW before hardware frame");

    /* Non-hardware origin rejected under HW active */
    chevc_frame f = make_frame(CHEVC_FRAME_ORIGIN_MOCK, CHEVC_PIXFMT_NV12, 64, 64, st.epoch);
    CHECK(chevc_cm_adapter_deliver_frame(a, &f) == CHEVC_ERR_ORIGIN_VIOLATION,
          "sim-HW: MOCK-origin frame rejected under HW active");

    /* Valid simulated hardware frame (NV12 8-bit 4:2:0, HW_DECODE cap) */
    f = make_frame(CHEVC_FRAME_ORIGIN_D5500_HARDWARE, CHEVC_PIXFMT_NV12, 64, 64, st.epoch);
    CHECK(chevc_cm_adapter_deliver_frame(a, &f) == CHEVC_OK && sink.count == 1,
          "sim-HW: D5500_HARDWARE NV12 frame accepted");
    CHECK(sink.last.kind == CHEVC_CM_SINK_KIND_NV12_420V_PLACEHOLDER &&
          sink.last.origin == (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE &&
          sink.last.is_hardware_pixels == 1 && sink.last.zero_copy == 0 &&
          sink.last.surface_backing == (uint32_t)CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER &&
          sink.last.placeholder_surface_id != 0,
          "sim-HW: sink desc NV12 placeholder, hardware pixels, zero_copy=0 host placeholder");
    chevc_cm_adapter_get_state(a, &st);
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    char badge[64];
    chevc_cm_describe_badge(&st, badge, sizeof(badge));
    CHECK(st.is_hardware == 1 && contains_ci(path, "CineD5500 HW") &&
          chevc_cm_text_is_truthful(path, &st) == 1 && strcmp(badge, "HEVC HW") == 0,
          "sim-HW: after hardware-origin frame, is_hardware=1 and HW label truthful");

    /* Unsupported format rejected: P010 (10-bit) not usable by 8-bit CineMonitor sink */
    chevc_frame f10 = make_frame(CHEVC_FRAME_ORIGIN_D5500_HARDWARE, CHEVC_PIXFMT_P010, 64, 64, st.epoch);
    f10.bit_depth_luma = 10;
    f10.bit_depth_chroma = 10;
    CHECK(chevc_cm_adapter_deliver_frame(a, &f10) == CHEVC_ERR_UNSUPPORTED,
          "sim-HW: P010 (10-bit) frame rejected as unsupported format");
    chevc_cm_stats stats;
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.last_error_status == (uint32_t)CHEVC_ERR_UNSUPPORTED &&
          stats.last_error_detail == (uint32_t)CHEVC_PIXFMT_P010,
          "sim-HW: rejected P010 recorded last_error_status/detail");

    /* Escalate output-format error -> fallback to FFmpeg NEON (simulation only) */
    uint32_t action = chevc_cm_adapter_handle_error(a, CHEVC_ERR_UNSUPPORTED, (uint32_t)CHEVC_PIXFMT_P010);
    CHECK(action == CHEVC_CM_ACTION_FALLBACK, "sim-HW: OUTPUT_FORMAT error triggers fallback action");
    chevc_cm_adapter_get_state(a, &st);
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(st.active == CHEVC_CM_ACTIVE_FFMPEG_NEON && st.status == CHEVC_CM_STATUS_FALLBACK &&
          st.reason == CHEVC_CM_REASON_OUTPUT_FORMAT && st.is_hardware == 0 &&
          st.fallback_count == 1 && st.epoch == 1 && fb.calls == 1 &&
          fb.last_reason == CHEVC_CM_REASON_OUTPUT_FORMAT && stats.is_hardware == 0,
          "sim-HW: fallback clears is_hardware immediately, records OUTPUT_FORMAT, epoch=1");
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    CHECK(contains_ci(path, "fallback") && contains_ci(path, "HW unavailable") &&
          contains_ci(path, "OUTPUT_FORMAT") && !has_forbidden(path) &&
          chevc_cm_text_is_truthful(path, &st) == 1,
          "sim-HW: post-fallback codec_path truthful (no HW active)");

    /* Late frame from the old HW epoch must be dropped */
    chevc_frame late = make_frame(CHEVC_FRAME_ORIGIN_D5500_HARDWARE, CHEVC_PIXFMT_NV12, 64, 64, 0);
    int before_sink = sink.count;
    CHECK(chevc_cm_adapter_deliver_frame(a, &late) == CHEVC_ERR_STATE && sink.count == before_sink,
          "sim-HW: late frame from old epoch dropped, not delivered");
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.frames_stale_dropped == 1, "sim-HW: stale counter incremented");
    chevc_cm_adapter_destroy(&a);
}

static void test_mock_only_and_errors(void)
{
    /* MOCK without test mode -> refused */
    host_reset();
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_MOCK, 0, &g_fake_backend);
    chevc_cm_adapter *a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "MOCK no flag: create OK");
    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(a, &st);
    CHECK(st.active == CHEVC_CM_ACTIVE_NONE && st.status == CHEVC_CM_STATUS_UNAVAILABLE &&
          st.reason == CHEVC_CM_REASON_MOCK_NOT_ALLOWED && g_host.create_calls == 0 &&
          st.is_hardware == 0 && st.is_simulation == 0,
          "MOCK no flag: refused MOCK_NOT_ALLOWED, no session created");
    chevc_cm_adapter_destroy(&a);

    /* MOCK test mode without backend handle */
    host_reset();
    cfg = base_cfg(CHEVC_CM_BACKEND_MOCK, CHEVC_CM_FLAG_MOCK_TEST_MODE, NULL);
    a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "MOCK no backend: create OK");
    chevc_cm_adapter_get_state(a, &st);
    CHECK(st.reason == CHEVC_CM_REASON_NO_BACKEND && st.status == CHEVC_CM_STATUS_UNAVAILABLE,
          "MOCK no backend: unavailable NO_BACKEND");
    chevc_cm_adapter_destroy(&a);

    /* MOCK test mode with backend; session_create gets MOCK mask + MOCK cap */
    host_reset();
    g_host.create_status = CHEVC_OK;
    cfg = base_cfg(CHEVC_CM_BACKEND_MOCK, CHEVC_CM_FLAG_MOCK_TEST_MODE, &g_fake_backend);
    a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "MOCK test mode: create OK");
    chevc_cm_adapter_get_state(a, &st);
    CHECK(g_host.create_calls == 1 && g_host.last_origins_mask == (uint64_t)CHEVC_ORIGIN_MASK_MOCK &&
          g_host.last_required_caps == (uint64_t)CHEVC_CAP_MOCK,
          "MOCK test mode: session_create called with MOCK mask + CAP_MOCK");
    CHECK(st.active == CHEVC_CM_ACTIVE_MOCK && st.status == CHEVC_CM_STATUS_ACTIVE &&
          st.is_simulation == 1 && st.is_hardware == 0 && st.zero_copy == 0,
          "MOCK test mode: active=mock simulation=1 is_hardware=0");
    char path[256], badge[64], diag[768];
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    chevc_cm_describe_badge(&st, badge, sizeof(badge));
    chevc_cm_format_diag(a, diag, sizeof(diag));
    CHECK(contains_ci(path, "MOCK") && contains_ci(path, "NOT hardware") &&
          !has_forbidden(path) && chevc_cm_text_is_truthful(path, &st) == 1,
          "MOCK: codec_path says MOCK - NOT hardware, truthful");
    CHECK(strcmp(badge, "HEVC MOCK (NOT hardware)") == 0 &&
          chevc_cm_text_is_truthful(badge, &st) == 1,
          "MOCK: badge HEVC MOCK (NOT hardware), truthful");
    CHECK(strstr(diag, "simulation=1") != NULL && strstr(diag, "is_hardware=0") != NULL,
          "MOCK: diag simulation=1 is_hardware=0");

    SinkCapture sink;
    memset(&sink, 0, sizeof(sink));
    chevc_cm_frame_sink_ops sops = { &sink, sink_cb };
    chevc_cm_adapter_set_frame_sink(a, &sops);

    /* Mock frame */
    chevc_frame f = make_frame(CHEVC_FRAME_ORIGIN_MOCK, CHEVC_PIXFMT_PLACEHOLDER, 64, 64, st.epoch);
    f.flags = CHEVC_FRAME_FLAG_SYNTHETIC;
    f.is_placeholder = 1;
    f.plane[0] = NULL;
    f.plane[1] = NULL;
    CHECK(chevc_cm_adapter_deliver_frame(a, &f) == CHEVC_OK && sink.count == 1,
          "MOCK: synthetic frame delivered");
    CHECK(sink.last.kind == CHEVC_CM_SINK_KIND_SYNTHETIC_PLACEHOLDER &&
          sink.last.is_placeholder == 1 && sink.last.is_simulation == 1 &&
          sink.last.is_hardware_pixels == 0 && sink.last.zero_copy == 0 &&
          sink.last.placeholder_surface_id == 7,
          "MOCK: sink desc synthetic placeholder, not hardware, surface id placeholder=7");

    /* Mock backend must never deliver a hardware origin */
    chevc_frame hw = make_frame(CHEVC_FRAME_ORIGIN_D5500_HARDWARE, CHEVC_PIXFMT_NV12, 64, 64, st.epoch);
    CHECK(chevc_cm_adapter_deliver_frame(a, &hw) == CHEVC_ERR_ORIGIN_VIOLATION && sink.count == 1,
          "MOCK: D5500_HARDWARE-origin frame rejected (no fake HW under mock)");

    /* Completion ingestion: simulated mock completion OK */
    chevc_completion comp;
    memset(&comp, 0, sizeof(comp));
    comp.struct_size = (uint32_t)sizeof(chevc_completion);
    comp.status = CHEVC_OK;
    comp.origin = (uint32_t)CHEVC_FRAME_ORIGIN_MOCK;
    comp.flags = (uint32_t)CHEVC_COMPLETION_FLAG_SIMULATED;
    comp.result_code = 0;
    chevc_cm_adapter_note_submitted(a);
    uint32_t act = chevc_cm_adapter_note_completion(a, &comp, 5);
    chevc_cm_stats stats;
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(act == CHEVC_CM_ACTION_CONTINUE && stats.frames_submitted == 1 &&
          stats.frames_completed == 1 && stats.in_flight == 0 && stats.max_in_flight == 1 &&
          approx(stats.decode_avg_ms, 5.0) && approx(stats.decode_p95_ms, 5.0) &&
          approx(stats.decode_max_ms, 5.0) && approx(stats.submit_to_complete_max_ms, 5.0),
          "MOCK: completion stats/latency ring OK");
    CHECK(stats.zero_copy == 0 && stats.is_hardware == 0, "MOCK: stats zero_copy=0 is_hardware=0");

    /* Timeout -> ERROR (mock does not hardware-fallback) */
    g_host.pump_status = CHEVC_ERR_TIMEOUT;
    g_host.has_error = 1;
    g_host.last_error.status = (int32_t)CHEVC_ERR_TIMEOUT;
    g_host.last_error.detail_code = 0xDEADu;
    chevc_pump_result pr;
    memset(&pr, 0, sizeof(pr));
    chevc_status pst = chevc_cm_adapter_pump(a, 1234, &pr);
    CHECK(pst == CHEVC_ERR_TIMEOUT && g_host.last_now_ms == 1234, "MOCK: pump error propagated with now_ms");
    chevc_cm_adapter_get_state(a, &st);
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(st.status == CHEVC_CM_STATUS_ERROR && st.reason == CHEVC_CM_REASON_TIMEOUT &&
          st.is_hardware == 0 && st.needs_keyframe == 1,
          "MOCK: timeout -> ERROR reason=TIMEOUT needs_keyframe=1");
    CHECK(stats.last_error_status == (uint32_t)CHEVC_ERR_TIMEOUT && stats.last_error_detail == 0xDEADu &&
          stats.frames_timed_out == 1 && stats.frames_failed == 1,
          "MOCK: timeout stats recorded (last_error_status/detail, timed_out, failed)");
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    CHECK(contains_ci(path, "error") && contains_ci(path, "TIMEOUT") &&
          !has_forbidden(path) && chevc_cm_text_is_truthful(path, &st) == 1,
          "MOCK: error codec_path truthful");
    chevc_cm_adapter_destroy(&a);
}

static void test_pump_session_stats_and_reset(void)
{
    host_reset();
    g_host.create_status = CHEVC_OK;
    SinkCapture sink;
    memset(&sink, 0, sizeof(sink));
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_MOCK, CHEVC_CM_FLAG_MOCK_TEST_MODE, &g_fake_backend);
    chevc_cm_adapter *a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "pump: create OK");
    chevc_cm_frame_sink_ops sops = { &sink, sink_cb };
    chevc_cm_adapter_set_frame_sink(a, &sops);

    /* Host session stats + one mock frame for pump drain */
    g_host.stats.pending_queue_depth = 3;
    g_host.stats.inflight = 1;
    g_host.stats.output_pending = 1;
    g_host.stats.frames_held = 1;
    g_host.stats.dpb_num_in_use = 2;
    g_host.stats.frames_in_use = 4;
    g_host.stats.tasks_submitted = 5;
    g_host.stats.tasks_completed = 4;
    g_host.stats.epoch = 0;
    g_host.pump_result.queue_depth = 3;
    g_host.pump_result.inflight = 1;
    g_host.pump_result.output_pending = 1;
    g_host.frames[0] = make_frame(CHEVC_FRAME_ORIGIN_MOCK, CHEVC_PIXFMT_PLACEHOLDER, 64, 64, 0);
    g_host.frames[0].flags = CHEVC_FRAME_FLAG_SYNTHETIC;
    g_host.frames[0].is_placeholder = 1;
    g_host.frames[0].plane[0] = NULL;
    g_host.frames[0].plane[1] = NULL;
    g_host.frames[0].frame_id = 77;
    g_host.frame_count = 1;
    g_host.frame_next = 0;

    chevc_pump_result pr;
    memset(&pr, 0, sizeof(pr));
    CHECK(chevc_cm_adapter_pump(a, 500, &pr) == CHEVC_OK, "pump: returns OK");
    CHECK(g_host.pump_calls == 1 && g_host.frame_next == 1 &&
          g_host.release_calls == 1 && g_host.last_released_frame_id == 77 && sink.count == 1,
          "pump: next_frame drained, delivered, released with frame_id");
    chevc_cm_stats stats;
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.frames_delivered == 1 && stats.window_frames_output == 1 &&
          stats.queue_depth == 3 && stats.in_flight == 1 && stats.max_in_flight == 1 &&
          stats.output_pending == 1 && stats.frames_held == 1 && stats.dpb_in_use == 2 &&
          stats.pool_surfaces_used == 4 && stats.frames_submitted == 5 && stats.frames_completed == 4,
          "pump: session gauges/counters applied to adapter stats");
    CHECK(pr.queue_depth == 3 && pr.inflight == 1 && pr.output_pending == 1,
          "pump: pump_result copied out");
    chevc_cm_adapter_reset_window(a);
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.window_frames_output == 0 && stats.frames_delivered == 1,
          "pump: reset_window clears window only");

    /* Sink backpressure drop */
    sink.return_value = 1;
    chevc_frame f2 = g_host.frames[0];
    f2.frame_id = 78;
    CHECK(chevc_cm_adapter_deliver_frame(a, &f2) == CHEVC_OK, "pump: sink drop still OK");
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.frames_dropped_sink == 1 && stats.frames_delivered == 1, "pump: dropped_sink counted");
    sink.return_value = 0;

    /* Reset/recover: epoch bump, needs_keyframe, host recover called, window cleared */
    g_host.stats.epoch = 0;
    CHECK(chevc_cm_adapter_reset(a) == CHEVC_OK, "pump: reset OK");
    CHECK(g_host.recover_calls == 1, "pump: chevc_session_recover called on reset");
    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(a, &st);
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(st.epoch == 1 && st.needs_keyframe == 1 && st.status == CHEVC_CM_STATUS_ACTIVE &&
          stats.reset_count == 1 && stats.window_frames_output == 0 &&
          stats.in_flight == 0 && stats.queue_depth == 0,
          "pump: reset bumped epoch, needs_keyframe=1, cleared gauges/window");
    /* stale frame with old epoch rejected */
    CHECK(chevc_cm_adapter_deliver_frame(a, &f2) == CHEVC_ERR_STATE, "pump: old-epoch frame rejected after reset");
    /* new epoch frame accepted */
    f2.epoch = 1;
    CHECK(chevc_cm_adapter_deliver_frame(a, &f2) == CHEVC_OK, "pump: new-epoch frame accepted");

    /* feed/finish wrappers */
    uint8_t dummy[4] = {0, 0, 0, 1};
    size_t consumed = 123;
    CHECK(chevc_cm_adapter_feed(a, dummy, sizeof(dummy), &consumed, 0) == CHEVC_OK &&
          g_host.feed_calls == 1 && consumed == sizeof(dummy), "pump: feed wrapper forwards");
    CHECK(chevc_cm_adapter_finish_input(a) == CHEVC_OK && g_host.finish_calls == 1,
          "pump: finish_input wrapper forwards");

    /* recover failure -> error state */
    g_host.recover_status = CHEVC_ERR_HW_UNAVAILABLE;
    chevc_status rst = chevc_cm_adapter_reset(a);
    chevc_cm_adapter_get_state(a, &st);
    CHECK(rst == CHEVC_ERR_HW_UNAVAILABLE && st.status == CHEVC_CM_STATUS_ERROR &&
          st.reason == CHEVC_CM_REASON_HW_UNAVAILABLE && st.is_hardware == 0,
          "pump: failed recover -> ERROR HW_UNAVAILABLE, is_hardware=0");
    chevc_cm_adapter_destroy(&a);
}

static void test_latency_and_hw_fault_simulation(void)
{
    /* Latency ring + degraded completion under MOCK */
    host_reset();
    g_host.create_status = CHEVC_OK;
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_MOCK, CHEVC_CM_FLAG_MOCK_TEST_MODE, &g_fake_backend);
    chevc_cm_adapter *a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "stats: mock create OK");
    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(a, &st);
    chevc_completion comp;
    memset(&comp, 0, sizeof(comp));
    comp.struct_size = (uint32_t)sizeof(chevc_completion);
    comp.status = CHEVC_OK;
    comp.origin = (uint32_t)CHEVC_FRAME_ORIGIN_MOCK;
    comp.flags = (uint32_t)CHEVC_COMPLETION_FLAG_SIMULATED;
    chevc_cm_adapter_note_submitted(a);
    chevc_cm_adapter_note_submitted(a);
    chevc_cm_adapter_note_submitted(a);
    chevc_cm_adapter_note_completion(a, &comp, 4);
    chevc_cm_adapter_note_completion(a, &comp, 8);
    chevc_cm_adapter_note_completion(a, &comp, 6);
    chevc_cm_stats stats;
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.frames_submitted == 3 && stats.frames_completed == 3 && stats.in_flight == 0 &&
          stats.max_in_flight == 3, "stats: submitted/completed/in-flight counters");
    CHECK(approx(stats.decode_avg_ms, 6.0) && approx(stats.decode_p95_ms, 6.0) &&
          approx(stats.decode_max_ms, 8.0) && approx(stats.submit_to_complete_max_ms, 8.0),
          "stats: latency avg/p95/max ring matches expectations (avg 6, p95 6, max 8)");
    comp.flags = (uint32_t)(CHEVC_COMPLETION_FLAG_SIMULATED | CHEVC_COMPLETION_FLAG_ERROR_DEGRADED);
    chevc_cm_adapter_note_submitted(a);
    CHECK(chevc_cm_adapter_note_completion(a, &comp, 5) == CHEVC_CM_ACTION_CONTINUE,
          "stats: degraded completion non-fatal");
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(stats.frames_corrupt == 1 && stats.frames_completed == 3, "stats: degraded increments corrupt only");
    /* origin mismatch completion under mock -> ORIGIN_VIOLATION -> ERROR */
    comp.flags = (uint32_t)CHEVC_COMPLETION_FLAG_SIMULATED;
    comp.origin = (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE;
    uint32_t act = chevc_cm_adapter_note_completion(a, &comp, 5);
    chevc_cm_adapter_get_state(a, &st);
    CHECK(act == CHEVC_CM_ACTION_FAIL && st.status == CHEVC_CM_STATUS_ERROR &&
          st.reason == CHEVC_CM_REASON_ORIGIN_VIOLATION && st.is_hardware == 0,
          "stats: hardware-origin completion under mock -> ORIGIN_VIOLATION ERROR");
    chevc_cm_adapter_destroy(&a);

    /* SIMULATION-ONLY: HW active + FAULT completion -> fallback, error code preserved */
    host_reset();
    g_host.create_status = CHEVC_OK;
    FallbackCapture fb;
    memset(&fb, 0, sizeof(fb));
    SinkCapture sink;
    memset(&sink, 0, sizeof(sink));
    cfg = base_cfg(CHEVC_CM_BACKEND_D5500_HW,
                   CHEVC_CM_FLAG_ALLOW_HW_ACTIVE | CHEVC_CM_FLAG_ALLOW_SW_FALLBACK, &g_fake_backend);
    cfg.on_software_fallback = fallback_cb;
    cfg.software_fallback_user = &fb;
    a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "fault: simulation HW create OK");
    chevc_cm_frame_sink_ops sops = { &sink, sink_cb };
    chevc_cm_adapter_set_frame_sink(a, &sops);
    chevc_cm_adapter_get_state(a, &st);
    chevc_frame hwf = make_frame(CHEVC_FRAME_ORIGIN_D5500_HARDWARE, CHEVC_PIXFMT_NV12, 64, 64, st.epoch);
    CHECK(chevc_cm_adapter_deliver_frame(a, &hwf) == CHEVC_OK, "fault: simulation HW frame delivered");
    chevc_cm_adapter_get_state(a, &st);
    CHECK(st.is_hardware == 1, "fault: simulation is_hardware=1 after HW frame");

    memset(&comp, 0, sizeof(comp));
    comp.struct_size = (uint32_t)sizeof(chevc_completion);
    comp.status = CHEVC_OK;
    comp.origin = (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE;
    comp.flags = (uint32_t)CHEVC_COMPLETION_FLAG_FAULT;
    comp.result_code = 0x8010u;
    comp.fw_msg_id = 0xC7u;
    comp.error_detail = 0x11u;
    chevc_cm_adapter_note_submitted(a);
    act = chevc_cm_adapter_note_completion(a, &comp, 7);
    chevc_cm_adapter_get_state(a, &st);
    chevc_cm_adapter_get_stats(a, &stats);
    CHECK(act == CHEVC_CM_ACTION_FALLBACK, "fault: FAULT completion triggers fallback");
    CHECK(st.active == CHEVC_CM_ACTIVE_FFMPEG_NEON && st.status == CHEVC_CM_STATUS_FALLBACK &&
          st.is_hardware == 0 && stats.is_hardware == 0 && st.fallback_count == 1 &&
          fb.calls == 1 && fb.last_reason == CHEVC_CM_REASON_BACKEND_FAILURE,
          "fault: fallback clears HW immediately, callback reason BACKEND_FAILURE");
    CHECK(stats.last_result_code == 0x8010u && stats.last_fw_msg_id == 0xC7u &&
          stats.frames_corrupt == 1 && stats.frames_failed == 1 && stats.hw_error_count >= 1,
          "fault: result_code 0x8010 / fw_msg_id 0xC7 / corrupt/failed/hw_error counters recorded");
    chevc_cm_adapter_destroy(&a);

    /* SIMULATION-ONLY: HW active without SW fallback + timeout -> ERROR, no HW claim */
    host_reset();
    g_host.create_status = CHEVC_OK;
    cfg = base_cfg(CHEVC_CM_BACKEND_D5500_HW, CHEVC_CM_FLAG_ALLOW_HW_ACTIVE, &g_fake_backend);
    a = NULL;
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK, "fault-noSW: simulation HW create OK");
    chevc_cm_adapter_get_state(a, &st);
    hwf = make_frame(CHEVC_FRAME_ORIGIN_D5500_HARDWARE, CHEVC_PIXFMT_NV12, 64, 64, st.epoch);
    CHECK(chevc_cm_adapter_deliver_frame(a, &hwf) == CHEVC_OK, "fault-noSW: HW frame delivered");
    memset(&comp, 0, sizeof(comp));
    comp.struct_size = (uint32_t)sizeof(chevc_completion);
    comp.status = CHEVC_ERR_TIMEOUT;
    comp.origin = (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE;
    comp.error_detail = 5u;
    chevc_cm_adapter_note_submitted(a);
    act = chevc_cm_adapter_note_completion(a, &comp, 7);
    chevc_cm_adapter_get_state(a, &st);
    char path[256];
    chevc_cm_describe_codec_path(&st, path, sizeof(path));
    CHECK(act == CHEVC_CM_ACTION_FAIL && st.status == CHEVC_CM_STATUS_ERROR &&
          st.reason == CHEVC_CM_REASON_TIMEOUT && st.is_hardware == 0 &&
          contains_ci(path, "error") && contains_ci(path, "TIMEOUT") &&
          !has_forbidden(path) && chevc_cm_text_is_truthful(path, &st) == 1,
          "fault-noSW: timeout -> ERROR TIMEOUT, is_hardware=0, codec_path truthful");
    chevc_cm_adapter_destroy(&a);
}

static void test_truth_table_exhaustive(void)
{
    const uint32_t actives[] = { CHEVC_CM_ACTIVE_NONE, CHEVC_CM_ACTIVE_FFMPEG_NEON,
                                 CHEVC_CM_ACTIVE_D5500_HW, CHEVC_CM_ACTIVE_MOCK };
    const uint32_t statuses[] = { CHEVC_CM_STATUS_UNAVAILABLE, CHEVC_CM_STATUS_ACTIVE,
                                  CHEVC_CM_STATUS_FALLBACK, CHEVC_CM_STATUS_ERROR };
    const uint32_t reasons[] = { CHEVC_CM_REASON_NONE, CHEVC_CM_REASON_NOT_BUILT,
                                 CHEVC_CM_REASON_EXPERIMENT_LOCKED, CHEVC_CM_REASON_NO_BACKEND,
                                 CHEVC_CM_REASON_CAPABILITY_MISSING, CHEVC_CM_REASON_HW_UNAVAILABLE,
                                 CHEVC_CM_REASON_FIRMWARE, CHEVC_CM_REASON_TIMEOUT,
                                 CHEVC_CM_REASON_OUTPUT_FORMAT, CHEVC_CM_REASON_ORIGIN_VIOLATION,
                                 CHEVC_CM_REASON_BACKEND_FAILURE, CHEVC_CM_REASON_SESSION_ERROR,
                                 CHEVC_CM_REASON_MOCK_NOT_ALLOWED, CHEVC_CM_REASON_SOFTWARE_UNAVAILABLE };
    int total = 0, bad = 0;
    for (size_t ia = 0; ia < sizeof(actives) / sizeof(actives[0]); ia++) {
        for (size_t is = 0; is < sizeof(statuses) / sizeof(statuses[0]); is++) {
            for (size_t ir = 0; ir < sizeof(reasons) / sizeof(reasons[0]); ir++) {
                for (int hw = 0; hw <= 1; hw++) {
                    chevc_cm_backend_state st;
                    memset(&st, 0, sizeof(st));
                    st.active = actives[ia];
                    st.status = statuses[is];
                    st.reason = reasons[ir];
                    st.is_hardware = (uint32_t)hw;
                    st.fallback_count = (statuses[is] == CHEVC_CM_STATUS_FALLBACK) ? 1u : 0u;
                    st.fallback_reason = st.reason;
                    int real_hw = (st.active == CHEVC_CM_ACTIVE_D5500_HW &&
                                   st.status == CHEVC_CM_STATUS_ACTIVE && st.is_hardware == 1);
                    char path[256], badge[64];
                    if (chevc_cm_describe_codec_path(&st, path, sizeof(path)) != 0) { bad++; continue; }
                    if (chevc_cm_describe_badge(&st, badge, sizeof(badge)) != 0) { bad++; continue; }
                    total += 2;
                    if (chevc_cm_text_is_truthful(path, &st) != 1) { bad++; }
                    if (chevc_cm_text_is_truthful(badge, &st) != 1) { bad++; }
                    if (!real_hw && (has_forbidden(path) || has_forbidden(badge))) { bad++; }
                    if (real_hw && (!contains_ci(path, "CineD5500 HW") || strcmp(badge, "HEVC HW") != 0)) { bad++; }
                }
            }
        }
    }
    printf("[INFO] truth table combos checked: %d text outputs\n", total);
    CHECK(bad == 0 && total == 4 * 4 * 14 * 2 * 2, "truth table exhaustive: all generated path/badge texts truthful");

    /* Direct forbidden-string negative checks */
    chevc_cm_backend_state st;
    memset(&st, 0, sizeof(st));
    st.active = CHEVC_CM_ACTIVE_FFMPEG_NEON;
    st.status = CHEVC_CM_STATUS_ACTIVE;
    st.reason = CHEVC_CM_REASON_NONE;
    CHECK(chevc_cm_text_is_truthful("HW Decoder Active", &st) == 0, "guard rejects literal 'HW Decoder Active'");
    CHECK(chevc_cm_text_is_truthful("HW active", &st) == 0, "guard rejects 'HW active'");
    CHECK(chevc_cm_text_is_truthful("CineD5500 HW", &st) == 0, "guard rejects CineD5500 HW when not HW active");
    st.active = CHEVC_CM_ACTIVE_D5500_HW;
    st.status = CHEVC_CM_STATUS_ACTIVE;
    st.is_hardware = 0;
    CHECK(chevc_cm_text_is_truthful("CineD5500 HW", &st) == 0, "guard rejects CineD5500 HW before hardware frame");
    st.is_hardware = 1;
    CHECK(chevc_cm_text_is_truthful("HEVC Main (CineD5500 HW) + Opus 48kHz", &st) == 1,
          "guard accepts CineD5500 HW only in real-HW-active state");
}

static void test_null_and_destroy_safety(void)
{
    chevc_cm_adapter_destroy(NULL);
    chevc_cm_adapter *a = NULL;
    chevc_cm_adapter_destroy(&a);
    CHECK(1, "destroy NULL/empty safe");

    host_reset();
    g_host.create_status = CHEVC_OK;
    chevc_cm_adapter_config cfg = base_cfg(CHEVC_CM_BACKEND_MOCK, CHEVC_CM_FLAG_MOCK_TEST_MODE, &g_fake_backend);
    CHECK(chevc_cm_adapter_create(&cfg, &a) == CHEVC_OK && a != NULL, "null-safety: create OK");
    chevc_cm_adapter *bad = a;
    CHECK(chevc_cm_adapter_create(NULL, &bad) == CHEVC_ERR_INVALID_ARGUMENT, "null-safety: create(NULL) invalid");
    cfg.abi_version = 999;
    CHECK(chevc_cm_adapter_create(&cfg, &bad) == CHEVC_ERR_INVALID_ARGUMENT && bad == NULL,
          "null-safety: bad abi rejected");
    bad = a;
    cfg.abi_version = CHEVC_CM_ADAPTER_ABI_VERSION;
    cfg.struct_size = 4;
    CHECK(chevc_cm_adapter_create(&cfg, &bad) == CHEVC_ERR_INVALID_ARGUMENT && bad == NULL,
          "null-safety: short struct_size rejected");
    CHECK(chevc_cm_adapter_deliver_frame(NULL, NULL) == CHEVC_ERR_INVALID_ARGUMENT, "null-safety: deliver NULL invalid");
    chevc_cm_backend_state st;
    memset(&st, 0xAA, sizeof(st));
    chevc_cm_adapter_get_state(NULL, &st);
    CHECK(st.active == 0 && st.status == 0, "null-safety: get_state(NULL) zeroes output");
    char buf[8];
    CHECK(chevc_cm_describe_codec_path(NULL, buf, sizeof(buf)) == -1, "null-safety: describe NULL -> -1");
    CHECK(chevc_cm_describe_codec_path(&st, buf, sizeof(buf)) == -1, "null-safety: small buffer -> -1");
    chevc_cm_adapter_destroy(&a);
    CHECK(a == NULL && g_host.destroy_calls == 1, "null-safety: destroy calls chevc_session_destroy once");
    chevc_cm_adapter_destroy(&a);
    CHECK(g_host.destroy_calls == 1, "null-safety: second destroy is no-op");
}

int main(void)
{
    printf("=== CineMonitor P2 integration adapter host tests (LOCAL TEST DOUBLES, simulation only) ===\n");
    test_default_hw_unavailable();
    test_hw_request_paths();
    test_hw_request_sw_fallback();
    test_auto_and_experiment_locked();
    test_simulation_hw_path_transitions();
    test_mock_only_and_errors();
    test_pump_session_stats_and_reset();
    test_latency_and_hw_fault_simulation();
    test_truth_table_exhaustive();
    test_null_and_destroy_safety();
    printf("=== integration adapter stub tests: %d checks, %d failures -> %s ===\n",
           g_checks, g_fail, g_fail == 0 ? "PASS" : "FAIL");
    return g_fail == 0 ? 0 : 1;
}
