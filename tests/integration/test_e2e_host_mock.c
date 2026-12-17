/*
 * SPDX-License-Identifier: MIT
 *
 * test_e2e_host_mock.c -- end-to-end host + mock backend + CineMonitor adapter tests.
 *
 * Links the REAL P2 Host implementation (src/cinehevc), the REAL simulated mock
 * backend (src/mock) and src/integration/cine_monitor_adapter.c.  Uses only
 * normal HEVC samples under <P2>/samples/.
 *
 * Scope / honesty:
 *   - The mock backend produces SYNTHETIC placeholder frames, never decoded
 *     pixels and never D5500_HARDWARE origin.  All "decode" here is simulation.
 *   - Hardware capability probing uses the real null/disabled backend
 *     (chevc_null_backend_get) and the mock under a HW request; both must end in
 *     CHEVC_ERR_HW_UNAVAILABLE / explicit unavailable state this round.
 *   - No device, no network, no audio, no firmware images, no sleep/playback.
 *     Logical time only (now_ms += cadence).
 */
#include "cine_monitor_adapter.h"
#include "cinehevc/chevc_null_backend.h"
#include "cined5500/cine_mock_backend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Harness                                                                   */
/* ------------------------------------------------------------------------- */

static int g_checks = 0;
static int g_fails = 0;
static int g_skips = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (cond) { printf("[PASS] %s\n", msg); } \
    else { g_fails++; printf("[FAIL] %s (line %d)\n", msg, __LINE__); } \
} while (0)

static void info(const char *msg)
{
    printf("[INFO] %s\n", msg);
}

static uint8_t *read_whole_file(const char *path, size_t *out_size)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long len = ftell(f);
    if (len <= 0) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)len);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)len, f);
    fclose(f);
    if (got != (size_t)len) { free(buf); return NULL; }
    *out_size = (size_t)len;
    return buf;
}

static int file_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fclose(f);
    return 1;
}

static int adapter_hw_decoder_active(const chevc_cm_adapter *ad)
{
    chevc_cm_backend_state st;
    chevc_cm_adapter_get_state(ad, &st);
    return (st.active == (uint32_t)CHEVC_CM_ACTIVE_D5500_HW &&
            st.status == (uint32_t)CHEVC_CM_STATUS_ACTIVE &&
            st.is_hardware == 1) ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* Sinks / callbacks                                                         */
/* ------------------------------------------------------------------------- */

typedef struct {
    int count;
    int mock_origin_frames;
    int hw_origin_frames;
    int bad_flag_frames;
    int bad_dim_frames;
    int bad_depth_frames;
    uint32_t expect_w;
    uint32_t expect_h;
    uint32_t expect_depth; /* 0 = don't care */
    uint32_t last_epoch;
    uint32_t last_frame_id;
    uint32_t last_surface_id;
    /* last frame detail for diagnostics */
    uint32_t last_w, last_h, last_kind, last_placeholder, last_sim, last_hwpix, last_zc, last_backing, last_psid, last_flags;
    uint32_t last_origin;
} E2ESink;

static int e2e_sink_cb(void *user, const chevc_cm_frame_sink_desc *d)
{
    E2ESink *s = (E2ESink *)user;
    s->count++;
    s->last_w = d->width;
    s->last_h = d->height;
    s->last_kind = d->kind;
    s->last_origin = d->origin;
    s->last_placeholder = d->is_placeholder;
    s->last_sim = d->is_simulation;
    s->last_hwpix = d->is_hardware_pixels;
    s->last_zc = d->zero_copy;
    s->last_backing = d->surface_backing;
    s->last_psid = d->placeholder_surface_id;
    s->last_flags = d->frame_flags;
    if (d->origin == (uint32_t)CHEVC_FRAME_ORIGIN_MOCK) s->mock_origin_frames++;
    if (d->origin == (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE) s->hw_origin_frames++;
    if (!(d->kind == (uint32_t)CHEVC_CM_SINK_KIND_SYNTHETIC_PLACEHOLDER &&
          d->origin == (uint32_t)CHEVC_FRAME_ORIGIN_MOCK &&
          d->is_placeholder == 1 && d->is_simulation == 1 &&
          d->is_hardware_pixels == 0 && d->zero_copy == 0 &&
          d->surface_backing == (uint32_t)CHEVC_CM_SURFACE_BACKING_HOST_PLACEHOLDER &&
          d->placeholder_surface_id != 0 &&
          (d->frame_flags & (uint32_t)CHEVC_FRAME_FLAG_SYNTHETIC) != 0)) {
        s->bad_flag_frames++;
    }
    if (s->expect_w && s->expect_h && (d->width != s->expect_w || d->height != s->expect_h)) {
        s->bad_dim_frames++;
    }
    if (s->expect_depth && d->bit_depth_luma != s->expect_depth) {
        s->bad_depth_frames++;
    }
    s->last_epoch = d->epoch;
    s->last_frame_id = d->frame_id;
    s->last_surface_id = d->surface_id;
    return 0;
}

typedef struct {
    int calls;
    uint32_t last_reason;
    uint32_t last_epoch;
} FallbackCap;

static void e2e_fallback_cb(void *user, uint32_t reason, uint32_t epoch)
{
    FallbackCap *f = (FallbackCap *)user;
    f->calls++;
    f->last_reason = reason;
    f->last_epoch = epoch;
}

static int text_has_ci(const char *text, const char *needle)
{
    /* simple ASCII case-insensitive substring check (test code only) */
    size_t n = strlen(text), m = strlen(needle);
    if (m == 0) return 1;
    for (size_t i = 0; i + m <= n; i++) {
        size_t j = 0;
        while (j < m) {
            char a = text[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) break;
            j++;
        }
        if (j == m) return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Mock / adapter sampling                                                   */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t max_in_flight;
    uint32_t max_queue_depth;
    uint32_t max_output_pending;
    uint32_t max_frames_held;
    uint32_t max_dpb_in_use;
    uint32_t max_pool_used;
    uint32_t mock_peak_live_surfaces;
    uint32_t mock_peak_live_buffers;
    uint32_t mock_peak_pending;
    uint32_t mock_peak_queued;
    uint64_t mock_peak_live_surface_bytes;
    int hw_active_ever;
} Sampler;

static void sample_once(chevc_cm_adapter *ad, chevc_backend *be, Sampler *s)
{
    if (adapter_hw_decoder_active(ad)) s->hw_active_ever = 1;
    chevc_cm_stats st;
    chevc_cm_adapter_get_stats(ad, &st);
    if (st.in_flight > s->max_in_flight) s->max_in_flight = st.in_flight;
    if (st.queue_depth > s->max_queue_depth) s->max_queue_depth = st.queue_depth;
    if (st.output_pending > s->max_output_pending) s->max_output_pending = st.output_pending;
    if (st.frames_held > s->max_frames_held) s->max_frames_held = st.frames_held;
    if (st.dpb_in_use > s->max_dpb_in_use) s->max_dpb_in_use = st.dpb_in_use;
    if (st.pool_surfaces_used > s->max_pool_used) s->max_pool_used = st.pool_surfaces_used;
    if (be && be->ctx) {
        cined5500_mock_stats ms;
        memset(&ms, 0, sizeof(ms));
        ms.struct_size = (uint32_t)sizeof(ms);
        if (cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK) {
            if (ms.live_surfaces > s->mock_peak_live_surfaces) s->mock_peak_live_surfaces = ms.live_surfaces;
            if (ms.live_buffers > s->mock_peak_live_buffers) s->mock_peak_live_buffers = ms.live_buffers;
            if (ms.pending_tasks > s->mock_peak_pending) s->mock_peak_pending = ms.pending_tasks;
            if (ms.queued_completions > s->mock_peak_queued) s->mock_peak_queued = ms.queued_completions;
            if (ms.live_surface_bytes > s->mock_peak_live_surface_bytes) s->mock_peak_live_surface_bytes = ms.live_surface_bytes;
        }
    }
}

static chevc_status drive_pipeline(chevc_cm_adapter *ad, chevc_backend *be,
                                   const uint8_t *data, size_t size,
                                   uint32_t cadence_ms, uint64_t *inout_now,
                                   Sampler *sampler)
{
    size_t off = 0;
    int guard = 0;
    while (off < size && guard < 200000) {
        size_t consumed = 0;
        chevc_status st = chevc_cm_adapter_feed(ad, data + off, size - off, &consumed, 0);
        if (st != CHEVC_OK) return st;
        off += consumed;
        chevc_pump_result pr;
        memset(&pr, 0, sizeof(pr));
        pr.struct_size = (uint32_t)sizeof(pr);
        st = chevc_cm_adapter_pump(ad, *inout_now, &pr);
        if (st != CHEVC_OK) return st;
        if (sampler) sample_once(ad, be, sampler);
        *inout_now += cadence_ms;
        guard++;
    }
    if (off != size) return CHEVC_ERR_TIMEOUT;
    chevc_status st = chevc_cm_adapter_finish_input(ad);
    if (st != CHEVC_OK) return st;
    for (guard = 0; guard < 200000; guard++) {
        chevc_pump_result pr;
        memset(&pr, 0, sizeof(pr));
        pr.struct_size = (uint32_t)sizeof(pr);
        st = chevc_cm_adapter_pump(ad, *inout_now, &pr);
        if (st != CHEVC_OK) return st;
        if (sampler) sample_once(ad, be, sampler);
        *inout_now += cadence_ms;
        if (pr.drain_complete) return CHEVC_OK;
    }
    return CHEVC_ERR_TIMEOUT;
}

/* ------------------------------------------------------------------------- */
/* Test 1: HW probe (null backend + mock under HW request) is unavailable    */
/* ------------------------------------------------------------------------- */

static void test_hw_unavailable_probe(void)
{
    info("--- test_hw_unavailable_probe: real contract + adapter, null backend ---");
    const chevc_backend *null_be = chevc_null_backend_get();
    CHECK(null_be != NULL && null_be->ops != NULL, "null backend descriptor available");
    chevc_backend_caps caps;
    memset(&caps, 0, sizeof(caps));
    caps.struct_size = (uint32_t)sizeof(caps);
    chevc_status st = null_be->ops->get_capabilities(null_be->ctx, &caps);
    CHECK(st == CHEVC_OK && caps.frame_origin == (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE &&
          (caps.cap_flags & (uint64_t)CHEVC_CAP_HW_DECODE) != 0 &&
          (caps.cap_flags & (uint64_t)CHEVC_CAP_HW_VERIFIED) == 0,
          "null backend caps: D5500_HARDWARE origin + HW_DECODE, not HW_VERIFIED");

    /* Direct contract: HW mask + HW_DECODE cap on null backend -> HW_UNAVAILABLE. */
    chevc_host_config hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.struct_size = (uint32_t)sizeof(hcfg);
    hcfg.abi_version = CHEVC_ABI_VERSION;
    hcfg.backend = null_be;
    hcfg.input_format = (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B;
    hcfg.allowed_origins_mask = (uint64_t)CHEVC_ORIGIN_MASK_D5500_HARDWARE;
    hcfg.required_caps = (uint64_t)CHEVC_CAP_HW_DECODE;
    chevc_session *sess = NULL;
    st = chevc_session_create(&hcfg, &sess);
    CHECK(st == CHEVC_ERR_HW_UNAVAILABLE && sess == NULL,
          "contract: chevc_session_create(HW mask+caps, null backend) -> CHEVC_ERR_HW_UNAVAILABLE(-9)");
    if (sess) chevc_session_destroy(sess);

    /* Mock backend under HW request must also fail with HW_UNAVAILABLE. */
    cined5500_mock_backend_config mcfg;
    cined5500_mock_config_default(&mcfg);
    chevc_backend *mock_be = NULL;
    st = cined5500_mock_backend_create(&mcfg, &mock_be);
    CHECK(st == CHEVC_OK && mock_be != NULL, "mock backend created for HW-request probe");
    if (mock_be) {
        hcfg.backend = mock_be;
        sess = NULL;
        st = chevc_session_create(&hcfg, &sess);
        CHECK(st == CHEVC_ERR_HW_UNAVAILABLE && sess == NULL,
              "contract: HW mask+caps with mock backend -> CHEVC_ERR_HW_UNAVAILABLE(-9)");
        if (sess) chevc_session_destroy(sess);
        mock_be->ops->destroy(mock_be->ctx);
    }

    /* Adapter: requested D5500_HW, null backend, default flags -> unavailable with reason. */
    E2ESink sink;
    memset(&sink, 0, sizeof(sink));
    chevc_cm_frame_sink_ops sops = { &sink, e2e_sink_cb };
    chevc_cm_adapter_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.abi_version = CHEVC_CM_ADAPTER_ABI_VERSION;
    cfg.requested_backend = (uint32_t)CHEVC_CM_BACKEND_D5500_HW;
    cfg.flags = 0;
    cfg.backend = null_be;
    chevc_cm_adapter *ad = NULL;
    st = chevc_cm_adapter_create(&cfg, &ad);
    CHECK(st == CHEVC_OK && ad != NULL, "adapter create (HW request, null backend, default flags) OK");
    chevc_cm_adapter_set_frame_sink(ad, &sops);

    chevc_cm_backend_state state;
    chevc_cm_adapter_get_state(ad, &state);
    CHECK(state.status == (uint32_t)CHEVC_CM_STATUS_UNAVAILABLE &&
          state.active == (uint32_t)CHEVC_CM_ACTIVE_NONE &&
          state.reason == (uint32_t)CHEVC_CM_REASON_HW_UNAVAILABLE &&
          state.is_hardware == 0 && state.is_simulation == 0 && state.zero_copy == 0,
          "adapter HW probe: unavailable / HW_UNAVAILABLE / is_hardware=0");
    CHECK(state.probe.attempted == 1 && state.probe.available == 0 &&
          state.probe.reason == (uint32_t)CHEVC_CM_REASON_HW_UNAVAILABLE &&
          state.probe.last_status == (int32_t)CHEVC_ERR_HW_UNAVAILABLE,
          "adapter HW probe snapshot: attempted=1 available=0 reason=HW_UNAVAILABLE last_status=-9");
    CHECK(state.probe.detail[0] != '\0', "adapter HW probe detail string non-empty");

    char path[256], badge[128], diag[1024];
    CHECK(chevc_cm_describe_codec_path(&state, path, sizeof(path)) == 0 &&
          text_has_ci(path, "unavailable") && text_has_ci(path, "HW_UNAVAILABLE") &&
          !text_has_ci(path, "CineD5500 HW") && chevc_cm_text_is_truthful(path, &state) == 1,
          "HW probe codec_path: unavailable + HW_UNAVAILABLE, truthful, no HW claim");
    CHECK(chevc_cm_describe_badge(&state, badge, sizeof(badge)) == 0 &&
          chevc_cm_text_is_truthful(badge, &state) == 1,
          "HW probe badge truthful");
    CHECK(chevc_cm_format_diag(ad, diag, sizeof(diag)) == 0 &&
          strstr(diag, "is_hardware=0") != NULL && strstr(diag, "status=unavailable") != NULL &&
          chevc_cm_text_is_truthful(diag, &state) == 1,
          "HW probe diag: is_hardware=0 status=unavailable truthful");
    CHECK(adapter_hw_decoder_active(ad) == 0, "hw_decoder_active false after HW probe");

    /* No frame can be delivered in unavailable state; origin never becomes D5500_HARDWARE. */
    chevc_frame fake;
    memset(&fake, 0, sizeof(fake));
    fake.struct_size = (uint32_t)sizeof(chevc_frame);
    fake.frame_id = 1;
    fake.width = 64;
    fake.height = 64;
    fake.format = (uint32_t)CHEVC_PIXFMT_NV12;
    fake.origin = (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE;
    fake.origin_caps = (uint64_t)CHEVC_CAP_HW_DECODE;
    fake.bit_depth_luma = 8;
    fake.bit_depth_chroma = 8;
    fake.chroma_format_idc = 1;
    st = chevc_cm_adapter_deliver_frame(ad, &fake);
    CHECK(st == CHEVC_ERR_STATE && sink.count == 0 && sink.hw_origin_frames == 0,
          "HW probe unavailable: deliver_frame rejected, no frame, no D5500_HARDWARE origin");
    chevc_cm_adapter_destroy(&ad);
    CHECK(ad == NULL, "HW probe adapter destroyed");
}

/* ------------------------------------------------------------------------- */
/* Test 2: software fallback callback + stats (null backend and AUTO)        */
/* ------------------------------------------------------------------------- */

static void test_sw_fallback_callback_and_stats(uint32_t requested)
{
    const char *tag = (requested == (uint32_t)CHEVC_CM_BACKEND_AUTO) ? "AUTO" : "D5500_HW";
    const chevc_backend *null_be = chevc_null_backend_get();
    FallbackCap fb;
    memset(&fb, 0, sizeof(fb));
    E2ESink sink;
    memset(&sink, 0, sizeof(sink));
    chevc_cm_adapter_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.abi_version = CHEVC_CM_ADAPTER_ABI_VERSION;
    cfg.requested_backend = requested;
    cfg.flags = (uint32_t)CHEVC_CM_FLAG_ALLOW_SW_FALLBACK;
    cfg.backend = null_be;
    cfg.on_software_fallback = e2e_fallback_cb;
    cfg.software_fallback_user = &fb;

    chevc_cm_adapter *ad = NULL;
    chevc_status st = chevc_cm_adapter_create(&cfg, &ad);
    char msg[160];
    snprintf(msg, sizeof(msg), "%s + null backend + ALLOW_SW_FALLBACK: create OK", tag);
    CHECK(st == CHEVC_OK && ad != NULL, msg);
    if (!ad) return;
    chevc_cm_frame_sink_ops sops = { &sink, e2e_sink_cb };
    chevc_cm_adapter_set_frame_sink(ad, &sops);

    chevc_cm_backend_state state;
    chevc_cm_adapter_get_state(ad, &state);
    CHECK(state.active == (uint32_t)CHEVC_CM_ACTIVE_FFMPEG_NEON &&
          state.status == (uint32_t)CHEVC_CM_STATUS_FALLBACK &&
          state.reason == (uint32_t)CHEVC_CM_REASON_HW_UNAVAILABLE &&
          state.fallback_reason == (uint32_t)CHEVC_CM_REASON_HW_UNAVAILABLE &&
          state.fallback_count == 1 && state.is_hardware == 0 && state.zero_copy == 0 &&
          state.epoch == 1 && state.needs_keyframe == 1,
          "fallback state: ffmpeg_neon/fallback HW_UNAVAILABLE fallback_count=1 is_hardware=0 epoch=1 needs_keyframe=1");
    CHECK(fb.calls == 1 && fb.last_reason == (uint32_t)CHEVC_CM_REASON_HW_UNAVAILABLE &&
          fb.last_epoch == 1,
          "software fallback callback invoked exactly once (reason=HW_UNAVAILABLE, epoch=1)");
    CHECK(state.probe.attempted == 1 && state.probe.available == 0 &&
          state.probe.last_status == (int32_t)CHEVC_ERR_HW_UNAVAILABLE,
          "fallback probe snapshot: attempted=1 available=0 last_status=-9");

    chevc_cm_stats stats;
    chevc_cm_adapter_get_stats(ad, &stats);
    CHECK(stats.fallback_count == 1 && stats.is_hardware == 0 && stats.zero_copy == 0 &&
          stats.epoch == 1 && stats.reset_count == 0,
          "fallback stats: fallback_count=1 is_hardware=0 zero_copy=0 epoch=1");

    char path[256], badge[128], diag[1024];
    chevc_cm_describe_codec_path(&state, path, sizeof(path));
    chevc_cm_describe_badge(&state, badge, sizeof(badge));
    CHECK(text_has_ci(path, "fallback") && text_has_ci(path, "HW unavailable") &&
          text_has_ci(path, "HW_UNAVAILABLE") && text_has_ci(path, "FFmpeg NEON") &&
          !text_has_ci(path, "CineD5500 HW") && chevc_cm_text_is_truthful(path, &state) == 1,
          "fallback codec_path truthful: fallback + HW unavailable + HW_UNAVAILABLE");
    CHECK(chevc_cm_describe_badge(&state, badge, sizeof(badge)) == 0 &&
          chevc_cm_text_is_truthful(badge, &state) == 1,
          "fallback badge truthful");
    CHECK(chevc_cm_format_diag(ad, diag, sizeof(diag)) == 0 &&
          strstr(diag, "active=ffmpeg_neon") != NULL && strstr(diag, "status=fallback") != NULL &&
          strstr(diag, "is_hardware=0") != NULL && strstr(diag, "fallback_count=1") != NULL &&
          chevc_cm_text_is_truthful(diag, &state) == 1,
          "fallback diag truthful: active=ffmpeg_neon status=fallback is_hardware=0 fallback_count=1");
    CHECK(adapter_hw_decoder_active(ad) == 0, "fallback: hw_decoder_active false");

    /* Software 3-plane frame (CineMonitor FFmpeg NEON contract mirror, synthetic test data). */
    static uint8_t y[64 * 64], u[32 * 32], v[32 * 32];
    memset(y, 0x40, sizeof(y));
    memset(u, 0x80, sizeof(u));
    memset(v, 0x80, sizeof(v));
    chevc_cm_sw_plane_frame swf;
    memset(&swf, 0, sizeof(swf));
    swf.struct_size = (uint32_t)sizeof(swf);
    swf.plane_y = y;
    swf.plane_u = u;
    swf.plane_v = v;
    swf.stride_y = 64;
    swf.stride_u = 32;
    swf.stride_v = 32;
    swf.width = 64;
    swf.height = 64;
    swf.pts_us = 33333;
    swf.epoch = state.epoch;
    swf.is_synthetic_test_data = 1;
    CHECK(chevc_cm_adapter_deliver_sw_yuv420p(ad, &swf) == CHEVC_OK && sink.count == 1,
          "fallback: software 3-plane frame delivered to sink");
    CHECK(sink.mock_origin_frames == 0 && sink.hw_origin_frames == 0,
          "fallback: sink never sees D5500_HARDWARE/MOCK origin for software path");
    chevc_cm_adapter_get_stats(ad, &stats);
    CHECK(stats.frames_delivered == 1 && stats.window_frames_output == 1,
          "fallback: delivered/window stats updated");
    /* stale epoch rejected */
    swf.epoch = 0;
    CHECK(chevc_cm_adapter_deliver_sw_yuv420p(ad, &swf) == CHEVC_ERR_STATE, "fallback: stale epoch frame rejected");
    chevc_cm_adapter_get_stats(ad, &stats);
    CHECK(stats.frames_stale_dropped == 1, "fallback: stale counter incremented");
    /* reset bumps epoch, keeps fallback */
    CHECK(chevc_cm_adapter_reset(ad) == CHEVC_OK, "fallback: reset OK");
    chevc_cm_adapter_get_state(ad, &state);
    CHECK(state.epoch == 2 && state.needs_keyframe == 1 &&
          state.status == (uint32_t)CHEVC_CM_STATUS_FALLBACK && state.is_hardware == 0,
          "fallback: reset epoch=2 needs_keyframe=1 keeps fallback");
    chevc_cm_adapter_destroy(&ad);
}

/* ------------------------------------------------------------------------- */
/* Test 3: mock pipeline end-to-end on a normal HEVC sample                  */
/* ------------------------------------------------------------------------- */

typedef struct {
    int tick_mode;
    uint32_t tick_delay;
    uint32_t expected_frames;
    uint32_t expected_w;
    uint32_t expected_h;
    uint32_t expected_depth;
    uint32_t cadence_ms;
    uint32_t timeout_ms;
} MockRunSpec;

static int run_mock_sample(const char *tag, const char *sample_path, const MockRunSpec *spec,
                           Sampler *out_sampler, E2ESink *out_sink)
{
    uint8_t *data = NULL;
    size_t size = 0;
    data = read_whole_file(sample_path, &size);
    if (!data) {
        printf("[FAIL] %s: cannot read sample %s\n", tag, sample_path);
        g_checks++;
        g_fails++;
        return 0;
    }
    printf("[INFO] %s: sample=%s bytes=%lu expected_frames=%u %ux%u depth=%u tick_mode=%d tick_delay=%u cadence=%ums\n",
           tag, sample_path, (unsigned long)size, spec->expected_frames, spec->expected_w, spec->expected_h,
           spec->expected_depth, spec->tick_mode, spec->tick_delay, spec->cadence_ms);

    cined5500_mock_backend_config mcfg;
    cined5500_mock_config_default(&mcfg);
    mcfg.completion_mode = spec->tick_mode ? CINED5500_MOCK_COMPLETION_TICK : CINED5500_MOCK_COMPLETION_SYNC;
    mcfg.tick_delay = spec->tick_delay ? spec->tick_delay : 1u;
    chevc_backend *be = NULL;
    chevc_status st = cined5500_mock_backend_create(&mcfg, &be);
    if (st != CHEVC_OK || !be) {
        printf("[FAIL] %s: mock backend create failed st=%d\n", tag, (int)st);
        g_checks++; g_fails++;
        free(data);
        return 0;
    }

    E2ESink sink;
    memset(&sink, 0, sizeof(sink));
    sink.expect_w = spec->expected_w;
    sink.expect_h = spec->expected_h;
    sink.expect_depth = spec->expected_depth;

    chevc_cm_adapter_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.abi_version = CHEVC_CM_ADAPTER_ABI_VERSION;
    cfg.requested_backend = (uint32_t)CHEVC_CM_BACKEND_MOCK;
    cfg.flags = (uint32_t)CHEVC_CM_FLAG_MOCK_TEST_MODE;
    cfg.backend = be;
    cfg.max_inflight_tasks = 2;
    cfg.max_queued_tasks = 8;
    cfg.max_output_frames = 8;
    cfg.task_timeout_ms = spec->timeout_ms;

    chevc_cm_adapter *ad = NULL;
    st = chevc_cm_adapter_create(&cfg, &ad);
    char msg[192];
    snprintf(msg, sizeof(msg), "%s: adapter create (MOCK test mode) OK", tag);
    CHECK(st == CHEVC_OK && ad != NULL, msg);
    if (!ad) {
        be->ops->destroy(be->ctx);
        free(data);
        return 0;
    }
    chevc_cm_frame_sink_ops sops = { &sink, e2e_sink_cb };
    chevc_cm_adapter_set_frame_sink(ad, &sops);

    chevc_cm_backend_state state;
    chevc_cm_adapter_get_state(ad, &state);
    CHECK(state.active == (uint32_t)CHEVC_CM_ACTIVE_MOCK &&
          state.status == (uint32_t)CHEVC_CM_STATUS_ACTIVE &&
          state.is_simulation == 1 && state.is_hardware == 0 && state.zero_copy == 0 &&
          state.epoch == 0 && state.probe.attempted == 1 && state.probe.available == 0,
          "mock adapter state: active=mock active simulation=1 is_hardware=0 zero_copy=0 epoch=0");

    Sampler sampler;
    memset(&sampler, 0, sizeof(sampler));
    sampler.hw_active_ever = adapter_hw_decoder_active(ad);
    uint64_t now = 0;
    st = drive_pipeline(ad, be, data, size, spec->cadence_ms, &now, &sampler);
    snprintf(msg, sizeof(msg), "%s: pipeline drive (feed/pump/drain) completed OK", tag);
    CHECK(st == CHEVC_OK, msg);
    if (st != CHEVC_OK) {
        printf("[INFO] %s: drive status=%d after now=%llu frames=%d\n", tag, (int)st,
               (unsigned long long)now, sink.count);
    }

    chevc_cm_adapter_get_state(ad, &state);
    chevc_cm_stats stats;
    chevc_cm_adapter_get_stats(ad, &stats);
    cined5500_mock_stats ms;
    memset(&ms, 0, sizeof(ms));
    ms.struct_size = (uint32_t)sizeof(ms);
    st = cined5500_mock_get_stats(be->ctx, &ms);

    CHECK(sink.count == (int)spec->expected_frames, "sink received expected number of frames");
    if (!(sink.mock_origin_frames == sink.count && sink.hw_origin_frames == 0 && sink.bad_flag_frames == 0 &&
          sink.bad_dim_frames == 0 && sink.bad_depth_frames == 0)) {
        printf("[INFO] %s sink detail: count=%d mock=%d hw=%d badflag=%d baddim=%d baddepth=%d last(w=%u h=%u kind=%u origin=%u ph=%u sim=%u hwpix=%u zc=%u backing=%u psid=%u flags=0x%x)\n",
               tag, sink.count, sink.mock_origin_frames, sink.hw_origin_frames, sink.bad_flag_frames,
               sink.bad_dim_frames, sink.bad_depth_frames, sink.last_w, sink.last_h, sink.last_kind,
               sink.last_origin, sink.last_placeholder, sink.last_sim, sink.last_hwpix, sink.last_zc,
               sink.last_backing, sink.last_psid, sink.last_flags);
    }
    CHECK(sink.mock_origin_frames == sink.count && sink.hw_origin_frames == 0 && sink.bad_flag_frames == 0 &&
          sink.bad_dim_frames == 0 && sink.bad_depth_frames == 0,
          "all output frames: origin=MOCK, SYNTHETIC placeholder flags, expected dims/depth, zero D5500_HARDWARE origin");
    CHECK(sampler.hw_active_ever == 0 && adapter_hw_decoder_active(ad) == 0,
          "hw_decoder_active stayed false throughout mock pipeline");
    CHECK(state.active == (uint32_t)CHEVC_CM_ACTIVE_MOCK &&
          state.status == (uint32_t)CHEVC_CM_STATUS_ACTIVE &&
          state.is_simulation == 1 && state.is_hardware == 0 && state.zero_copy == 0,
          "post-run state: active=mock active simulation=1 is_hardware=0 zero_copy=0");
    CHECK(stats.frames_delivered == (uint64_t)spec->expected_frames &&
          stats.window_frames_output == (uint64_t)spec->expected_frames &&
          stats.frames_rejected == 0 && stats.frames_stale_dropped == 0 &&
          stats.frames_failed == 0 && stats.frames_corrupt == 0 && stats.frames_timed_out == 0 &&
          stats.last_error_status == 0,
          "adapter stats: delivered/window == expected, no rejected/stale/failed/corrupt/timeout");
    CHECK(stats.frames_submitted >= (uint64_t)spec->expected_frames &&
          stats.frames_completed >= (uint64_t)spec->expected_frames,
          "adapter stats: tasks submitted/completed >= expected frames");
    CHECK(stats.queue_depth == 0 && stats.in_flight == 0 && stats.output_pending == 0 &&
          stats.frames_held == 0,
          "adapter stats gauges drained: queue_depth/in_flight/output_pending/frames_held == 0");
    CHECK(ms.pending_tasks == 0 && ms.queued_completions == 0 &&
          ms.tasks_accepted >= (uint64_t)spec->expected_frames &&
          ms.tasks_completed_ok >= (uint64_t)spec->expected_frames &&
          ms.synthetic_frames_rendered >= (uint64_t)spec->expected_frames &&
          ms.tasks_completed_error == 0 && ms.wait_timeouts == 0,
          "mock stats: tasks accepted/completed/rendered == expected, no error/timeout, queues empty");
    printf("[INFO] %s mock peaks: sampled_surf=%u ms.peak_surf=%u ms.peak_buf=%u ms.buf_alloc=%llu ms.surf_alloc=%llu\n",
           tag, sampler.mock_peak_live_surfaces, ms.peak_live_surfaces, ms.peak_live_buffers,
           (unsigned long long)ms.buffers_allocated, (unsigned long long)ms.surfaces_allocated);
    CHECK(sampler.max_in_flight <= 2u, "inflight bounded by max_inflight_tasks=2");
    CHECK(sampler.mock_peak_live_surfaces > 0 && sampler.mock_peak_live_surfaces <= 22u &&
          ms.peak_live_surfaces > 0 && ms.peak_live_surfaces <= 22u &&
          ms.buffers_allocated >= (uint64_t)spec->expected_frames &&
          ms.buffers_freed == ms.buffers_allocated && ms.live_buffers == 0 &&
          ms.surfaces_allocated >= 1u && ms.live_surfaces > 0 && ms.live_surfaces <= 22u,
          "buffer/surface model: surfaces/buffers allocated, buffers freed, pool bounded (<=22)");

    char path[256], badge[128], diag[1024];
    chevc_cm_describe_codec_path(&state, path, sizeof(path));
    chevc_cm_describe_badge(&state, badge, sizeof(badge));
    CHECK(text_has_ci(path, "MOCK") && text_has_ci(path, "NOT hardware") &&
          !text_has_ci(path, "CineD5500 HW") && chevc_cm_text_is_truthful(path, &state) == 1,
          "mock codec_path: MOCK - NOT hardware, truthful");
    CHECK(chevc_cm_describe_badge(&state, badge, sizeof(badge)) == 0 &&
          chevc_cm_text_is_truthful(badge, &state) == 1, "mock badge truthful");
    CHECK(chevc_cm_format_diag(ad, diag, sizeof(diag)) == 0 &&
          strstr(diag, "active=mock") != NULL && strstr(diag, "is_hardware=0") != NULL &&
          strstr(diag, "simulation=1") != NULL && chevc_cm_text_is_truthful(diag, &state) == 1,
          "mock diag: active=mock is_hardware=0 simulation=1 truthful");

    /* Explicit negative: a fabricated D5500_HARDWARE frame must be rejected under mock. */
    chevc_frame fake;
    memset(&fake, 0, sizeof(fake));
    fake.struct_size = (uint32_t)sizeof(chevc_frame);
    fake.frame_id = 4242;
    fake.task_id = 1;
    fake.surface_id = 5;
    fake.width = spec->expected_w;
    fake.height = spec->expected_h;
    fake.format = (uint32_t)CHEVC_PIXFMT_NV12;
    fake.origin = (uint32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE;
    fake.origin_caps = (uint64_t)CHEVC_CAP_HW_DECODE;
    fake.bit_depth_luma = 8;
    fake.bit_depth_chroma = 8;
    fake.chroma_format_idc = 1;
    fake.epoch = state.epoch;
    int before = sink.count;
    chevc_status fake_st = chevc_cm_adapter_deliver_frame(ad, &fake);
    CHECK(fake_st == CHEVC_ERR_ORIGIN_VIOLATION && sink.count == before && sink.hw_origin_frames == 0,
          "mock pipeline: fabricated D5500_HARDWARE-origin frame rejected (ORIGIN_VIOLATION), never delivered");

    /* Close: destroy adapter (destroys session); mock must have zero live resources. */
    chevc_cm_adapter_destroy(&ad);
    CHECK(ad == NULL, "adapter destroyed");
    memset(&ms, 0, sizeof(ms));
    ms.struct_size = (uint32_t)sizeof(ms);
    st = cined5500_mock_get_stats(be->ctx, &ms);
    snprintf(msg, sizeof(msg), "close: after session destroy mock live_surfaces=%u live_buffers=%u mapped=%u pending=%u queued=%u\n",
             ms.live_surfaces, ms.live_buffers, ms.mapped_surfaces, ms.pending_tasks, ms.queued_completions);
    info(msg);
    CHECK(st == CHEVC_OK && ms.live_surfaces == 0 && ms.live_buffers == 0 &&
          ms.mapped_surfaces == 0 && ms.pending_tasks == 0 && ms.queued_completions == 0 &&
          ms.live_surface_bytes == 0,
          "close cleanup: mock live surfaces/buffers/mapped/pending/queued all zero after adapter destroy");
    be->ops->destroy(be->ctx);

    if (out_sampler) *out_sampler = sampler;
    if (out_sink) *out_sink = sink;
    free(data);
    return st == CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Test 4: mock fault -> adapter ERROR -> reset/recover -> replay works       */
/* ------------------------------------------------------------------------- */

static void test_mock_fault_recover(const char *sample_path)
{
    printf("[INFO] --- test_mock_fault_recover: sample=%s ---\n", sample_path);
    uint8_t *data = NULL;
    size_t size = 0;
    data = read_whole_file(sample_path, &size);
    if (!data) {
        g_checks++; g_fails++;
        printf("[FAIL] fault/recover: cannot read sample\n");
        return;
    }
    cined5500_mock_backend_config mcfg;
    cined5500_mock_config_default(&mcfg);
    mcfg.completion_mode = CINED5500_MOCK_COMPLETION_SYNC;
    mcfg.fault_count = 1;
    mcfg.faults[0].at_submit_index = 2u; /* 3rd submit_task call */
    mcfg.faults[0].kind = CINED5500_MOCK_FAULT_COMPLETE_STATUS;
    mcfg.faults[0].value = (int32_t)CHEVC_ERR_BACKEND_FAILURE;
    mcfg.faults[0].aux = 0x1234u;
    chevc_backend *be = NULL;
    chevc_status st = cined5500_mock_backend_create(&mcfg, &be);
    CHECK(st == CHEVC_OK && be != NULL, "fault/recover: mock backend with fault@submit2 created");
    if (!be) { free(data); return; }

    E2ESink sink;
    memset(&sink, 0, sizeof(sink));
    sink.expect_w = 128;
    sink.expect_h = 96;
    sink.expect_depth = 8;
    chevc_cm_adapter_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.abi_version = CHEVC_CM_ADAPTER_ABI_VERSION;
    cfg.requested_backend = (uint32_t)CHEVC_CM_BACKEND_MOCK;
    cfg.flags = (uint32_t)CHEVC_CM_FLAG_MOCK_TEST_MODE;
    cfg.backend = be;
    cfg.max_inflight_tasks = 2;
    cfg.max_queued_tasks = 8;
    cfg.max_output_frames = 8;
    cfg.task_timeout_ms = 1000;
    chevc_cm_adapter *ad = NULL;
    st = chevc_cm_adapter_create(&cfg, &ad);
    CHECK(st == CHEVC_OK && ad != NULL, "fault/recover: adapter create OK");
    if (!ad) { be->ops->destroy(be->ctx); free(data); return; }
    chevc_cm_frame_sink_ops sops = { &sink, e2e_sink_cb };
    chevc_cm_adapter_set_frame_sink(ad, &sops);

    /* First pass: feed/pump/drain until the scripted backend fault surfaces. */
    size_t off = 0;
    uint64_t now = 0;
    chevc_status run_st = CHEVC_OK;
    int guard = 0;
    int finished = 0;
    while (guard < 100000) {
        if (off < size) {
            size_t consumed = 0;
            run_st = chevc_cm_adapter_feed(ad, data + off, size - off, &consumed, 0);
            if (run_st != CHEVC_OK) break;
            off += consumed;
        } else if (!finished) {
            run_st = chevc_cm_adapter_finish_input(ad);
            if (run_st != CHEVC_OK) break;
            finished = 1;
        }
        chevc_pump_result pr;
        memset(&pr, 0, sizeof(pr));
        pr.struct_size = (uint32_t)sizeof(pr);
        run_st = chevc_cm_adapter_pump(ad, now, &pr);
        if (run_st != CHEVC_OK) break;
        now += 33;
        guard++;
        if (finished && pr.drain_complete) break;
    }
    CHECK(run_st == CHEVC_ERR_BACKEND_FAILURE, "fault/recover: pump surfaced CHEVC_ERR_BACKEND_FAILURE(-8)");
    chevc_cm_backend_state state;
    chevc_cm_adapter_get_state(ad, &state);
    chevc_cm_stats stats;
    chevc_cm_adapter_get_stats(ad, &stats);
    CHECK(state.status == (uint32_t)CHEVC_CM_STATUS_ERROR &&
          state.reason == (uint32_t)CHEVC_CM_REASON_BACKEND_FAILURE &&
          state.is_hardware == 0 && state.needs_keyframe == 1,
          "fault/recover: adapter ERROR / BACKEND_FAILURE / is_hardware=0 / needs_keyframe=1");
    CHECK(stats.last_error_status == (uint32_t)CHEVC_ERR_BACKEND_FAILURE &&
          stats.frames_failed >= 1 && sink.count < 6 && sink.hw_origin_frames == 0,
          "fault/recover: error status recorded, failed>=1, partial frames (<6), no HW origin");
    CHECK(adapter_hw_decoder_active(ad) == 0, "fault/recover: hw_decoder_active false in ERROR");
    char path[256];
    chevc_cm_describe_codec_path(&state, path, sizeof(path));
    CHECK(text_has_ci(path, "error") && chevc_cm_text_is_truthful(path, &state) == 1,
          "fault/recover: ERROR codec_path truthful");

    /* Reset -> chevc_session_recover; then replay full sample from the beginning. */
    int frames_after_fault = sink.count;
    st = chevc_cm_adapter_reset(ad);
    chevc_cm_adapter_get_state(ad, &state);
    chevc_cm_adapter_get_stats(ad, &stats);
    CHECK(st == CHEVC_OK && state.status == (uint32_t)CHEVC_CM_STATUS_ACTIVE &&
          state.reason == (uint32_t)CHEVC_CM_REASON_NONE &&
          state.epoch == 1 && state.needs_keyframe == 1 &&
          state.is_hardware == 0 && stats.reset_count == 1,
          "fault/recover: reset recovered session -> ACTIVE, epoch=1 synced with Host, reset_count=1");
    now += 33;
    Sampler sampler;
    memset(&sampler, 0, sizeof(sampler));
    st = drive_pipeline(ad, be, data, size, 33, &now, &sampler);
    CHECK(st == CHEVC_OK, "fault/recover: replay after recover drained OK");
    CHECK(sink.count - frames_after_fault == 6, "fault/recover: replay produced 6 more frames");
    CHECK(sink.hw_origin_frames == 0 && sink.bad_flag_frames == 0 &&
          sampler.hw_active_ever == 0 && adapter_hw_decoder_active(ad) == 0,
          "fault/recover: replay frames all MOCK origin/placeholder, hw_decoder_active false");
    chevc_cm_adapter_get_state(ad, &state);
    chevc_cm_adapter_get_stats(ad, &stats);
    CHECK(state.active == (uint32_t)CHEVC_CM_ACTIVE_MOCK &&
          state.status == (uint32_t)CHEVC_CM_STATUS_ACTIVE &&
          state.is_simulation == 1 && state.is_hardware == 0 &&
          stats.frames_delivered == (uint64_t)(frames_after_fault + 6) &&
          stats.frames_rejected == 0 && stats.frames_stale_dropped == 0,
          "fault/recover: final state/stats consistent (all frames delivered, no stale/rejected)");
    cined5500_mock_stats ms;
    memset(&ms, 0, sizeof(ms));
    ms.struct_size = (uint32_t)sizeof(ms);
    cined5500_mock_get_stats(be->ctx, &ms);
    CHECK(ms.tasks_completed_error == 1 && ms.calls_reset >= 1 && ms.pending_tasks == 0 &&
          ms.queued_completions == 0 && ms.synthetic_frames_rendered >= 8u,
          "fault/recover: mock stats confirm 1 scripted error, reset called, queues empty");
    chevc_cm_adapter_destroy(&ad);
    memset(&ms, 0, sizeof(ms));
    ms.struct_size = (uint32_t)sizeof(ms);
    cined5500_mock_get_stats(be->ctx, &ms);
    printf("[INFO] fault close: live_surfaces=%u live_buffers=%u mapped=%u pending=%u queued=%u buf_alloc=%llu surf_alloc=%llu surf_freed=%llu\n",
           ms.live_surfaces, ms.live_buffers, ms.mapped_surfaces, ms.pending_tasks, ms.queued_completions,
           (unsigned long long)ms.buffers_allocated, (unsigned long long)ms.surfaces_allocated,
           (unsigned long long)ms.surfaces_freed);
    /* HONEST FAILURE (open issue routed to Host owner, not worked around):
     * after scripted completion failure + chevc_session_recover + replay + adapter destroy,
     * the mock still reports 1 live input buffer and 1 live surface. Root cause is in the Host
     * error/recover path: chevc_session.c session_release_inflight() ignores free_buffer/free_frame
     * returning CHEVC_ERR_STATE while the mock still holds completion refs (mock cancel_task
     * returns NOT_FOUND for an already-settled task), zeroes its own records, and never retries
     * the frees after backend reset() releases those refs. See docs/cinemonitor-adapter.md open issues. */
    CHECK(ms.live_surfaces == 0 && ms.live_buffers == 0 && ms.mapped_surfaces == 0,
          "fault/recover: close cleanup zero live surfaces/buffers (HOST-1 deferred-release fixed)");
    if (ms.live_surfaces != 0 || ms.live_buffers != 0) {
        printf("[INFO] OPEN ISSUE (Host owner): chevc_session error/recover path leaked mock resources: live_surfaces=%u live_buffers=%u\n",
               ms.live_surfaces, ms.live_buffers);
    }
    be->ops->destroy(be->ctx);
    free(data);
}

/* ------------------------------------------------------------------------- */
/* 1080p surface/buffer model (mock surfaces only; no bitstream needed)      */
/* ------------------------------------------------------------------------- */

static void test_1080p_buffer_model(void)
{
    info("--- test_1080p_buffer_model: 5x 1920x1080 (visible/cropped) 8-bit 4:2:0 placeholder surfaces ---");
    cined5500_mock_backend_config mcfg;
    cined5500_mock_config_default(&mcfg);
    chevc_backend *be = NULL;
    chevc_status st = cined5500_mock_backend_create(&mcfg, &be);
    CHECK(st == CHEVC_OK && be != NULL, "1080p buffer model: mock backend created");
    if (!be) return;
    chevc_backend_init_params ip;
    memset(&ip, 0, sizeof(ip));
    ip.struct_size = (uint32_t)sizeof(ip);
    ip.abi_version = CHEVC_BACKEND_ABI_VERSION;
    ip.allowed_origins_mask = (uint32_t)CHEVC_ORIGIN_MASK_MOCK;
    st = be->ops->init(be->ctx, &ip);
    CHECK(st == CHEVC_OK, "1080p buffer model: mock init OK");
    chevc_surface surf[5];
    memset(surf, 0, sizeof(surf));
    int ok = 1;
    for (int i = 0; i < 5; i++) {
        chevc_frame_request rq;
        memset(&rq, 0, sizeof(rq));
        rq.struct_size = (uint32_t)sizeof(rq);
        rq.width = 1920;
        rq.height = 1080; /* HOST-2: Host task/surface height = conformance-cropped visible height (SPS coded_height) */
        rq.chroma_format_idc = 1;
        rq.bit_depth_luma = 8;
        rq.bit_depth_chroma = 8;
        rq.is_reference = 1;
        rq.is_output = 1;
        rq.format = (uint32_t)CHEVC_PIXFMT_PLACEHOLDER;
        rq.flags = (uint32_t)(CHEVC_FRAME_REQUEST_FLAG_REFERENCE | CHEVC_FRAME_REQUEST_FLAG_OUTPUT);
        if (be->ops->alloc_frame(be->ctx, &rq, &surf[i]) != CHEVC_OK) ok = 0;
    }
    cined5500_mock_stats ms;
    memset(&ms, 0, sizeof(ms));
    ms.struct_size = (uint32_t)sizeof(ms);
    cined5500_mock_get_stats(be->ctx, &ms);
    uint64_t per = 1920ull * 1080ull * 3ull / 2ull; /* 3,110,400 B per frame (visible 1920x1080) */
    char m[192];
    snprintf(m, sizeof(m), "1080p surface model: per-frame=%llu B, 5 frames live=%u surfaces / %llu B (DPB pool <=22 surfaces)",
             (unsigned long long)per, ms.live_surfaces, (unsigned long long)ms.live_surface_bytes);
    info(m);
    CHECK(ok && ms.live_surfaces == 5u && ms.live_surface_bytes == 5ull * per,
          "1080p buffer model: 5x 1920x1080 4:2:0 surfaces = 15,552,000 B (3,110,400 B/frame)");
    for (int i = 0; i < 5; i++) {
        if (surf[i].surface_id != 0) (void)be->ops->free_frame(be->ctx, &surf[i]);
    }
    memset(&ms, 0, sizeof(ms));
    ms.struct_size = (uint32_t)sizeof(ms);
    cined5500_mock_get_stats(be->ctx, &ms);
    CHECK(ms.live_surfaces == 0u && ms.live_surface_bytes == 0u,
          "1080p buffer model: all surfaces freed, live bytes back to 0");
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* main                                                                      */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <p2_root>\n", argv[0]);
        return 2;
    }
    const char *p2 = argv[1];
    char sample_main[1024], sample_main10[1024], sample_vt30[1024], sample_vt60[1024];
    snprintf(sample_main, sizeof(sample_main), "%s/samples/sample_main_128x96_6f.h265", p2);
    snprintf(sample_main10, sizeof(sample_main10), "%s/samples/sample_main10_160x120_6f.h265", p2);
    snprintf(sample_vt30, sizeof(sample_vt30), "%s/samples/vt_hevc_1080p30_30f.h265", p2);
    snprintf(sample_vt60, sizeof(sample_vt60), "%s/samples/vt_hevc_1080p60_60f.h265", p2);

    printf("=== CineMonitor P2 end-to-end host + mock + adapter tests ===\n");
    printf("P2 root: %s\n", p2);
    printf("Scope: mock backend is SIMULATED (synthetic placeholders); real HW is unavailable this round.\n");

    test_hw_unavailable_probe();
    test_sw_fallback_callback_and_stats((uint32_t)CHEVC_CM_BACKEND_D5500_HW);
    test_sw_fallback_callback_and_stats((uint32_t)CHEVC_CM_BACKEND_AUTO);

    /* Real 128x96 Annex-B sample via mock (SYNC completion). */
    Sampler s1;
    E2ESink sink1;
    memset(&s1, 0, sizeof(s1));
    memset(&sink1, 0, sizeof(sink1));
    MockRunSpec spec_main = { 0, 0, 6, 128, 96, 8, 33, 0 };
    run_mock_sample("sample_main_128x96_6f (mock SYNC)", sample_main, &spec_main, &s1, &sink1);

    /* Real 128x96 Main10 sample via mock (SYNC completion): 10-bit metadata carried through. */
    Sampler s10;
    E2ESink sink10;
    memset(&s10, 0, sizeof(s10));
    memset(&sink10, 0, sizeof(sink10));
    MockRunSpec spec_main10 = { 0, 0, 6, 160, 120, 10, 33, 0 };
    run_mock_sample("sample_main10_160x120_6f (mock SYNC)", sample_main10, &spec_main10, &s10, &sink10);

    /* Cadence model (TICK completion, logical 33 ms steps) over the real 128x96 stream.
     * This is the fallback cadence test when the VT 1080p30/60 streams are absent. */
    Sampler stick;
    E2ESink sinktick;
    memset(&stick, 0, sizeof(stick));
    memset(&sinktick, 0, sizeof(sinktick));
    MockRunSpec spec_main_tick = { 1, 1, 6, 128, 96, 8, 33, 300 };
    run_mock_sample("sample_main_128x96_6f (mock TICK cadence model)", sample_main, &spec_main_tick, &stick, &sinktick);

    /* 1080p surface/buffer model runs regardless of whether the VT 1080p streams exist. */
    test_1080p_buffer_model();

    /* 1080p30/60 normal streams (generated by host VideoToolbox) via TICK-mode mock pipeline. */
    if (file_exists(sample_vt30)) {
        /* file exists; run TICK cadence/buffer model over the real 1080p30 stream */
        Sampler s30;
        E2ESink sink30;
        memset(&s30, 0, sizeof(s30));
        memset(&sink30, 0, sizeof(sink30));
        MockRunSpec spec30 = { 1, 1, 30, 1920, 1080, 8, 33, 300 }; /* HOST-2: visible 1920x1080 */
        run_mock_sample("vt_hevc_1080p30_30f (mock TICK, 33ms cadence)", sample_vt30, &spec30, &s30, &sink30);
        char m[192];
        snprintf(m, sizeof(m), "1080p30 buffer/cadence model: max_inflight=%u max_queue=%u max_held=%u max_dpb=%u max_pool=%u mock_peak_surfaces=%u peak_surface_bytes=%llu",
                 s30.max_in_flight, s30.max_queue_depth, s30.max_frames_held, s30.max_dpb_in_use,
                 s30.max_pool_used, s30.mock_peak_live_surfaces, (unsigned long long)s30.mock_peak_live_surface_bytes);
        info(m);
    } else {
        printf("[NOT RUN] vt_hevc_1080p30_30f.h265 not present; 1080p30 pipeline compatibility test skipped\n");
        g_skips++;
    }
    if (file_exists(sample_vt60)) {
        Sampler s60;
        E2ESink sink60;
        memset(&s60, 0, sizeof(s60));
        memset(&sink60, 0, sizeof(sink60));
        MockRunSpec spec60 = { 1, 1, 60, 1920, 1080, 8, 16, 300 }; /* HOST-2: visible 1920x1080 */
        run_mock_sample("vt_hevc_1080p60_60f (mock TICK, 16ms cadence)", sample_vt60, &spec60, &s60, &sink60);
        char m[192];
        snprintf(m, sizeof(m), "1080p60 buffer/cadence model: max_inflight=%u max_queue=%u max_held=%u max_dpb=%u max_pool=%u mock_peak_surfaces=%u peak_surface_bytes=%llu",
                 s60.max_in_flight, s60.max_queue_depth, s60.max_frames_held, s60.max_dpb_in_use,
                 s60.max_pool_used, s60.mock_peak_live_surfaces, (unsigned long long)s60.mock_peak_live_surface_bytes);
        info(m);
    } else {
        printf("[NOT RUN] vt_hevc_1080p60_60f.h265 not present; 1080p60 pipeline compatibility test skipped\n");
        g_skips++;
    }

    test_mock_fault_recover(sample_main);

    printf("=== E2E SUMMARY: %d checks, %d failures, %d skipped (NOT RUN) -> %s ===\n",
           g_checks, g_fails, g_skips, g_fails == 0 ? "PASS" : "FAIL");
    return g_fails == 0 ? 0 : 1;
}
