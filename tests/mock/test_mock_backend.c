/* SPDX-License-Identifier: MIT */
/*
 * test_mock_backend.c -- tests for the EXPLICITLY SIMULATED cinehevc backend
 * (include/cined5500/cine_mock_backend.h, src/mock/cine_mock_backend.c).
 *
 * Covers: capabilities / disabled hardware claims, load_firmware metadata
 * validation, alloc/free/double-free guards, submit/complete/timeout/cancel,
 * reset + stale completion discard, resolution changes, 1000-task loop,
 * ownership checks, trace consistency, deterministic synthetic checksums.
 *
 * Offline only: no device, no network, no audio, no firmware, no real decode.
 * This file uses only the Host headers for types/constants; it does not link
 * any Host implementation.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../include/cined5500/cine_mock_backend.h"

static int g_checks;
static int g_failures;

#define CHECK(cond)                                                               \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) {                                                            \
            g_failures++;                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
        }                                                                         \
    } while (0)

#define CHECK_U32(actual, expected)                                               \
    do {                                                                          \
        uint32_t a_ = (uint32_t)(actual);                                         \
        uint32_t e_ = (uint32_t)(expected);                                       \
        g_checks++;                                                               \
        if (a_ != e_) {                                                           \
            g_failures++;                                                         \
            fprintf(stderr, "FAIL %s:%d: %s = 0x%08x expected 0x%08x\n",          \
                    __FILE__, __LINE__, #actual, a_, e_);                         \
        }                                                                         \
    } while (0)

#define CHECK_U64(actual, expected)                                               \
    do {                                                                          \
        uint64_t a_ = (uint64_t)(actual);                                         \
        uint64_t e_ = (uint64_t)(expected);                                       \
        g_checks++;                                                               \
        if (a_ != e_) {                                                           \
            g_failures++;                                                         \
            fprintf(stderr, "FAIL %s:%d: %s = 0x%llx expected 0x%llx\n",          \
                    __FILE__, __LINE__, #actual,                                  \
                    (unsigned long long)a_, (unsigned long long)e_);              \
        }                                                                         \
    } while (0)

#define CHECK_I32(actual, expected)                                               \
    do {                                                                          \
        int32_t a_ = (int32_t)(actual);                                           \
        int32_t e_ = (int32_t)(expected);                                         \
        g_checks++;                                                               \
        if (a_ != e_) {                                                           \
            g_failures++;                                                         \
            fprintf(stderr, "FAIL %s:%d: %s = %d expected %d\n",                  \
                    __FILE__, __LINE__, #actual, (int)a_, (int)e_);               \
        }                                                                         \
    } while (0)

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static chevc_backend_init_params make_init_params(uint32_t mask, chevc_trace_hook_fn hook,
                                                  void *user)
{
    chevc_backend_init_params ip;
    memset(&ip, 0, sizeof(ip));
    ip.struct_size = (uint32_t)sizeof(ip);
    ip.abi_version = (uint32_t)CHEVC_BACKEND_ABI_VERSION;
    ip.allowed_origins_mask = mask;
    ip.trace_hook = hook;
    ip.trace_user = user;
    return ip;
}

static chevc_status init_backend(chevc_backend *be, uint32_t mask, chevc_trace_hook_fn hook,
                                 void *user)
{
    chevc_backend_init_params ip = make_init_params(mask, hook, user);
    return be->ops->init(be->ctx, &ip);
}

static chevc_status alloc_buf_kind(chevc_backend *be, uint32_t kind, uint64_t size, uint32_t alignment,
                                   uint32_t flags, chevc_buffer *out)
{
    chevc_buffer_request r;
    memset(&r, 0, sizeof(r));
    r.struct_size = (uint32_t)sizeof(r);
    r.kind = kind;
    r.flags = flags;
    r.alignment = alignment;
    r.size = size;
    r.label = "test";
    return be->ops->alloc_buffer(be->ctx, &r, out);
}

static chevc_status alloc_input_buf(chevc_backend *be, uint64_t size, uint32_t alignment,
                                    chevc_buffer *out)
{
    return alloc_buf_kind(be, CHEVC_BUFFER_KIND_INPUT_BITSTREAM, size, alignment,
                          CHEVC_BUF_FLAG_HOST_WRITABLE | CHEVC_BUF_FLAG_HOST_READABLE |
                              CHEVC_BUF_FLAG_DEVICE_VISIBLE,
                          out);
}

static chevc_status alloc_surface(chevc_backend *be, uint32_t w, uint32_t h, uint32_t chroma,
                                  uint8_t bdl, uint8_t bdc, uint8_t is_ref, uint8_t is_out,
                                  chevc_surface *out)
{
    chevc_frame_request r;
    memset(&r, 0, sizeof(r));
    r.struct_size = (uint32_t)sizeof(r);
    r.width = w;
    r.height = h;
    r.chroma_format_idc = chroma;
    r.bit_depth_luma = bdl;
    r.bit_depth_chroma = bdc;
    r.is_reference = is_ref;
    r.is_output = is_out;
    r.format = (uint32_t)CHEVC_PIXFMT_PLACEHOLDER;
    r.flags = (is_ref ? CHEVC_FRAME_REQUEST_FLAG_REFERENCE : 0u) |
              (is_out ? CHEVC_FRAME_REQUEST_FLAG_OUTPUT : 0u);
    return be->ops->alloc_frame(be->ctx, &r, out);
}

static void make_task(chevc_task_desc *t, uint32_t task_id, uint32_t fence, const chevc_buffer *in,
                      const chevc_surface *out, uint32_t w, uint32_t h, uint8_t chroma,
                      uint8_t bdl, uint8_t bdc, uint64_t seq, int32_t poc, uint64_t user_tag)
{
    memset(t, 0, sizeof(*t));
    t->struct_size = (uint32_t)sizeof(*t);
    t->task_id = task_id;
    t->fence_id = fence;
    t->flags = CHEVC_TASK_FLAG_SYNTHETIC_INPUT;
    t->au_index = (uint32_t)seq;
    t->slice_count = 1u;
    t->slice_type = 2u;
    t->nal_unit_type = 19u;
    t->is_idr = 1u;
    t->is_irap = 1u;
    t->is_reference = 1u;
    t->output_flag = 1u;
    t->width = w;
    t->height = h;
    t->bit_depth_luma = bdl;
    t->bit_depth_chroma = bdc;
    t->chroma_format_idc = chroma;
    t->sequence = seq;
    t->poc = poc;
    t->user_tag = user_tag;
    t->input = in;
    t->input_format = (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B;
    if (in == NULL) {
        t->input_size = 16u;
    } else {
        t->input_size = (in->size >= 16u) ? 16u : (uint32_t)in->size;
    }
    t->output_surface = out;
    t->ref_count = 0u;
    /* hints.struct_size == 0 => absent */
}

static void fill_input(chevc_buffer *b, uint8_t seed)
{
    uint32_t i;
    for (i = 0u; i < 16u && i < b->host_ptr_size; i++) {
        b->host_ptr[i] = (uint8_t)(seed + i);
    }
}

/* Documented synthetic seed formula (must match src/mock/cine_mock_backend.c). */
static uint32_t expected_seed(uint32_t task_id, uint64_t seq, int32_t poc, uint32_t w, uint32_t h)
{
    uint32_t s = (uint32_t)(seq & UINT64_C(0xFFFFFFFF)) ^ (uint32_t)(seq >> 32);
    s ^= task_id * UINT32_C(0x9E3779B1);
    s ^= (uint32_t)poc * UINT32_C(0x85EBCA77);
    s ^= w * 257u;
    s ^= h * 65537u;
    return s;
}

static uint8_t pattern_byte(uint32_t seed, uint32_t plane, uint32_t x, uint32_t y)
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

/* Independent recomputation of the documented FNV-1a 64 checksum from a map. */
static uint64_t recompute_checksum(const chevc_surface_map *m, uint32_t w, uint32_t h,
                                   uint32_t chroma, uint8_t bdl, uint8_t bdc)
{
    uint64_t hsh = UINT64_C(0xCBF29CE484222325);
    uint32_t plane;
    uint32_t row;
    uint32_t col;
    hsh ^= ((uint64_t)w << 32) | (uint64_t)h;
    hsh ^= ((uint64_t)chroma << 16) | ((uint64_t)bdl << 8) | (uint64_t)bdc;
    hsh *= UINT64_C(0x100000001B3);
    for (plane = 0u; plane < 3u; plane++) {
        uint32_t rows = (plane == 0u || chroma == 3u) ? h : (h + 1u) / 2u;
        uint32_t stride = m->stride[plane];
        for (row = 0u; row < rows; row++) {
            const uint8_t *rowp = m->plane[plane] + (size_t)row * stride;
            for (col = 0u; col < stride; col++) {
                hsh ^= (uint64_t)rowp[col];
                hsh *= UINT64_C(0x100000001B3);
            }
        }
    }
    return hsh;
}

/* Trace collector (records copied event fields; callback never re-enters). */
#define TRACE_MAX 256u
typedef struct trace_rec {
    uint32_t struct_size;
    uint32_t kind;
    uint32_t cmd_code;
    uint32_t task_id;
    uint32_t fence_id;
    int32_t status;
    uint32_t evidence;
    uint64_t sequence;
    uint64_t timestamp_ms;
    int64_t value0;
    int64_t value1;
    uint32_t detail_size;
    uint8_t detail[32];
} trace_rec;

typedef struct trace_collector {
    trace_rec ev[TRACE_MAX];
    uint32_t count;
    uint32_t bad;
} trace_collector;

static void trace_cb(void *user, const chevc_trace_event *e)
{
    trace_collector *tc = (trace_collector *)user;
    trace_rec *r;
    if (tc->count >= TRACE_MAX) {
        tc->bad++;
        return;
    }
    r = &tc->ev[tc->count];
    memset(r, 0, sizeof(*r));
    r->struct_size = e->struct_size;
    r->kind = e->kind;
    r->cmd_code = e->cmd_code;
    r->task_id = e->task_id;
    r->fence_id = e->fence_id;
    r->status = e->status;
    r->evidence = e->evidence;
    r->sequence = e->sequence;
    r->timestamp_ms = e->timestamp_ms;
    r->value0 = e->value0;
    r->value1 = e->value1;
    r->detail_size = e->detail_size;
    if (e->detail_size > 0u && e->detail != NULL && e->detail_size <= 32u) {
        memcpy(r->detail, e->detail, e->detail_size);
    } else if (e->detail_size > 32u) {
        tc->bad++;
    }
    if (e->struct_size != (uint32_t)sizeof(chevc_trace_event)) {
        tc->bad++;
    }
    tc->count++;
}

static const trace_rec *trace_find(const trace_collector *tc, uint32_t cmd_code, uint32_t start)
{
    uint32_t i;
    for (i = start; i < tc->count; i++) {
        if (tc->ev[i].cmd_code == cmd_code) {
            return &tc->ev[i];
        }
    }
    return NULL;
}

static uint32_t trace_index(const trace_collector *tc, uint32_t cmd_code, uint32_t start)
{
    uint32_t i;
    for (i = start; i < tc->count; i++) {
        if (tc->ev[i].cmd_code == cmd_code) {
            return i;
        }
    }
    return 0xFFFFFFFFu;
}

static uint32_t trace_count_cmd(const trace_collector *tc, uint32_t cmd_code)
{
    uint32_t i;
    uint32_t n = 0u;
    for (i = 0u; i < tc->count; i++) {
        if (tc->ev[i].cmd_code == cmd_code) {
            n++;
        }
    }
    return n;
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ------------------------------------------------------------------------- */
/* 1. Capabilities and disabled hardware claims                              */
/* ------------------------------------------------------------------------- */

static void test_caps_and_disabled_hw(void)
{
    chevc_backend *be = NULL;
    chevc_backend_caps caps;
    cined5500_mock_stats st;
    const chevc_backend_ops *ops;
    const char *stmt;

    stmt = cined5500_mock_boundary_statement();
    CHECK(stmt != NULL);
    CHECK(strstr(stmt, "SIMULATED") != NULL);
    CHECK(strstr(stmt, "NOT DEVA firmware") != NULL);
    CHECK(strstr(stmt, "NOT Apple D5500 hardware") != NULL);
    CHECK(strstr(stmt, "no pixel decode") != NULL);
    CHECK(strstr(CINED5500_MOCK_DISCLAIMER, "NOT DEVA firmware") != NULL);

    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    CHECK(be != NULL);
    if (be == NULL) {
        return;
    }
    ops = be->ops;
    CHECK(ops != NULL);
    CHECK_U32(be->struct_size, sizeof(be->struct_size) + sizeof(be->abi_version) +
                                   sizeof(be->ctx) + sizeof(be->ops));
    CHECK_U32(be->abi_version, CHEVC_BACKEND_ABI_VERSION);
    CHECK(ops->struct_size == (uint32_t)sizeof(chevc_backend_ops));
    CHECK_U32(ops->abi_version, CHEVC_BACKEND_ABI_VERSION);
    CHECK(ops->name != NULL && strcmp(ops->name, "mock") == 0);
    CHECK(ops->get_capabilities != NULL && ops->init != NULL && ops->load_firmware != NULL);
    CHECK(ops->alloc_buffer != NULL && ops->free_buffer != NULL);
    CHECK(ops->alloc_frame != NULL && ops->free_frame != NULL);
    CHECK(ops->map_surface != NULL && ops->unmap_surface != NULL);
    CHECK(ops->submit_task != NULL && ops->poll_completion != NULL && ops->wait_completion != NULL);
    CHECK(ops->cancel_task != NULL && ops->reset != NULL && ops->set_trace_hook != NULL);
    CHECK(ops->destroy != NULL);

    /* get_capabilities must work BEFORE init(). */
    memset(&caps, 0xCC, sizeof(caps));
    CHECK(ops->get_capabilities(be->ctx, &caps) == CHEVC_OK);
    CHECK_U32(caps.struct_size, sizeof(chevc_backend_caps));
    CHECK_U32(caps.abi_version, CHEVC_BACKEND_ABI_VERSION);
    CHECK((caps.cap_flags & CHEVC_CAP_MOCK) != 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_ASYNC_COMPLETION) != 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_CANCEL) != 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_RESET) != 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_TRACE) != 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_SURFACE_MAP) != 0u);
    /* Disabled hardware / firmware claims: */
    CHECK((caps.cap_flags & CHEVC_CAP_HW_DECODE) == 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_HW_VERIFIED) == 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_FIRMWARE_LOAD) == 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_DMA_BUFFER) == 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_HW_OPTIONAL) == 0u);
    CHECK((caps.cap_flags & CHEVC_CAP_SOFTWARE_REFERENCE) == 0u);
    CHECK_U32(caps.frame_origin, CHEVC_FRAME_ORIGIN_MOCK);
    CHECK_U32(caps.requires_firmware, 0u);
    CHECK_U64(caps.device_id, 0u);
    CHECK(strcmp(caps.name, "mock") == 0);
    CHECK(strstr(caps.detail, "SIMULATED") != NULL);
    CHECK(strstr(caps.detail, "not D5500 hardware/firmware") != NULL);
    CHECK_U32(caps.max_pending_tasks, CINED5500_MOCK_DEFAULT_PENDING_TASKS);
    CHECK_U32(caps.max_surfaces, CINED5500_MOCK_DEFAULT_SURFACES);
    CHECK_U32(caps.max_frame_width, CINED5500_MOCK_DEFAULT_FRAME_DIM);
    CHECK_U32(caps.max_frame_height, CINED5500_MOCK_DEFAULT_FRAME_DIM);
    CHECK_U32(caps.max_dpb_pictures, CHEVC_MAX_DPB_PICTURES);
    CHECK_U32(caps.max_bit_depth_luma, 10u);
    CHECK_U32(caps.max_bit_depth_chroma, 10u);
    CHECK(ops->get_capabilities(be->ctx, NULL) == CHEVC_ERR_INVALID_ARGUMENT);

    /* Uninitialized instance: state-changing ops fail closed with STATE. */
    {
        chevc_buffer b;
        chevc_surface s;
        chevc_buffer_request br;
        chevc_frame_request fr;
        chevc_task_desc td;
        chevc_completion comp;
        chevc_firmware_info fi;
        chevc_firmware_request fq;
        chevc_surface_map sm;
        memset(&br, 0, sizeof(br));
        br.struct_size = sizeof(br);
        br.kind = CHEVC_BUFFER_KIND_INPUT_BITSTREAM;
        br.size = 16u;
        memset(&fr, 0, sizeof(fr));
        fr.struct_size = sizeof(fr);
        fr.width = 16u;
        fr.height = 16u;
        fr.chroma_format_idc = 1u;
        fr.bit_depth_luma = 8u;
        fr.bit_depth_chroma = 8u;
        memset(&td, 0, sizeof(td));
        td.struct_size = sizeof(td);
        td.task_id = 1u;
        memset(&fq, 0, sizeof(fq));
        fq.struct_size = sizeof(fq);
        fq.flags = CHEVC_FW_FLAG_REQUIRE_SIZE;
        fq.path = "/nonexistent";
        memset(&sm, 0, sizeof(sm));
        CHECK(ops->alloc_buffer(be->ctx, &br, &b) == CHEVC_ERR_STATE);
        CHECK(ops->free_buffer(be->ctx, &b) == CHEVC_ERR_STATE);
        CHECK(ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_STATE);
        CHECK(ops->free_frame(be->ctx, &s) == CHEVC_ERR_STATE);
        CHECK(ops->map_surface(be->ctx, &s, &sm) == CHEVC_ERR_STATE);
        CHECK(ops->submit_task(be->ctx, &td) == CHEVC_ERR_STATE);
        CHECK(ops->poll_completion(be->ctx, &comp) == CHEVC_ERR_STATE);
        CHECK(ops->wait_completion(be->ctx, 1u, &comp) == CHEVC_ERR_STATE);
        CHECK(ops->cancel_task(be->ctx, 1u) == CHEVC_ERR_STATE);
        CHECK(ops->reset(be->ctx, 0u) == CHEVC_ERR_STATE);
        CHECK(ops->load_firmware(be->ctx, &fq, &fi) == CHEVC_ERR_STATE);
        CHECK(cined5500_mock_advance_ticks(be->ctx, 1u, NULL) == CHEVC_ERR_STATE);
        CHECK(ops->set_trace_hook(be->ctx, NULL, NULL) == CHEVC_OK);
    }
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.initialized, 0u);
    CHECK_U32(st.live_buffers, 0u);
    CHECK(cined5500_mock_get_stats(NULL, &st) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_mock_get_stats(be->ctx, NULL) == CHEVC_ERR_INVALID_ARGUMENT);

    ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* 2. Config validation / init rules                                         */
/* ------------------------------------------------------------------------- */

static void test_config_and_init_rules(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_backend_caps caps;
    cined5500_mock_stats st;

    cined5500_mock_config_default(NULL); /* must not crash */
    cined5500_mock_config_default(&cfg);
    CHECK_U32(cfg.struct_size, sizeof(cfg));
    CHECK_U32(cfg.completion_mode, CINED5500_MOCK_COMPLETION_SYNC);
    CHECK_U32(cfg.tick_delay, 1u);
    CHECK_U32(cfg.max_pending_tasks, 8u);
    CHECK_U32(cfg.max_buffers, 64u);
    CHECK_U32(cfg.max_surfaces, 22u);
    CHECK_U32(cfg.max_frame_dimension, 4096u);
    CHECK_U32(cfg.default_word_form, CINED5500_WORDS_7);
    CHECK_U32(cfg.firmware_policy, CINED5500_MOCK_FW_POLICY_HW_UNAVAILABLE);

    CHECK(cined5500_mock_backend_create(&cfg, NULL) == CHEVC_ERR_INVALID_ARGUMENT);

    cfg.struct_size = 0u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(be == NULL);
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = 2u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.max_pending_tasks = CINED5500_MOCK_HARD_MAX_PENDING_TASKS + 1u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.max_buffers = CINED5500_MOCK_HARD_MAX_BUFFERS + 1u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.max_surfaces = CINED5500_MOCK_HARD_MAX_SURFACES + 1u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.max_frame_dimension = CINED5500_MOCK_HARD_MAX_FRAME_DIM + 1u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.default_word_form = 5u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.flags = 0x80000000u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.reserved0[1] = 1u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.firmware_policy = 2u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.fault_count = CINED5500_MOCK_HARD_MAX_FAULTS + 1u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cined5500_mock_config_default(&cfg);
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_COMPLETE_STATUS;
    cfg.faults[0].value = 0; /* must be < 0 */
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_SUBMIT_ERROR;
    cfg.faults[0].value = 0;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_DELAY_TICKS;
    cfg.faults[0].value = 2; /* sync mode rejects DELAY_TICKS */
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.faults[0].value = -2; /* other negative delays rejected */
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cfg.faults[0].value = -1; /* stall sentinel allowed */
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be != NULL) {
        be->ops->destroy(be->ctx);
        be = NULL;
    }
    cined5500_mock_config_default(&cfg);
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_BAD_ORIGIN;
    cfg.faults[0].value = (int32_t)CHEVC_FRAME_ORIGIN_D5500_HARDWARE; /* forbidden injection */
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cfg.faults[0].value = (int32_t)CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_ERR_INVALID_ARGUMENT);
    cfg.faults[0].value = 0;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be != NULL) {
        be->ops->destroy(be->ctx);
        be = NULL;
    }

    /* init rules */
    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    {
        chevc_backend_init_params ip = make_init_params(CHEVC_ORIGIN_MASK_D5500_HARDWARE, NULL, NULL);
        CHECK(be->ops->init(be->ctx, &ip) == CHEVC_ERR_HW_UNAVAILABLE);
        CHECK(be->ops->init(be->ctx, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
        ip = make_init_params(0u, NULL, NULL);
        ip.abi_version = 99u;
        CHECK(be->ops->init(be->ctx, &ip) == CHEVC_ERR_INVALID_ARGUMENT);
        ip = make_init_params(0u, NULL, NULL);
        ip.struct_size = 0u;
        CHECK(be->ops->init(be->ctx, &ip) == CHEVC_ERR_INVALID_ARGUMENT);
        ip = make_init_params(0u, NULL, NULL);
        ip.flags = 1u;
        CHECK(be->ops->init(be->ctx, &ip) == CHEVC_ERR_INVALID_ARGUMENT);
        ip = make_init_params(0u, NULL, NULL);
        ip.reserved = 1u;
        CHECK(be->ops->init(be->ctx, &ip) == CHEVC_ERR_INVALID_ARGUMENT);
        ip = make_init_params(CHEVC_ORIGIN_MASK_NON_HARDWARE, NULL, NULL);
        CHECK(be->ops->init(be->ctx, &ip) == CHEVC_OK);
        CHECK(be->ops->init(be->ctx, &ip) == CHEVC_OK); /* idempotent */
    }
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.initialized, 1u);
    CHECK_U32(st.calls_init, 7u);
    CHECK(be->ops->get_capabilities(be->ctx, &caps) == CHEVC_OK);
    CHECK_U32(caps.frame_origin, CHEVC_FRAME_ORIGIN_MOCK);
    be->ops->destroy(be->ctx);

    /* init max_pending_tasks hint shrinks effective capacity; tick_delay 0 -> 1 */
    cined5500_mock_config_default(&cfg);
    cfg.max_pending_tasks = 4u;
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 0u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be != NULL) {
        chevc_backend_init_params ip = make_init_params(CHEVC_ORIGIN_MASK_MOCK, NULL, NULL);
        chevc_buffer b;
        chevc_surface s;
        chevc_task_desc t;
        chevc_completion c;
        chevc_backend_caps c2;
        ip.max_pending_tasks = 2u;
        CHECK(be->ops->init(be->ctx, &ip) == CHEVC_OK);
        CHECK(be->ops->get_capabilities(be->ctx, &c2) == CHEVC_OK);
        CHECK_U32(c2.max_pending_tasks, 2u);
        CHECK(alloc_input_buf(be, 32u, 64u, &b) == CHEVC_OK);
        CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s) == CHEVC_OK);
        make_task(&t, 1u, 1u, &b, &s, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
        /* tick_delay 0 normalized to 1 -> first poll completes */
        CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
        CHECK_U32(c.task_id, 1u);
        CHECK(be->ops->free_frame(be->ctx, &s) == CHEVC_OK);
        CHECK(be->ops->free_buffer(be->ctx, &b) == CHEVC_OK);
        be->ops->destroy(be->ctx);
    }
}

/* ------------------------------------------------------------------------- */
/* 3. load_firmware metadata validation (no firmware copied/read/executed)   */
/* ------------------------------------------------------------------------- */

static void build_fw_request(chevc_firmware_request *req, const cined5500_mock_backend_config *cfg,
                             uint32_t flags, const char *path)
{
    memset(req, 0, sizeof(*req));
    req->struct_size = (uint32_t)sizeof(*req);
    req->flags = flags;
    req->path = path;
    req->expected_size_bytes = cfg->fw_declared_size_bytes;
    memcpy(req->expected_sha256, cfg->fw_declared_sha256, 32u);
    req->expected_fw_id = cfg->fw_declared_fw_id;
    req->expected_min_mtx_mem = cfg->fw_declared_min_mtx_mem;
}

static void test_load_firmware(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_firmware_request req;
    chevc_firmware_info info;
    cined5500_mock_stats st;
    uint32_t i;
    const char *never_path = "/nonexistent/cine_hevc_p2/mock_never_opened_metadata.bin";
    const uint32_t all_flags = CHEVC_FW_FLAG_REQUIRE_SIZE | CHEVC_FW_FLAG_VERIFY_SHA256 |
                               CHEVC_FW_FLAG_REQUIRE_FW_ID | CHEVC_FW_FLAG_REQUIRE_MIN_MTX;

    /* Default policy: contract baseline -> HW_UNAVAILABLE, never loaded. */
    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    cined5500_mock_config_default(&cfg);
    build_fw_request(&req, &cfg, CHEVC_FW_FLAG_REQUIRE_SIZE, never_path);
    req.expected_size_bytes = 0x1234u;
    memset(&info, 0xCC, sizeof(info));
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_HW_UNAVAILABLE);
    CHECK_U32(info.struct_size, sizeof(info));
    CHECK_U32(info.loaded, 0u);
    CHECK_U32(info.simulated, 1u);
    CHECK_U32(info.verified, 0u);
    /* argument validation */
    CHECK(be->ops->load_firmware(be->ctx, NULL, &info) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(be->ops->load_firmware(be->ctx, &req, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    req.struct_size = 0u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_INVALID_ARGUMENT);
    req.struct_size = (uint32_t)sizeof(req);
    req.path = NULL;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_INVALID_ARGUMENT);
    req.path = "";
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_INVALID_ARGUMENT);
    req.path = never_path;
    req.flags = 0x80000000u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_INVALID_ARGUMENT);
    req.flags = 0u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.calls_load_firmware, 8u);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* METADATA_ONLY policy: validates caller expectations against synthetic
     * mock-declared metadata; path is never opened; loaded stays 0. */
    cined5500_mock_config_default(&cfg);
    cfg.firmware_policy = CINED5500_MOCK_FW_POLICY_METADATA_ONLY;
    cfg.fw_declared_size_bytes = 0x1234u;
    cfg.fw_declared_fw_id = 0xA1B2C3D4u;
    cfg.fw_declared_min_mtx_mem = 0x5678u;
    cfg.fw_declared_flags = 0x04000000u;
    for (i = 0u; i < 32u; i++) {
        cfg.fw_declared_sha256[i] = (uint8_t)(i * 7u + 3u);
    }
    memcpy(cfg.fw_declared_version, "MOCK-FW-METADATA-ONLY", 22u);

    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);

    build_fw_request(&req, &cfg, all_flags, never_path);
    memset(&info, 0xCC, sizeof(info));
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_OK);
    CHECK_U32(info.struct_size, sizeof(info));
    CHECK_U32(info.loaded, 0u);    /* never claims the image was loaded */
    CHECK_U32(info.simulated, 1u); /* explicit metadata-only simulation */
    CHECK_U32(info.verified, CHEVC_FW_VERIFY_SIZE | CHEVC_FW_VERIFY_SHA256 |
                                 CHEVC_FW_VERIFY_FW_ID | CHEVC_FW_VERIFY_MIN_MTX_MEM);
    CHECK_U32(info.fw_id, 0xA1B2C3D4u);
    CHECK_U32(info.min_mtx_mem, 0x5678u);
    CHECK_U32(info.descriptor_flags, 0x04000000u);
    CHECK_U64(info.size_bytes, 0x1234u);
    CHECK_U32(info.sha256_valid, 1u);
    CHECK(memcmp(info.sha256, cfg.fw_declared_sha256, 32u) == 0);
    CHECK(strcmp(info.version, "MOCK-FW-METADATA-ONLY") == 0);

    /* single-check successes */
    build_fw_request(&req, &cfg, CHEVC_FW_FLAG_REQUIRE_SIZE, never_path);
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_OK);
    CHECK_U32(info.verified, CHEVC_FW_VERIFY_SIZE);
    CHECK_U32(info.sha256_valid, 0u);
    CHECK_U32(info.loaded, 0u);
    build_fw_request(&req, &cfg, CHEVC_FW_FLAG_VERIFY_SHA256, never_path);
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_OK);
    CHECK_U32(info.verified, CHEVC_FW_VERIFY_SHA256);
    CHECK_U32(info.sha256_valid, 1u);
    build_fw_request(&req, &cfg, CHEVC_FW_FLAG_REQUIRE_FW_ID, never_path);
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_OK);
    CHECK_U32(info.verified, CHEVC_FW_VERIFY_FW_ID);
    build_fw_request(&req, &cfg, CHEVC_FW_FLAG_REQUIRE_MIN_MTX, never_path);
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_OK);
    CHECK_U32(info.verified, CHEVC_FW_VERIFY_MIN_MTX_MEM);

    /* mismatches -> CHEVC_ERR_FIRMWARE, loaded stays 0 */
    build_fw_request(&req, &cfg, all_flags, never_path);
    req.expected_size_bytes = 0x1235u;
    memset(&info, 0xCC, sizeof(info));
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_FIRMWARE);
    CHECK_U32(info.loaded, 0u);
    CHECK_U32(info.simulated, 1u);
    CHECK_U32(info.verified, 0u);

    build_fw_request(&req, &cfg, all_flags, never_path);
    req.expected_sha256[5] ^= 0x01u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_FIRMWARE);
    CHECK_U32(info.loaded, 0u);

    build_fw_request(&req, &cfg, all_flags, never_path);
    req.expected_fw_id = 0x11111111u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_FIRMWARE);
    CHECK_U32(info.loaded, 0u);

    build_fw_request(&req, &cfg, all_flags, never_path);
    req.expected_min_mtx_mem = 0x9999u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_FIRMWARE);
    CHECK_U32(info.loaded, 0u);

    /* zero expectation with REQUIRE_* set fails verification */
    build_fw_request(&req, &cfg, CHEVC_FW_FLAG_REQUIRE_SIZE, never_path);
    req.expected_size_bytes = 0u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_FIRMWARE);
    build_fw_request(&req, &cfg, CHEVC_FW_FLAG_REQUIRE_FW_ID, never_path);
    req.expected_fw_id = 0u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_FIRMWARE);
    build_fw_request(&req, &cfg, CHEVC_FW_FLAG_REQUIRE_MIN_MTX, never_path);
    req.expected_min_mtx_mem = 0u;
    CHECK(be->ops->load_firmware(be->ctx, &req, &info) == CHEVC_ERR_FIRMWARE);

    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.initialized, 1u);
    CHECK(st.calls_load_firmware >= 12u);
    /* no firmware bytes live in the backend: nothing was allocated/loaded */
    CHECK_U32(st.live_buffers, 0u);
    CHECK_U32(st.live_surfaces, 0u);
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* 4. Buffers: alloc/free, alignment, double-free guard, limits              */
/* ------------------------------------------------------------------------- */

static void test_buffers_alloc_free(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_buffer b1, b2, b3, copy;
    chevc_buffer_request r;
    cined5500_mock_stats st;
    uint32_t i;
    int stack_handle = 0;

    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);

    CHECK(alloc_input_buf(be, 4096u, 0u, &b1) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 256u, 256u, &b2) == CHEVC_OK);
    CHECK(alloc_buf_kind(be, CHEVC_BUFFER_KIND_SCRATCH, 128u, 64u,
                         CHEVC_BUF_FLAG_DEVICE_VISIBLE | CHEVC_BUF_FLAG_CACHEABLE, &b3) == CHEVC_OK);
    CHECK(b1.id != 0u && b2.id != 0u && b3.id != 0u);
    CHECK(b1.id != b2.id && b2.id != b3.id && b1.id != b3.id);
    CHECK(b1.host_ptr != NULL && b2.host_ptr != NULL && b3.host_ptr != NULL);
    CHECK_U64(b1.host_ptr_size, 4096u);
    CHECK_U64(b2.host_ptr_size, 256u);
    CHECK_U64(b3.host_ptr_size, 128u);
    CHECK_U64(b1.device_addr, 0u);
    CHECK_U64(b2.device_addr, 0u);
    CHECK_U64(b3.device_addr, 0u);
    CHECK(((uintptr_t)b1.host_ptr % 64u) == 0u);
    CHECK(((uintptr_t)b2.host_ptr % 256u) == 0u);
    CHECK((b1.flags & CHEVC_BUF_FLAG_HOST_WRITABLE) != 0u);
    CHECK((b1.flags & CHEVC_BUF_FLAG_HOST_READABLE) != 0u);
    CHECK((b1.flags & CHEVC_BUF_FLAG_CONTIGUOUS) != 0u);
    CHECK((b1.flags & CHEVC_BUF_FLAG_DEVICE_VISIBLE) == 0u); /* no device claim */
    CHECK((b3.flags & CHEVC_BUF_FLAG_CACHEABLE) != 0u);
    CHECK((b3.flags & CHEVC_BUF_FLAG_DEVICE_VISIBLE) == 0u);
    /* zero-initialized and writable/readable host memory */
    for (i = 0u; i < 4096u; i++) {
        if (b1.host_ptr[i] != 0u) {
            break;
        }
    }
    CHECK(i == 4096u);
    for (i = 0u; i < 256u; i++) {
        b2.host_ptr[i] = (uint8_t)(i ^ 0xA5u);
    }
    for (i = 0u; i < 256u; i++) {
        if (b2.host_ptr[i] != (uint8_t)(i ^ 0xA5u)) {
            break;
        }
    }
    CHECK(i == 256u);

    /* invalid alloc requests */
    memset(&r, 0, sizeof(r));
    CHECK(be->ops->alloc_buffer(be->ctx, NULL, &b1) == CHEVC_ERR_INVALID_ARGUMENT);
    r.struct_size = (uint32_t)sizeof(r);
    CHECK(be->ops->alloc_buffer(be->ctx, &r, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    r.kind = CHEVC_BUFFER_KIND_INPUT_BITSTREAM;
    r.size = 0u;
    CHECK(be->ops->alloc_buffer(be->ctx, &r, &b1) == CHEVC_ERR_INVALID_ARGUMENT);
    r.size = 16u;
    r.alignment = 3u;
    CHECK(be->ops->alloc_buffer(be->ctx, &r, &b1) == CHEVC_ERR_INVALID_ARGUMENT);
    r.alignment = 8192u;
    CHECK(be->ops->alloc_buffer(be->ctx, &r, &b1) == CHEVC_ERR_INVALID_ARGUMENT);
    r.alignment = 0u;
    r.kind = 99u;
    CHECK(be->ops->alloc_buffer(be->ctx, &r, &b1) == CHEVC_ERR_INVALID_ARGUMENT);
    r.kind = CHEVC_BUFFER_KIND_INPUT_BITSTREAM;
    r.struct_size = 0u;
    CHECK(be->ops->alloc_buffer(be->ctx, &r, &b1) == CHEVC_ERR_INVALID_ARGUMENT);

    /* free + double-free guards */
    CHECK(be->ops->free_buffer(be->ctx, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    copy = b1;
    CHECK(be->ops->free_buffer(be->ctx, &b1) == CHEVC_OK);
    CHECK_U32(b1.id, 0u);
    CHECK(b1.host_ptr == NULL);
    CHECK_U32(b1.struct_size, sizeof(chevc_buffer));
    CHECK(be->ops->free_buffer(be->ctx, &b1) == CHEVC_ERR_INVALID_ARGUMENT); /* zeroed */
    CHECK(be->ops->free_buffer(be->ctx, &copy) == CHEVC_ERR_INVALID_ARGUMENT); /* stale copy */

    /* forged descriptors */
    copy = b2;
    copy.id = b2.id + 100u;
    CHECK(be->ops->free_buffer(be->ctx, &copy) == CHEVC_ERR_INVALID_ARGUMENT);
    copy = b2;
    copy.host_ptr[0] = 0u; /* keep pointer valid */
    copy.host_ptr = b2.host_ptr + 8;
    copy.host_ptr_size = copy.size;
    CHECK(be->ops->free_buffer(be->ctx, &copy) == CHEVC_ERR_INVALID_ARGUMENT);
    copy = b2;
    copy.backend_handle = &stack_handle;
    CHECK(be->ops->free_buffer(be->ctx, &copy) == CHEVC_ERR_INVALID_ARGUMENT);
    copy = b2;
    copy.struct_size = 0u;
    CHECK(be->ops->free_buffer(be->ctx, &copy) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(be->ops->free_buffer(be->ctx, &b2) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b3) == CHEVC_OK);

    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.live_buffers, 0u);
    CHECK_U64(st.live_buffer_bytes, 0u);
    CHECK_U64(st.buffers_allocated, 3u);
    CHECK_U64(st.buffers_freed, 3u);
    be->ops->destroy(be->ctx);

    /* limits: per-buffer size and max_buffers */
    cined5500_mock_config_default(&cfg);
    cfg.max_buffer_bytes = 1024u;
    cfg.max_buffers = 2u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be != NULL) {
        chevc_buffer a, b, c;
        CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
        CHECK(alloc_input_buf(be, 1025u, 0u, &a) == CHEVC_ERR_LIMIT_EXCEEDED);
        CHECK(alloc_input_buf(be, 1024u, 0u, &a) == CHEVC_OK);
        CHECK(alloc_input_buf(be, 16u, 0u, &b) == CHEVC_OK);
        CHECK(alloc_input_buf(be, 16u, 0u, &c) == CHEVC_ERR_LIMIT_EXCEEDED);
        CHECK(be->ops->free_buffer(be->ctx, &a) == CHEVC_OK);
        CHECK(alloc_input_buf(be, 16u, 0u, &c) == CHEVC_OK);
        CHECK(be->ops->free_buffer(be->ctx, &b) == CHEVC_OK);
        CHECK(be->ops->free_buffer(be->ctx, &c) == CHEVC_OK);
        be->ops->destroy(be->ctx);
    }
}

/* ------------------------------------------------------------------------- */
/* 5. Surfaces: alloc/free, mapping, synthetic backing, limits               */
/* ------------------------------------------------------------------------- */

static void test_surfaces_alloc_map_free(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_surface s, s2;
    chevc_surface_map m;
    chevc_frame_request fr;
    cined5500_mock_stats st;
    cined5500_mock_surface_info si;

    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_surface(be, 128u, 96u, 1u, 8u, 8u, 1u, 1u, &s) == CHEVC_OK);
    CHECK(s.surface_id != 0u);
    CHECK_U32(s.width, 128u);
    CHECK_U32(s.height, 96u);
    CHECK_U32(s.origin, CHEVC_FRAME_ORIGIN_MOCK);
    CHECK_U64(s.origin_caps, CHEVC_CAP_MOCK | CHEVC_CAP_ASYNC_COMPLETION | CHEVC_CAP_CANCEL |
                                 CHEVC_CAP_RESET | CHEVC_CAP_TRACE | CHEVC_CAP_SURFACE_MAP);
    CHECK_U32(s.format, CHEVC_PIXFMT_PLACEHOLDER);
    CHECK((s.flags & CHEVC_SURFACE_FLAG_SYNTHETIC) != 0u);
    CHECK((s.flags & CHEVC_SURFACE_FLAG_REFERENCE) != 0u);
    CHECK((s.flags & CHEVC_SURFACE_FLAG_OUTPUT) != 0u);
    CHECK((s.flags & CHEVC_SURFACE_FLAG_MAPPED) == 0u);
    CHECK(s.mapped == 0u);
    CHECK(s.plane[0] == NULL && s.plane[1] == NULL && s.plane[2] == NULL);
    CHECK_U32(s.stride[0], 0u);
    CHECK_U32(s.plane_size[0], 0u);
    CHECK_U64(s.device_addr, 0u);
    CHECK(s.backend_handle != NULL);
    CHECK(cined5500_mock_get_surface_info(be->ctx, s.surface_id, &si) == CHEVC_OK);
    CHECK_U32(si.width, 128u);
    CHECK_U32(si.height, 96u);
    CHECK_U32(si.rendered, 0u);
    CHECK_U64(si.synthetic_checksum, 0u);
    CHECK_U32(si.plane_size[0], 12288u);
    CHECK_U32(si.plane_size[1], 3072u);
    CHECK_U32(si.plane_size[2], 3072u);
    CHECK(cined5500_mock_get_surface_info(be->ctx, s.surface_id + 999u, &si) == CHEVC_ERR_NOT_FOUND);
    CHECK(cined5500_mock_get_surface_info(be->ctx, s.surface_id, NULL) == CHEVC_ERR_INVALID_ARGUMENT);

    /* map/unmap */
    memset(&m, 0, sizeof(m));
    m.access = 1u;
    CHECK(be->ops->map_surface(be->ctx, &s, &m) == CHEVC_OK);
    CHECK_U32(m.struct_size, sizeof(m));
    CHECK_U32(m.access, 1u);
    CHECK(m.plane[0] != NULL && m.plane[1] != NULL && m.plane[2] != NULL);
    CHECK_U32(m.stride[0], 128u);
    CHECK_U32(m.stride[1], 64u);
    CHECK_U32(m.stride[2], 64u);
    CHECK_U32(m.plane_size[0], 12288u);
    CHECK_U32(m.plane_size[1], 3072u);
    CHECK_U32(m.plane_size[2], 3072u);
    CHECK(s.mapped == 1u);
    CHECK((s.flags & CHEVC_SURFACE_FLAG_MAPPED) != 0u);
    CHECK(s.plane[0] == m.plane[0]);
    CHECK((m.plane[1] - m.plane[0]) == 12288);
    CHECK((m.plane[2] - m.plane[1]) == 3072);
    /* double map -> STATE */
    {
        chevc_surface_map m2;
        memset(&m2, 0, sizeof(m2));
        m2.access = 1u;
        CHECK(be->ops->map_surface(be->ctx, &s, &m2) == CHEVC_ERR_STATE);
        m2.access = 3u;
        CHECK(be->ops->map_surface(be->ctx, &s, &m2) == CHEVC_ERR_INVALID_ARGUMENT);
    }
    CHECK(be->ops->unmap_surface(be->ctx, &s) == CHEVC_OK);
    CHECK(s.mapped == 0u);
    CHECK((s.flags & CHEVC_SURFACE_FLAG_MAPPED) == 0u);
    CHECK(s.plane[0] == NULL);
    CHECK_U32(s.stride[0], 0u);
    CHECK(be->ops->unmap_surface(be->ctx, &s) == CHEVC_ERR_STATE); /* not mapped */
    /* invalid access */
    memset(&m, 0, sizeof(m));
    m.access = 3u;
    CHECK(be->ops->map_surface(be->ctx, &s, &m) == CHEVC_ERR_INVALID_ARGUMENT);
    m.access = 0u;
    CHECK(be->ops->map_surface(be->ctx, &s, &m) == CHEVC_ERR_INVALID_ARGUMENT);
    m.access = 2u;
    m.struct_size = 7u;
    CHECK(be->ops->map_surface(be->ctx, &s, &m) == CHEVC_ERR_INVALID_ARGUMENT);
    m.struct_size = (uint32_t)sizeof(m);
    CHECK(be->ops->map_surface(be->ctx, &s, &m) == CHEVC_OK);
    CHECK_U32(m.access, 2u);
    CHECK(be->ops->unmap_surface(be->ctx, &s) == CHEVC_OK);
    CHECK(be->ops->map_surface(be->ctx, NULL, &m) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(be->ops->map_surface(be->ctx, &s, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(be->ops->unmap_surface(be->ctx, NULL) == CHEVC_ERR_INVALID_ARGUMENT);

    /* 4:4:4 10-bit geometry: three full planes */
    CHECK(alloc_surface(be, 64u, 32u, 3u, 10u, 10u, 0u, 1u, &s2) == CHEVC_OK);
    CHECK((s2.flags & CHEVC_SURFACE_FLAG_SYNTHETIC) != 0u);
    CHECK((s2.flags & CHEVC_SURFACE_FLAG_REFERENCE) == 0u);
    CHECK_U32(s2.format, CHEVC_PIXFMT_PLACEHOLDER);
    CHECK_U32(s2.chroma_format_idc, 3u);
    CHECK_U32(s2.bit_depth_luma, 10u);
    CHECK(cined5500_mock_get_surface_info(be->ctx, s2.surface_id, &si) == CHEVC_OK);
    CHECK_U32(si.plane_size[0], 2048u);
    CHECK_U32(si.plane_size[1], 2048u);
    CHECK_U32(si.plane_size[2], 2048u);

    /* invalid alloc_frame requests */
    memset(&fr, 0, sizeof(fr));
    CHECK(be->ops->alloc_frame(be->ctx, NULL, &s) == CHEVC_ERR_INVALID_ARGUMENT);
    fr.struct_size = (uint32_t)sizeof(fr);
    CHECK(be->ops->alloc_frame(be->ctx, &fr, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    fr.width = 16u; fr.height = 16u; fr.chroma_format_idc = 1u;
    fr.bit_depth_luma = 8u; fr.bit_depth_chroma = 8u;
    fr.width = 0u;
    CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_INVALID_ARGUMENT);
    fr.width = 16u;
    fr.height = 0u;
    CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_INVALID_ARGUMENT);
    {
        uint32_t s_id_before = s.surface_id;
        chevc_surface s_before = s;
        cined5500_mock_stats st_mid;

        fr.height = 16u;
        fr.width = CINED5500_MOCK_DEFAULT_FRAME_DIM + 1u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_LIMIT_EXCEEDED);
        fr.width = 16u;
        fr.chroma_format_idc = 2u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        /* reverse: unsupported chroma (0, 4), bit depth (9, 12), format */
        fr.chroma_format_idc = 0u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        fr.chroma_format_idc = 4u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        fr.chroma_format_idc = 1u;
        fr.bit_depth_luma = 9u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        fr.bit_depth_luma = 12u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        fr.bit_depth_luma = 8u;
        fr.bit_depth_chroma = 9u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        fr.bit_depth_chroma = 12u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        fr.bit_depth_chroma = 8u;
        fr.height = CINED5500_MOCK_DEFAULT_FRAME_DIM + 1u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_LIMIT_EXCEEDED);
        fr.height = 16u;
        fr.format = (uint32_t)CHEVC_PIXFMT_NV12;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        fr.format = 0xFFFFFFFFu;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_UNSUPPORTED);
        fr.format = 0u;
        fr.flags = 0x100u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_INVALID_ARGUMENT);
        fr.flags = 0u;
        fr.struct_size = 0u;
        CHECK(be->ops->alloc_frame(be->ctx, &fr, &s) == CHEVC_ERR_INVALID_ARGUMENT);

        /* rejected request must not allocate or clobber the caller's out surface */
        CHECK(cined5500_mock_get_stats(be->ctx, &st_mid) == CHEVC_OK);
        CHECK_U32(st_mid.live_surfaces, 2u);
        CHECK_U64(st_mid.surfaces_allocated, 2u);
        CHECK_U64(st_mid.surfaces_freed, 0u);
        CHECK_U32(s.surface_id, s_id_before);
        CHECK(memcmp(&s, &s_before, sizeof(s)) == 0);
    }

    /* free + double-free */
    CHECK(be->ops->free_frame(be->ctx, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(be->ops->free_frame(be->ctx, &s2) == CHEVC_OK);
    CHECK_U32(s2.surface_id, 0u);
    CHECK(s2.backend_handle == NULL);
    CHECK(be->ops->free_frame(be->ctx, &s2) == CHEVC_ERR_INVALID_ARGUMENT);
    {
        chevc_surface stale = s;
        CHECK(be->ops->free_frame(be->ctx, &s) == CHEVC_OK);
        CHECK(be->ops->free_frame(be->ctx, &stale) == CHEVC_ERR_INVALID_ARGUMENT);
    }
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.live_surfaces, 0u);
    CHECK_U64(st.live_surface_bytes, 0u);
    CHECK_U64(st.surfaces_allocated, 2u);
    CHECK_U64(st.surfaces_freed, 2u);
    be->ops->destroy(be->ctx);

    /* limits: max_surface_bytes and max_surfaces */
    cined5500_mock_config_default(&cfg);
    cfg.max_surface_bytes = 4096u;
    cfg.max_surfaces = 1u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be != NULL) {
        chevc_surface a, b;
        CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
        /* 64x32 4:4:4 needs 6144 B > 4096 */
        CHECK(alloc_surface(be, 64u, 32u, 3u, 8u, 8u, 0u, 1u, &a) == CHEVC_ERR_LIMIT_EXCEEDED);
        /* 32x32 4:2:0 needs 1024 + 2*256 = 1536 B */
        CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 0u, 1u, &a) == CHEVC_OK);
        CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 0u, 1u, &b) == CHEVC_ERR_LIMIT_EXCEEDED);
        CHECK(be->ops->free_frame(be->ctx, &a) == CHEVC_OK);
        be->ops->destroy(be->ctx);
    }
}

/* ------------------------------------------------------------------------- */
/* 6. Sync submit/completion, synthetic checksum, output_flag                */
/* ------------------------------------------------------------------------- */

static void test_submit_sync_and_checksum(void)
{
    chevc_backend *be = NULL;
    chevc_buffer in;
    chevc_surface out;
    chevc_task_desc t;
    chevc_completion c;
    chevc_surface_map m;
    cined5500_mock_stats st;
    cined5500_mock_surface_info si;
    uint64_t expected;

    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, CHEVC_ORIGIN_MASK_NON_HARDWARE, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 64u, 0u, &in) == CHEVC_OK);
    fill_input(&in, 0x11u);
    CHECK(alloc_surface(be, 128u, 96u, 1u, 8u, 8u, 1u, 1u, &out) == CHEVC_OK);
    make_task(&t, 1u, 0x77u, &in, &out, 128u, 96u, 1u, 8u, 8u, 42u, 0, UINT64_C(0x1122334455667788));
    t.output_flag = 1u;

    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_accepted, 1u);
    CHECK_U64(st.tasks_completed_ok, 1u);
    CHECK_U32(st.pending_tasks, 0u);
    CHECK_U32(st.queued_completions, 1u);
    CHECK_U64(st.synthetic_frames_rendered, 1u);
    CHECK_U64(st.calls_submit, 1u);

    memset(&c, 0xCC, sizeof(c));
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.struct_size, sizeof(c));
    CHECK_I32(c.status, CHEVC_OK);
    CHECK_U32(c.task_id, 1u);
    CHECK_U32(c.fence_id, 0x77u);
    CHECK_U32(c.result_code, 0u);
    CHECK_U32(c.fw_msg_id, 0u);
    CHECK_U32(c.flags, CHEVC_COMPLETION_FLAG_SIMULATED | CHEVC_COMPLETION_FLAG_OUTPUT);
    CHECK_U32(c.surface_id, out.surface_id);
    CHECK_I32(c.poc, 0);
    CHECK_U32(c.origin, CHEVC_FRAME_ORIGIN_MOCK);
    CHECK_U64(c.origin_caps, CHEVC_CAP_MOCK | CHEVC_CAP_ASYNC_COMPLETION | CHEVC_CAP_CANCEL |
                                 CHEVC_CAP_RESET | CHEVC_CAP_TRACE | CHEVC_CAP_SURFACE_MAP);
    CHECK_U32(c.error_detail, 0u);
    CHECK_U64(c.user_tag, UINT64_C(0x1122334455667788));
    CHECK_U64(c.sequence, 42u);
    CHECK_U64(c.timestamp_ms, 0u); /* completion generated at submit tick 0; poll advanced to tick 1 */
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(be->ops->poll_completion(be->ctx, NULL) == CHEVC_ERR_INVALID_ARGUMENT);

    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.queued_completions, 0u);
    CHECK_U64(st.completions_delivered, 1u);
    CHECK_U32(st.last_completion_status, (uint32_t)CHEVC_OK);
    CHECK_U64(st.logical_ticks, 2u);

    /* synthetic surface content + checksum (deterministic placeholder) */
    CHECK(cined5500_mock_get_surface_info(be->ctx, out.surface_id, &si) == CHEVC_OK);
    CHECK_U32(si.rendered, 1u);
    CHECK_U32(si.synthetic_seed, expected_seed(1u, 42u, 0, 128u, 96u));
    CHECK(si.synthetic_checksum != 0u);
    memset(&m, 0, sizeof(m));
    m.access = 1u;
    CHECK(be->ops->map_surface(be->ctx, &out, &m) == CHEVC_OK);
    expected = recompute_checksum(&m, 128u, 96u, 1u, 8u, 8u);
    CHECK_U64(si.synthetic_checksum, expected);
    /* the first bytes are the documented synthetic pattern, not zeros */
    CHECK(m.plane[0][0] == pattern_byte(si.synthetic_seed, 0u, 0u, 0u));
    CHECK(be->ops->unmap_surface(be->ctx, &out) == CHEVC_OK);

    /* output_flag == 0 -> NO_OUTPUT completion, surface_id 0, no new render */
    make_task(&t, 2u, 0x78u, &in, &out, 128u, 96u, 1u, 8u, 8u, 43u, 1, 7u);
    t.output_flag = 0u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 2u);
    CHECK_U32(c.flags, CHEVC_COMPLETION_FLAG_SIMULATED | CHEVC_COMPLETION_FLAG_NO_OUTPUT);
    CHECK_U32(c.surface_id, 0u);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.synthetic_frames_rendered, 1u);

    /* wait_completion(timeout_ms==0) behaves like poll; >0 with no work -> TIMEOUT */
    CHECK(be->ops->wait_completion(be->ctx, 0u, &c) == CHEVC_AGAIN);
    CHECK(be->ops->wait_completion(be->ctx, 50u, &c) == CHEVC_ERR_TIMEOUT);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.wait_timeouts, 1u);
    CHECK_U64(st.logical_ticks, 4u); /* poll + poll + poll + wait(0); wait(50) in SYNC does not tick */

    /* release resources */
    CHECK(be->ops->free_buffer(be->ctx, &in) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &out) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.live_buffers, 0u);
    CHECK_U32(st.live_surfaces, 0u);
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* 7. Tick mode: bounded ticks, wait timeouts, queue full                    */
/* ------------------------------------------------------------------------- */

static void test_submit_tick_and_wait(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_buffer buf[3];
    chevc_surface surf[3];
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;
    uint32_t completed = 99u;
    uint32_t i;

    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 3u;
    cfg.max_pending_tasks = 2u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    for (i = 0u; i < 3u; i++) {
        CHECK(alloc_input_buf(be, 32u, 0u, &buf[i]) == CHEVC_OK);
        CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &surf[i]) == CHEVC_OK);
    }

    /* task 1: 3 polls -> completion on the 3rd */
    make_task(&t, 1u, 1u, &buf[0], &surf[0], 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 1u);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.logical_ticks, 3u);
    CHECK_U32(st.pending_tasks, 0u);
    CHECK_U32(st.queued_completions, 0u);

    /* task 2: wait(2) too short -> TIMEOUT; wait(1) -> OK */
    make_task(&t, 2u, 2u, &buf[0], &surf[0], 32u, 32u, 1u, 8u, 8u, 1u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->wait_completion(be->ctx, 2u, &c) == CHEVC_ERR_TIMEOUT);
    CHECK(be->ops->wait_completion(be->ctx, 1u, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 2u);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.logical_ticks, 6u);
    CHECK_U64(st.wait_timeouts, 1u);

    /* task 3: wait(10) completes after 3 ticks (bounded by task countdown) */
    make_task(&t, 3u, 3u, &buf[0], &surf[0], 32u, 32u, 1u, 8u, 8u, 2u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->wait_completion(be->ctx, 10u, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 3u);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.logical_ticks, 9u);

    /* task 4: wait(0) == poll (one tick) -> AGAIN; advance_ticks; poll -> OK */
    make_task(&t, 4u, 4u, &buf[0], &surf[0], 32u, 32u, 1u, 8u, 8u, 3u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->wait_completion(be->ctx, 0u, &c) == CHEVC_AGAIN);
    CHECK(cined5500_mock_advance_ticks(be->ctx, 1u, &completed) == CHEVC_OK);
    CHECK_U32(completed, 0u);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 4u);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.logical_ticks, 12u);
    CHECK(cined5500_mock_advance_ticks(be->ctx, CINED5500_MOCK_HARD_MAX_WAIT_TICKS + 1u, NULL) ==
          CHEVC_ERR_LIMIT_EXCEEDED);
    CHECK(cined5500_mock_advance_ticks(be->ctx, 0u, &completed) == CHEVC_OK);
    CHECK_U32(completed, 0u);

    /* queue capacity: max_pending_tasks = 2 */
    make_task(&t, 10u, 10u, &buf[0], &surf[0], 32u, 32u, 1u, 8u, 8u, 10u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    make_task(&t, 11u, 11u, &buf[1], &surf[1], 32u, 32u, 1u, 8u, 8u, 11u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    make_task(&t, 12u, 12u, &buf[2], &surf[2], 32u, 32u, 1u, 8u, 8u, 12u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_QUEUE_FULL);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_rejected_queue_full, 1u);
    CHECK_U32(st.pending_tasks, 2u);
    CHECK_U32(st.peak_pending_tasks, 2u);
    /* cancel task 10 -> capacity freed for task 12 */
    CHECK(be->ops->cancel_task(be->ctx, 10u) == CHEVC_OK);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.pending_tasks, 2u);
    CHECK_U64(st.tasks_cancelled, 1u);

    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* 8. Scripted faults                                                        */
/* ------------------------------------------------------------------------- */

static void test_scripted_faults(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_buffer in1, in2;
    chevc_surface s1, s2;
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;
    cined5500_mock_surface_info si;

    /* COMPLETE_STATUS */
    cined5500_mock_config_default(&cfg);
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_COMPLETE_STATUS;
    cfg.faults[0].value = CHEVC_ERR_BACKEND_FAILURE;
    cfg.faults[0].aux = 0xBEEFu;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &in1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    make_task(&t, 1u, 1u, &in1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_I32(c.status, CHEVC_ERR_BACKEND_FAILURE);
    CHECK_U32(c.error_detail, 0xBEEFu);
    CHECK_U32(c.flags, CHEVC_COMPLETION_FLAG_SIMULATED | CHEVC_COMPLETION_FLAG_NO_OUTPUT);
    CHECK_U32(c.surface_id, 0u);
    CHECK_U32(c.origin, CHEVC_FRAME_ORIGIN_MOCK);
    CHECK(cined5500_mock_get_surface_info(be->ctx, s1.surface_id, &si) == CHEVC_OK);
    CHECK_U32(si.rendered, 0u);
    CHECK_U64(si.synthetic_checksum, 0u);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_completed_error, 1u);
    CHECK_U64(st.tasks_completed_ok, 0u);
    CHECK_U64(st.synthetic_frames_rendered, 0u);
    /* second submit (index 1) is unaffected -> completes OK */
    make_task(&t, 2u, 2u, &in1, &s1, 32u, 32u, 1u, 8u, 8u, 1u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_I32(c.status, CHEVC_OK);
    CHECK_U32(c.task_id, 2u);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* DEGRADED_OK */
    cined5500_mock_config_default(&cfg);
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_DEGRADED_OK;
    cfg.faults[0].aux = 0xA5u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &in1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    make_task(&t, 1u, 1u, &in1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_I32(c.status, CHEVC_OK);
    CHECK_U32(c.error_detail, 0xA5u);
    CHECK_U32(c.flags, CHEVC_COMPLETION_FLAG_SIMULATED | CHEVC_COMPLETION_FLAG_OUTPUT |
                           CHEVC_COMPLETION_FLAG_ERROR_DEGRADED);
    CHECK_U32(c.surface_id, s1.surface_id);
    CHECK(cined5500_mock_get_surface_info(be->ctx, s1.surface_id, &si) == CHEVC_OK);
    CHECK_U32(si.rendered, 1u);
    CHECK(si.synthetic_checksum != 0u);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* SUBMIT_ERROR */
    cined5500_mock_config_default(&cfg);
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_SUBMIT_ERROR;
    cfg.faults[0].value = CHEVC_ERR_HW_UNAVAILABLE;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &in1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    make_task(&t, 1u, 1u, &in1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_HW_UNAVAILABLE);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.pending_tasks, 0u);
    CHECK_U32(st.queued_completions, 0u);
    CHECK_U64(st.tasks_submit_script_errors, 1u);
    CHECK_U64(st.tasks_accepted, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK); /* index 1 not scripted */
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* BAD_ORIGIN: UNKNOWN origin for host origin-violation tests (never HW) */
    cined5500_mock_config_default(&cfg);
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_BAD_ORIGIN;
    cfg.faults[0].value = 0; /* UNKNOWN */
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &in1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    make_task(&t, 1u, 1u, &in1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.origin, CHEVC_FRAME_ORIGIN_UNKNOWN);
    CHECK(c.origin != CHEVC_FRAME_ORIGIN_D5500_HARDWARE);
    CHECK(c.origin != CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* DELAY_TICKS: out-of-order completion with per-task delay */
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 1u;
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_DELAY_TICKS;
    cfg.faults[0].value = 5;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &in1) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &in2) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s2) == CHEVC_OK);
    make_task(&t, 1u, 1u, &in1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK); /* delayed 5 ticks */
    make_task(&t, 2u, 2u, &in2, &s2, 32u, 32u, 1u, 8u, 8u, 1u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK); /* default 1 tick */
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 2u); /* task 2 completes first (out of order) */
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(be->ops->wait_completion(be->ctx, 4u, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 1u);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.logical_ticks, 5u);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* STALL: never completes; wait times out; reset drops it */
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 1u;
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_DELAY_TICKS;
    cfg.faults[0].value = -1; /* stall sentinel */
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &in1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    make_task(&t, 7u, 7u, &in1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->wait_completion(be->ctx, 5u, &c) == CHEVC_ERR_TIMEOUT);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.wait_timeouts, 1u);
    CHECK_U32(st.pending_tasks, 1u);
    /* stalled task keeps its references -> free would be STATE */
    CHECK(be->ops->free_frame(be->ctx, &s1) == CHEVC_ERR_STATE);
    CHECK(be->ops->free_buffer(be->ctx, &in1) == CHEVC_ERR_STATE);
    CHECK(be->ops->reset(be->ctx, 0u) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &s1) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &in1) == CHEVC_OK);
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* 9. Cancel and stale completion handling                                   */
/* ------------------------------------------------------------------------- */

static void test_cancel_and_stale(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_buffer b1, b2, b3;
    chevc_surface s1, s2, s3;
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;

    /* tick mode, no late completion flag */
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 5u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &b1) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &b2) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s2) == CHEVC_OK);
    make_task(&t, 1u, 1u, &b1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    make_task(&t, 2u, 2u, &b2, &s2, 32u, 32u, 1u, 8u, 8u, 1u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);

    CHECK(be->ops->cancel_task(be->ctx, 0u) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(be->ops->cancel_task(be->ctx, 999u) == CHEVC_ERR_NOT_FOUND);
    /* references held while pending -> STATE */
    CHECK(be->ops->free_frame(be->ctx, &s1) == CHEVC_ERR_STATE);
    CHECK(be->ops->free_buffer(be->ctx, &b1) == CHEVC_ERR_STATE);
    CHECK(be->ops->cancel_task(be->ctx, 1u) == CHEVC_OK);
    CHECK(be->ops->cancel_task(be->ctx, 1u) == CHEVC_ERR_NOT_FOUND); /* already cancelled */
    CHECK(be->ops->free_frame(be->ctx, &s1) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b1) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &s2) == CHEVC_ERR_STATE); /* task 2 still pending */
    CHECK(be->ops->free_buffer(be->ctx, &b2) == CHEVC_ERR_STATE);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_cancelled, 1u);
    CHECK_U32(st.pending_tasks, 1u);
    CHECK(be->ops->wait_completion(be->ctx, 6u, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 2u);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(be->ops->free_frame(be->ctx, &s2) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b2) == CHEVC_OK);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* sync mode: already-completed task cannot be cancelled; queued completion kept */
    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &b1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    make_task(&t, 5u, 5u, &b1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->cancel_task(be->ctx, 5u) == CHEVC_ERR_NOT_FOUND);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 5u);
    CHECK_I32(c.status, CHEVC_OK);
    CHECK(be->ops->cancel_task(be->ctx, 5u) == CHEVC_ERR_NOT_FOUND);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* FLAG_CANCEL_LATE_COMPLETION: one stale completion is delivered */
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 5u;
    cfg.flags = CINED5500_MOCK_FLAG_CANCEL_LATE_COMPLETION;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &b1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    make_task(&t, 11u, 0xABCu, &b1, &s1, 32u, 32u, 1u, 8u, 8u, 77u, 3, 0xCAFEu);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->cancel_task(be->ctx, 11u) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &s1) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b1) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.stale_cancelled_completions_enqueued, 1u);
    CHECK_U32(st.queued_completions, 1u);
    CHECK_U32(st.pending_tasks, 0u);
    memset(&c, 0, sizeof(c));
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_I32(c.status, CHEVC_ERR_CANCELLED);
    CHECK_U32(c.task_id, 11u);
    CHECK_U32(c.fence_id, 0xABCu);
    CHECK_U32(c.flags, CHEVC_COMPLETION_FLAG_SIMULATED | CHEVC_COMPLETION_FLAG_NO_OUTPUT);
    CHECK_U32(c.surface_id, 0u);
    CHECK_I32(c.poc, 3);
    CHECK_U64(c.sequence, 77u);
    CHECK_U64(c.user_tag, 0xCAFEu);
    CHECK_U32(c.origin, CHEVC_FRAME_ORIGIN_MOCK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.stale_cancelled_completions_delivered, 1u);

    /* a queued late completion is discarded by reset() and never delivered */
    CHECK(alloc_input_buf(be, 32u, 0u, &b2) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s2) == CHEVC_OK);
    make_task(&t, 12u, 12u, &b2, &s2, 32u, 32u, 1u, 8u, 8u, 78u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->cancel_task(be->ctx, 12u) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.queued_completions, 1u);
    CHECK(be->ops->reset(be->ctx, 0u) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.stale_completions_dropped, 1u);
    CHECK_U32(st.queued_completions, 0u);
    CHECK_U32(st.epoch, 1u);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(be->ops->wait_completion(be->ctx, 5u, &c) == CHEVC_ERR_TIMEOUT);
    CHECK(be->ops->free_frame(be->ctx, &s2) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b2) == CHEVC_OK);
    be->ops->destroy(be->ctx);
    (void)b3;
    (void)s3;
}

/* ------------------------------------------------------------------------- */
/* 10. Reset and stale completion discard after reset                        */
/* ------------------------------------------------------------------------- */

static void test_reset_and_stale_discard(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_buffer b1, b2, b3;
    chevc_surface s1, s2, s3;
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;
    uint32_t completed = 0u;

    /* sync mode: two queued completions dropped by reset */
    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &b1) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &b2) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s2) == CHEVC_OK);
    make_task(&t, 1u, 1u, &b1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    make_task(&t, 2u, 2u, &b2, &s2, 32u, 32u, 1u, 8u, 8u, 1u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.queued_completions, 2u);
    CHECK_U32(st.epoch, 0u);
    CHECK(be->ops->reset(be->ctx, 1u) == CHEVC_ERR_INVALID_ARGUMENT); /* flags must be 0 */
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.epoch, 0u);
    CHECK_U32(st.queued_completions, 2u);
    CHECK(be->ops->reset(be->ctx, 0u) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.epoch, 1u);
    CHECK_U64(st.resets, 1u);
    CHECK_U64(st.stale_completions_dropped, 2u);
    CHECK_U32(st.queued_completions, 0u);
    CHECK_U32(st.pending_tasks, 0u);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN); /* stale completions gone */
    CHECK(be->ops->wait_completion(be->ctx, 10u, &c) == CHEVC_ERR_TIMEOUT);
    /* references released by reset -> resources can be freed */
    CHECK(be->ops->free_frame(be->ctx, &s1) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &s2) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b1) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b2) == CHEVC_OK);
    /* new work after reset */
    CHECK(alloc_input_buf(be, 32u, 0u, &b3) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s3) == CHEVC_OK);
    make_task(&t, 3u, 3u, &b3, &s3, 32u, 32u, 1u, 8u, 8u, 2u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 3u);
    CHECK_I32(c.status, CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &s3) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b3) == CHEVC_OK);
    be->ops->destroy(be->ctx);
    be = NULL;

    /* tick mode: pending task + late completion both dropped by reset */
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 4u;
    cfg.flags = CINED5500_MOCK_FLAG_CANCEL_LATE_COMPLETION;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &b1) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &b2) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s1) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s2) == CHEVC_OK);
    make_task(&t, 21u, 21u, &b1, &s1, 32u, 32u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->cancel_task(be->ctx, 21u) == CHEVC_OK); /* late completion queued */
    make_task(&t, 22u, 22u, &b2, &s2, 32u, 32u, 1u, 8u, 8u, 1u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK); /* still pending */
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.queued_completions, 1u);
    CHECK_U32(st.pending_tasks, 1u);
    CHECK(be->ops->reset(be->ctx, 0u) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_dropped_by_reset, 1u);
    CHECK_U64(st.stale_completions_dropped, 1u);
    CHECK_U32(st.queued_completions, 0u);
    CHECK_U32(st.pending_tasks, 0u);
    CHECK_U32(st.epoch, 1u);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(cined5500_mock_advance_ticks(be->ctx, 10u, &completed) == CHEVC_OK);
    CHECK_U32(completed, 0u);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_AGAIN);
    CHECK(be->ops->free_frame(be->ctx, &s1) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &s2) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b1) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &b2) == CHEVC_OK);
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* 11. Ownership checks and invalid submit                                   */
/* ------------------------------------------------------------------------- */

static void test_ownership_and_invalid_submit(void)
{
    chevc_backend *be = NULL;
    chevc_buffer in, scratch, in2;
    chevc_surface out, ref, out2, dup_out, freed_surf;
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;
    int stack_word = 0;

    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 32u, 0u, &in) == CHEVC_OK);
    fill_input(&in, 0x01u);
    CHECK(alloc_buf_kind(be, CHEVC_BUFFER_KIND_SCRATCH, 32u, 0u, 0u, &scratch) == CHEVC_OK);
    CHECK(alloc_surface(be, 64u, 48u, 1u, 8u, 8u, 1u, 1u, &out) == CHEVC_OK);
    CHECK(alloc_surface(be, 64u, 48u, 1u, 8u, 8u, 1u, 0u, &ref) == CHEVC_OK);
    CHECK(alloc_surface(be, 128u, 96u, 1u, 8u, 8u, 1u, 1u, &out2) == CHEVC_OK);

    /* argument / field validation */
    CHECK(be->ops->submit_task(be->ctx, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.struct_size = 0u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 0u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, NULL, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, NULL, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out, 0u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.input_format = 9u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.ref_count = CHEVC_MAX_DPB_PICTURES + 1u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.input_size = 0u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.input_size = 33u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);

    /* ownership: foreign buffer / wrong kind / wrong surface geometry */
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    {
        chevc_buffer fake = in;
        fake.backend_handle = &stack_word;
        t.input = &fake;
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
        t.input = &in;
        fake = in;
        fake.id = in.id + 5u;
        t.input = &fake;
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
        t.input = &in;
    }
    make_task(&t, 1u, 1u, &scratch, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out2, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT); /* dims mismatch */
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 9u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_UNSUPPORTED);
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 2u, 8u, 8u, 0u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_UNSUPPORTED);

    /* hints validation */
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.hints.struct_size = 4u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.hints.struct_size = (uint32_t)sizeof(chevc_cmd_trace_hints);
    t.hints.reserved[0] = 1u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    make_task(&t, 1u, 1u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.hints.struct_size = (uint32_t)sizeof(chevc_cmd_trace_hints);
    t.hints.core_b25_known = 2u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_accepted, 0u);
    CHECK(st.tasks_rejected_invalid >= 15u);

    /* references: valid ref surface + in-flight ownership */
    make_task(&t, 1u, 0x11u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.ref_count = 1u;
    t.ref_surfaces[0] = &ref;
    /* reference == output or duplicate refs are rejected */
    {
        chevc_task_desc bad = t;
        bad.ref_surfaces[0] = &out;
        CHECK(be->ops->submit_task(be->ctx, &bad) == CHEVC_ERR_INVALID_ARGUMENT);
        bad = t;
        bad.ref_count = 2u;
        bad.ref_surfaces[1] = &ref;
        CHECK(be->ops->submit_task(be->ctx, &bad) == CHEVC_ERR_INVALID_ARGUMENT);
    }
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    /* refs held until completion delivered, even in sync mode */
    CHECK(be->ops->free_frame(be->ctx, &ref) == CHEVC_ERR_STATE);
    CHECK(be->ops->free_frame(be->ctx, &out) == CHEVC_ERR_STATE);
    CHECK(be->ops->free_buffer(be->ctx, &in) == CHEVC_ERR_STATE);
    /* duplicate task_id while completion queued */
    CHECK(alloc_input_buf(be, 32u, 0u, &in2) == CHEVC_OK);
    CHECK(alloc_surface(be, 64u, 48u, 1u, 8u, 8u, 1u, 1u, &dup_out) == CHEVC_OK);
    {
        chevc_task_desc dup;
        make_task(&dup, 1u, 0x12u, &in2, &dup_out, 64u, 48u, 1u, 8u, 8u, 1u, 0, 0u);
        CHECK(be->ops->submit_task(be->ctx, &dup) == CHEVC_ERR_INVALID_ARGUMENT);
    }
    CHECK(be->ops->free_frame(be->ctx, &dup_out) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 1u);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_accepted, 1u);
    CHECK(be->ops->free_frame(be->ctx, &ref) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &out) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &in) == CHEVC_OK);

    /* duplicate task_id while pending (tick mode) + shared output surface */
    be->ops->destroy(be->ctx);
    be = NULL;
    {
        cined5500_mock_backend_config cfg;
        cined5500_mock_config_default(&cfg);
        cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
        cfg.tick_delay = 4u;
        CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
        if (be == NULL) {
            return;
        }
        CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
        CHECK(alloc_input_buf(be, 32u, 0u, &in) == CHEVC_OK);
        CHECK(alloc_input_buf(be, 32u, 0u, &in2) == CHEVC_OK);
        CHECK(alloc_surface(be, 64u, 48u, 1u, 8u, 8u, 1u, 1u, &out) == CHEVC_OK);
        CHECK(alloc_surface(be, 64u, 48u, 1u, 8u, 8u, 1u, 1u, &out2) == CHEVC_OK);
        make_task(&t, 5u, 5u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
        {
            chevc_task_desc dup;
            make_task(&dup, 5u, 6u, &in2, &out2, 64u, 48u, 1u, 8u, 8u, 1u, 0, 0u);
            CHECK(be->ops->submit_task(be->ctx, &dup) == CHEVC_ERR_INVALID_ARGUMENT);
            /* output surface already referenced by task 5 -> STATE */
            make_task(&dup, 6u, 6u, &in2, &out, 64u, 48u, 1u, 8u, 8u, 1u, 0, 0u);
            CHECK(be->ops->submit_task(be->ctx, &dup) == CHEVC_ERR_STATE);
        }
        CHECK(be->ops->cancel_task(be->ctx, 5u) == CHEVC_OK);
        make_task(&t, 5u, 5u, &in2, &out, 64u, 48u, 1u, 8u, 8u, 1u, 0, 0u);
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
        CHECK(be->ops->wait_completion(be->ctx, 5u, &c) == CHEVC_OK);
        CHECK_U32(c.task_id, 5u);
        /* freed surface descriptor becomes invalid for submission */
        CHECK(be->ops->free_frame(be->ctx, &out2) == CHEVC_OK);
        freed_surf = out2;
        make_task(&t, 7u, 7u, &in2, &out, 64u, 48u, 1u, 8u, 8u, 2u, 0, 0u);
        t.ref_count = 1u;
        t.ref_surfaces[0] = &freed_surf;
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_ERR_INVALID_ARGUMENT);
        CHECK(be->ops->free_frame(be->ctx, &out) == CHEVC_OK);
        CHECK(be->ops->free_buffer(be->ctx, &in) == CHEVC_OK);
        CHECK(be->ops->free_buffer(be->ctx, &in2) == CHEVC_OK);
        be->ops->destroy(be->ctx);
    }
}

/* ------------------------------------------------------------------------- */
/* 11b. Reverse tests for mock ACCEPT RULES (internal consistency only)      */
/* ------------------------------------------------------------------------- */
/*
 * The mock is a SIMULATED backend whose accept rules are simple internal
 * consistency checks, NOT HEVC conformance validation and NOT firmware
 * acceptance:
 *   - task width/height/chroma/bit_depth_luma/bit_depth_chroma must equal the
 *     output surface's fields exactly;
 *   - task chroma must be 1 (4:2:0) or 3 (4:4:4); bit depths must be 8 or 10;
 *   - input must be an owned INPUT_BITSTREAM buffer with 0 < input_size <= size.
 * These tests inject wrong geometry / bit depth / chroma in BOTH directions
 * and assert rejection with zero side effects (tasks_accepted stays 0, input
 * and surfaces stay freeable).  They make no claim about real D5500/DEVA
 * acceptance or rejection of any stream.
 */
static void test_submit_accept_rules_reverse(void)
{
    chevc_backend *be = NULL;
    chevc_buffer in;
    chevc_surface surf[7];
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;
    uint32_t i;
    uint32_t expected_invalid = 0u;
    uint32_t expected_unsupported = 0u;
    static const struct {
        const char *name;
        uint32_t out_idx;
        uint32_t w;
        uint32_t h;
        uint8_t chroma;
        uint8_t bdl;
        uint8_t bdc;
        chevc_status expected;
    } cases[] = {
        /* wrong geometry, both directions and swapped axes */
        {"width_minus1", 0u, 63u, 48u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"height_minus1", 0u, 64u, 47u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"width_plus1", 0u, 65u, 48u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"height_plus1", 0u, 64u, 49u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"swapped_task_dims", 0u, 48u, 64u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"swapped_surface_dims", 4u, 64u, 48u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"bigger_surface", 3u, 64u, 48u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        /* bit depth mismatch, both directions and single-component mismatch */
        {"task_8_surface_10", 1u, 64u, 48u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"task_10_surface_8", 0u, 64u, 48u, 1u, 10u, 10u, CHEVC_ERR_INVALID_ARGUMENT},
        {"task_10_8_surface_8_8", 0u, 64u, 48u, 1u, 10u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"task_8_10_surface_8_8", 0u, 64u, 48u, 1u, 8u, 10u, CHEVC_ERR_INVALID_ARGUMENT},
        /* chroma format mismatch, both directions */
        {"task_444_surface_420", 0u, 64u, 48u, 3u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        {"task_420_surface_444", 2u, 64u, 48u, 1u, 8u, 8u, CHEVC_ERR_INVALID_ARGUMENT},
        /* unsupported chroma / bit depth values */
        {"chroma_0", 0u, 64u, 48u, 0u, 8u, 8u, CHEVC_ERR_UNSUPPORTED},
        {"chroma_2", 0u, 64u, 48u, 2u, 8u, 8u, CHEVC_ERR_UNSUPPORTED},
        {"chroma_4", 2u, 64u, 48u, 4u, 8u, 8u, CHEVC_ERR_UNSUPPORTED},
        {"bdl_9", 0u, 64u, 48u, 1u, 9u, 8u, CHEVC_ERR_UNSUPPORTED},
        {"bdc_9", 0u, 64u, 48u, 1u, 8u, 9u, CHEVC_ERR_UNSUPPORTED},
        {"bdl_12", 0u, 64u, 48u, 1u, 12u, 8u, CHEVC_ERR_UNSUPPORTED},
        {"bdc_12", 0u, 64u, 48u, 1u, 8u, 12u, CHEVC_ERR_UNSUPPORTED}
    };

    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 64u, 0u, &in) == CHEVC_OK);
    fill_input(&in, 0x31u);
    CHECK(alloc_surface(be, 64u, 48u, 1u, 8u, 8u, 1u, 1u, &surf[0]) == CHEVC_OK);
    CHECK(alloc_surface(be, 64u, 48u, 1u, 10u, 10u, 1u, 1u, &surf[1]) == CHEVC_OK);
    CHECK(alloc_surface(be, 64u, 48u, 3u, 8u, 8u, 1u, 1u, &surf[2]) == CHEVC_OK);
    CHECK(alloc_surface(be, 128u, 96u, 1u, 8u, 8u, 1u, 1u, &surf[3]) == CHEVC_OK);
    CHECK(alloc_surface(be, 48u, 64u, 1u, 8u, 8u, 1u, 1u, &surf[4]) == CHEVC_OK);
    CHECK(alloc_surface(be, 1920u, 1088u, 1u, 8u, 8u, 1u, 1u, &surf[5]) == CHEVC_OK);
    CHECK(alloc_surface(be, 1920u, 1080u, 1u, 8u, 8u, 1u, 1u, &surf[6]) == CHEVC_OK);

    for (i = 0u; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
        make_task(&t, 200u + i, 0x80u + i, &in, &surf[cases[i].out_idx], cases[i].w,
                  cases[i].h, cases[i].chroma, cases[i].bdl, cases[i].bdc, i, (int32_t)i, i);
        CHECK(be->ops->submit_task(be->ctx, &t) == cases[i].expected);
        if (cases[i].expected == CHEVC_ERR_UNSUPPORTED) {
            expected_unsupported++;
        } else {
            expected_invalid++;
        }
    }
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.calls_submit, (uint64_t)(sizeof(cases) / sizeof(cases[0])));
    CHECK_U64(st.tasks_accepted, 0u);
    CHECK_U64(st.tasks_rejected_invalid, expected_invalid + expected_unsupported);
    CHECK_U32(st.pending_tasks, 0u);
    CHECK_U32(st.queued_completions, 0u);
    CHECK_U32(st.live_buffers, 1u);
    CHECK_U32(st.live_surfaces, 7u);
    printf("  [reverse accept rules] %u mismatched/unsupported submits rejected "
           "(%u INVALID, %u UNSUPPORTED), accepted stays 0\n",
           (unsigned)(sizeof(cases) / sizeof(cases[0])), (unsigned)expected_invalid,
           (unsigned)expected_unsupported);

    /* Positive controls: exact matching geometry/bit-depth/chroma are accepted. */
    for (i = 0u; i < 3u; i++) {
        make_task(&t, 300u + i, 0x90u + i, &in, &surf[i], 64u, 48u, (i == 2u) ? 3u : 1u,
                  (i == 1u) ? 10u : 8u, (i == 1u) ? 10u : 8u, i, (int32_t)i, i);
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
        memset(&c, 0, sizeof(c));
        CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
        CHECK_U32(c.task_id, 300u + i);
        CHECK_U32(c.surface_id, surf[i].surface_id);
        CHECK_U32(c.origin, CHEVC_FRAME_ORIGIN_MOCK);
    }
    /* Accept-boundary evidence (NOT HEVC conformance): the mock accepts a
     * matching 1920x1088 task/surface pair as well as a matching 1920x1080
     * pair, because it only checks task==surface self-consistency.  Visible
     * crop (1920x1088 coded -> 1920x1080 visible) is the Host's job (HOST-2);
     * mock does not validate CTB alignment or conformance windows. */
    for (i = 5u; i < 7u; i++) {
        make_task(&t, 400u + i, 0xA0u + i, &in, &surf[i], surf[i].width, surf[i].height, 1u,
                  8u, 8u, i, (int32_t)i, i);
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
        memset(&c, 0, sizeof(c));
        CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
        CHECK_U32(c.task_id, 400u + i);
        CHECK_U32(c.surface_id, surf[i].surface_id);
    }
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_accepted, 5u);
    CHECK_U32(st.pending_tasks, 0u);
    CHECK_U32(st.queued_completions, 0u);
    printf("  [accept boundary] mock accepted matching 1920x1088 and 1920x1080 pairs "
           "(self-consistency only; NOT HEVC conformance/hardware evidence)\n");

    for (i = 0u; i < 7u; i++) {
        CHECK(be->ops->free_frame(be->ctx, &surf[i]) == CHEVC_OK);
    }
    CHECK(be->ops->free_buffer(be->ctx, &in) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.live_buffers, 0u);
    CHECK_U32(st.live_surfaces, 0u);
    CHECK_U64(st.tasks_accepted, 5u);
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* 12. Resolution changes and checksum determinism                           */
/* ------------------------------------------------------------------------- */

typedef struct scenario_result {
    uint64_t checksums[4];
    uint32_t surfaces[4];
    uint64_t resolution_changes;
} scenario_result;

static void run_resolution_scenario(scenario_result *r)
{
    chevc_backend *be = NULL;
    chevc_buffer in;
    chevc_surface s[4];
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;
    cined5500_mock_surface_info si;
    static const struct {
        uint32_t w, h, chroma;
        uint8_t bdl, bdc;
    } geo[4] = {
        {128u, 96u, 1u, 8u, 8u},
        {160u, 120u, 1u, 10u, 10u},
        {128u, 96u, 1u, 8u, 8u},
        {128u, 96u, 3u, 8u, 8u}
    };
    uint32_t i;

    memset(r, 0, sizeof(*r));
    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 64u, 0u, &in) == CHEVC_OK);
    for (i = 0u; i < 4u; i++) {
        CHECK(alloc_surface(be, geo[i].w, geo[i].h, geo[i].chroma, geo[i].bdl, geo[i].bdc, 1u, 1u,
                            &s[i]) == CHEVC_OK);
        r->surfaces[i] = s[i].surface_id;
        fill_input(&in, (uint8_t)i);
        make_task(&t, 100u + i, 0x40u + i, &in, &s[i], geo[i].w, geo[i].h,
                  (uint8_t)geo[i].chroma, geo[i].bdl, geo[i].bdc, i, (int32_t)i, i);
        CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
        CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
        CHECK_U32(c.surface_id, s[i].surface_id);
        CHECK_U32(c.origin, CHEVC_FRAME_ORIGIN_MOCK);
        CHECK(cined5500_mock_get_surface_info(be->ctx, s[i].surface_id, &si) == CHEVC_OK);
        CHECK_U32(si.width, geo[i].w);
        CHECK_U32(si.height, geo[i].h);
        CHECK_U32(si.rendered, 1u);
        CHECK_U32(si.synthetic_seed,
                  expected_seed(100u + i, i, (int32_t)i, geo[i].w, geo[i].h));
        r->checksums[i] = si.synthetic_checksum;
        CHECK(r->checksums[i] != 0u);
    }
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    r->resolution_changes = st.resolution_changes;
    CHECK_U32(st.last_task_width, 128u);
    CHECK_U32(st.last_task_height, 96u);
    /* independent FNV recomputation for the 160x120 10-bit step */
    {
        chevc_surface_map m;
        cined5500_mock_surface_info si2;
        uint64_t expected;
        memset(&m, 0, sizeof(m));
        m.access = 1u;
        CHECK(be->ops->map_surface(be->ctx, &s[1], &m) == CHEVC_OK);
        CHECK_U32(m.stride[0], 160u);
        CHECK_U32(m.stride[1], 80u);
        CHECK_U32(m.stride[2], 80u);
        CHECK_U32(m.plane_size[0], 19200u);
        CHECK_U32(m.plane_size[1], 4800u);
        CHECK_U32(m.plane_size[2], 4800u);
        CHECK(cined5500_mock_get_surface_info(be->ctx, s[1].surface_id, &si2) == CHEVC_OK);
        expected = recompute_checksum(&m, 160u, 120u, 1u, 10u, 10u);
        CHECK_U64(si2.synthetic_checksum, expected);
        CHECK(be->ops->unmap_surface(be->ctx, &s[1]) == CHEVC_OK);
    }
    for (i = 0u; i < 4u; i++) {
        CHECK(be->ops->free_frame(be->ctx, &s[i]) == CHEVC_OK);
    }
    CHECK(be->ops->free_buffer(be->ctx, &in) == CHEVC_OK);
    be->ops->destroy(be->ctx);
}

static void test_resolution_change_and_determinism(void)
{
    scenario_result a;
    scenario_result b;

    run_resolution_scenario(&a);
    run_resolution_scenario(&b);

    CHECK_U64(a.resolution_changes, 3u); /* 3 geometry/format transitions */
    CHECK_U64(b.resolution_changes, 3u);
    CHECK_U64(a.checksums[0], b.checksums[0]); /* deterministic across instances */
    CHECK_U64(a.checksums[1], b.checksums[1]);
    CHECK_U64(a.checksums[2], b.checksums[2]);
    CHECK_U64(a.checksums[3], b.checksums[3]);
    CHECK(a.checksums[0] != a.checksums[1]); /* resolution/bit-depth change -> different */
    CHECK(a.checksums[0] != a.checksums[2]); /* sequence/poc change -> different */
    CHECK(a.checksums[0] != a.checksums[3]); /* chroma change -> different */
    CHECK(a.surfaces[0] != a.surfaces[1] && a.surfaces[1] != a.surfaces[2]);
}

/* ------------------------------------------------------------------------- */
/* 13. 1000-task loop                                                        */
/* ------------------------------------------------------------------------- */

static void test_loop_1000(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_buffer bufs[2];
    chevc_surface surfs[2];
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;
    cined5500_mock_surface_info si;
    uint64_t prev_checksum[2] = {0u, 0u};
    uint32_t i;
    int all_ok = 1;

    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 1u;
    cfg.max_pending_tasks = 4u;
    cfg.max_buffers = 4u;
    cfg.max_surfaces = 4u;
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, NULL, NULL) == CHEVC_OK);
    for (i = 0u; i < 2u; i++) {
        CHECK(alloc_input_buf(be, 64u, 0u, &bufs[i]) == CHEVC_OK);
        CHECK(alloc_surface(be, 64u, 48u, 1u, 8u, 8u, 1u, 1u, &surfs[i]) == CHEVC_OK);
    }

    for (i = 0u; i < 1000u; i++) {
        uint32_t slot = i & 1u;
        uint32_t tid = 1000u + i;
        uint32_t fence = i & 0xFFFu;
        int32_t poc = (int32_t)(i & 0x3Fu);
        uint64_t seq = (uint64_t)i;
        uint64_t tag = UINT64_C(0x100000000) + i;

        fill_input(&bufs[slot], (uint8_t)i);
        make_task(&t, tid, fence, &bufs[slot], &surfs[slot], 64u, 48u, 1u, 8u, 8u, seq, poc, tag);
        if (be->ops->submit_task(be->ctx, &t) != CHEVC_OK) {
            all_ok = 0;
            break;
        }
        if (be->ops->wait_completion(be->ctx, 2u, &c) != CHEVC_OK) {
            all_ok = 0;
            break;
        }
        if (c.task_id != tid || c.status != CHEVC_OK || c.sequence != seq || c.poc != poc ||
            c.fence_id != fence || c.user_tag != tag ||
            c.origin != CHEVC_FRAME_ORIGIN_MOCK ||
            c.flags != (CHEVC_COMPLETION_FLAG_SIMULATED | CHEVC_COMPLETION_FLAG_OUTPUT) ||
            c.surface_id != surfs[slot].surface_id) {
            all_ok = 0;
            break;
        }
        if (cined5500_mock_get_surface_info(be->ctx, surfs[slot].surface_id, &si) != CHEVC_OK) {
            all_ok = 0;
            break;
        }
        if (si.rendered != 1u || si.synthetic_checksum == 0u ||
            si.synthetic_seed != expected_seed(tid, seq, poc, 64u, 48u)) {
            all_ok = 0;
            break;
        }
        if (i >= 2u && si.synthetic_checksum == prev_checksum[slot]) {
            all_ok = 0;
            break;
        }
        prev_checksum[slot] = si.synthetic_checksum;
        if ((i % 100u) == 0u) {
            chevc_surface_map m;
            uint64_t expected;
            memset(&m, 0, sizeof(m));
            m.access = 1u;
            if (be->ops->map_surface(be->ctx, &surfs[slot], &m) != CHEVC_OK) {
                all_ok = 0;
                break;
            }
            expected = recompute_checksum(&m, 64u, 48u, 1u, 8u, 8u);
            if (expected != si.synthetic_checksum ||
                be->ops->unmap_surface(be->ctx, &surfs[slot]) != CHEVC_OK) {
                all_ok = 0;
                break;
            }
        }
    }
    CHECK(all_ok);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U64(st.tasks_accepted, 1000u);
    CHECK_U64(st.tasks_completed_ok, 1000u);
    CHECK_U64(st.tasks_completed_error, 0u);
    CHECK_U64(st.completions_delivered, 1000u);
    CHECK_U64(st.synthetic_frames_rendered, 1000u);
    CHECK_U64(st.resolution_changes, 0u);
    CHECK_U64(st.tasks_cancelled, 0u);
    CHECK_U64(st.wait_timeouts, 0u);
    CHECK_U64(st.stale_completions_dropped, 0u);
    CHECK_U32(st.live_buffers, 2u);
    CHECK_U32(st.live_surfaces, 2u);
    CHECK_U32(st.pending_tasks, 0u);
    CHECK_U32(st.queued_completions, 0u);
    CHECK_U32(st.peak_live_buffers, 2u);
    CHECK_U32(st.peak_live_surfaces, 2u);
    CHECK(st.logical_ticks >= 1000u);

    CHECK(be->ops->free_frame(be->ctx, &surfs[0]) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &surfs[1]) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &bufs[0]) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &bufs[1]) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.live_buffers, 0u);
    CHECK_U32(st.live_surfaces, 0u);
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* 14. Trace consistency                                                     */
/* ------------------------------------------------------------------------- */

static void test_trace_consistency(void)
{
    trace_collector tc;
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_buffer in;
    chevc_surface out;
    chevc_task_desc t;
    chevc_completion c;
    cined5500_mock_stats st;
    uint32_t i_idx, i_sub, i_dec, i_comp, i_del;
    uint32_t count_before;
    uint32_t emitted_before;
    const trace_rec *ev;

    memset(&tc, 0, sizeof(tc));
    cined5500_mock_config_default(&cfg);
    CHECK(cined5500_mock_backend_create(&cfg, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, CHEVC_ORIGIN_MASK_NON_HARDWARE, trace_cb, &tc) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 64u, 0u, &in) == CHEVC_OK);
    CHECK(alloc_surface(be, 64u, 48u, 1u, 8u, 8u, 1u, 1u, &out) == CHEVC_OK);

    /* task 1: 7-word hints (kind 3, core_b25_known=1, core_b25_7word=1) */
    make_task(&t, 1u, 0x123u, &in, &out, 64u, 48u, 1u, 8u, 8u, 0u, 0, 0u);
    t.hints.struct_size = (uint32_t)sizeof(chevc_cmd_trace_hints);
    t.hints.fence_id = 0x123u;
    t.hints.channel = 0u;
    t.hints.container_type = 3u;
    t.hints.container_word0 = CHEVC_D5500_CONTAINER_WORD0;
    t.hints.container_magic = CHEVC_D5500_CONTAINER_MAGIC;
    t.hints.subcmd_opcode = CHEVC_D5500_SUBCMD_OPCODE;
    t.hints.subcmd_len = CHEVC_D5500_SUBCMD_LEN;
    t.hints.subcmd_count = 1u;
    t.hints.last_subcommand_rule = 1u;
    t.hints.core_b25_known = 1u;
    t.hints.core_b25_7word = 1u;
    t.hints.f10 = 0x0001u;
    t.hints.f14 = 0x1234u;
    t.hints.f18 = 0x0100u;
    t.hints.f1c = 0xcafebabeu;
    t.hints.f30 = 0x55667788u;
    t.hints.f34 = 0x99aabbccu;
    t.hints.f80 = 0u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 1u);

    CHECK(tc.bad == 0u);
    CHECK(tc.count >= 6u);
    CHECK_U32(trace_count_cmd(&tc, CINED5500_MOCK_TRACE_CMD_INIT), 1u);
    CHECK_U32(trace_count_cmd(&tc, CINED5500_MOCK_TRACE_CMD_ALLOC_BUFFER), 1u);
    CHECK_U32(trace_count_cmd(&tc, CINED5500_MOCK_TRACE_CMD_ALLOC_FRAME), 1u);
    CHECK_U32(trace_count_cmd(&tc, CINED5500_MOCK_TRACE_CMD_SUBMIT), 1u);
    CHECK_U32(trace_count_cmd(&tc, CHEVC_TRACE_CMD_DECODE_MSG), 1u);
    CHECK_U32(trace_count_cmd(&tc, CINED5500_MOCK_TRACE_CMD_COMPLETE), 1u);
    CHECK_U32(trace_count_cmd(&tc, CINED5500_MOCK_TRACE_CMD_DELIVER), 1u);

    /* sequence monotonic by 1; timestamps non-decreasing */
    for (i_idx = 0u; i_idx < tc.count; i_idx++) {
        ev = &tc.ev[i_idx];
        CHECK_U64(ev->sequence, i_idx + 1u);
        CHECK_U32(ev->struct_size, sizeof(chevc_trace_event));
        if (i_idx > 0u) {
            CHECK(ev->timestamp_ms >= tc.ev[i_idx - 1u].timestamp_ms);
        }
    }
    i_sub = trace_index(&tc, CINED5500_MOCK_TRACE_CMD_SUBMIT, 0u);
    i_dec = trace_index(&tc, CHEVC_TRACE_CMD_DECODE_MSG, 0u);
    i_comp = trace_index(&tc, CINED5500_MOCK_TRACE_CMD_COMPLETE, 0u);
    i_del = trace_index(&tc, CINED5500_MOCK_TRACE_CMD_DELIVER, 0u);
    CHECK(i_sub != 0xFFFFFFFFu && i_dec != 0xFFFFFFFFu && i_comp != 0xFFFFFFFFu &&
          i_del != 0xFFFFFFFFu);
    CHECK(i_sub < i_dec && i_dec < i_comp && i_comp < i_del);

    /* 7-word golden wire message in trace detail (P1.3 confirmed rules, ctx=0) */
    ev = &tc.ev[i_dec];
    CHECK_U32(ev->kind, CHEVC_TRACE_KIND_PROTOCOL_CMD);
    CHECK_U32(ev->cmd_code, CHEVC_TRACE_CMD_DECODE_MSG);
    CHECK_U32(ev->evidence, CHEVC_EVIDENCE_VERIFIED);
    CHECK_U32(ev->task_id, 1u);
    CHECK(ev->value0 == 7);
    CHECK(ev->value1 == 0x87);
    CHECK_U32(ev->detail_size, 28u);
    {
        static const uint32_t exp7[7] = {
            0x12308707u, 0x00400001u, 0xcafebabeu, 0x00000000u, 0x00005234u, 0x55667788u,
            0x99aabbccu
        };
        for (i_idx = 0u; i_idx < 7u; i_idx++) {
            CHECK_U32(read_le32(&ev->detail[i_idx * 4u]), exp7[i_idx]);
        }
    }

    /* task 2: 6-word hints (kind 4, core_b25_known=1, core_b25_7word=0), multi-slice
     * so the single illustrative sub-command is NOT last */
    CHECK(be->ops->reset(be->ctx, 0u) == CHEVC_OK);
    make_task(&t, 2u, 0xABCu, &in, &out, 64u, 48u, 1u, 8u, 8u, 1u, 0, 0u);
    t.slice_count = 2u;
    t.hints.struct_size = (uint32_t)sizeof(chevc_cmd_trace_hints);
    t.hints.fence_id = 0xABCu;
    t.hints.channel = 1u;
    t.hints.container_type = 4u;
    t.hints.subcmd_count = 2u;
    t.hints.core_b25_known = 1u;
    t.hints.core_b25_7word = 0u;
    t.hints.f10 = 0x0007u;
    t.hints.f14 = 0x7234u;
    t.hints.f18 = 0x1234u;
    t.hints.f1c = 0x11223344u;
    t.hints.f30 = 0xa5a50001u;
    t.hints.f34 = 0xbeef0002u;
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK_U32(c.task_id, 2u);
    i_dec = trace_index(&tc, CHEVC_TRACE_CMD_DECODE_MSG, i_dec + 1u);
    ev = (i_dec != 0xFFFFFFFFu) ? &tc.ev[i_dec] : NULL;
    CHECK(ev != NULL);
    if (ev != NULL) {
        static const uint32_t exp6[6] = {
            0xabc18806u, 0x02460007u, 0x11223344u, 0x00000000u, 0x00007234u, 0xa5a50001u
        };
        CHECK(ev->value0 == 6);
        CHECK(ev->value1 == 0x88);
        CHECK_U32(ev->detail_size, 24u);
        for (i_idx = 0u; i_idx < 6u; i_idx++) {
            CHECK_U32(read_le32(&ev->detail[i_idx * 4u]), exp6[i_idx]);
        }
        CHECK(ev->evidence == CHEVC_EVIDENCE_VERIFIED);
    }

    /* task 3: hints absent -> defaults (kind selector 1 -> 0x81, default 7 words) */
    make_task(&t, 3u, 0x321u, &in, &out, 64u, 48u, 1u, 8u, 8u, 2u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    i_dec = trace_index(&tc, CHEVC_TRACE_CMD_DECODE_MSG, i_dec + 1u);
    ev = (i_dec != 0xFFFFFFFFu) ? &tc.ev[i_dec] : NULL;
    CHECK(ev != NULL);
    if (ev != NULL) {
        CHECK(ev->value0 == 7);
        CHECK(ev->value1 == 0x81);
        CHECK_U32(ev->detail_size, 28u);
        CHECK_U32(read_le32(&ev->detail[0]), 0x32108107u);
        CHECK_U32(read_le32(&ev->detail[4]), 0x00004004u); /* last=1 -> 0x4004 */
        CHECK_U32(read_le32(&ev->detail[24]), 0u);         /* f34 default 0 */
    }

    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(trace_count_cmd(&tc, CINED5500_MOCK_TRACE_CMD_RESET), 1u);
    CHECK_U64(st.trace_events_emitted, tc.count);

    /* clearing the trace hook stops events */
    CHECK(be->ops->set_trace_hook(be->ctx, NULL, NULL) == CHEVC_OK);
    count_before = tc.count;
    emitted_before = (uint32_t)st.trace_events_emitted;
    make_task(&t, 4u, 0x322u, &in, &out, 64u, 48u, 1u, 8u, 8u, 3u, 0, 0u);
    CHECK(be->ops->submit_task(be->ctx, &t) == CHEVC_OK);
    CHECK(be->ops->poll_completion(be->ctx, &c) == CHEVC_OK);
    CHECK(be->ops->free_frame(be->ctx, &out) == CHEVC_OK);
    CHECK(be->ops->free_buffer(be->ctx, &in) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(tc.count, count_before);
    CHECK_U32(st.trace_events_emitted, emitted_before);

    /* re-install hook for destroy event */
    CHECK(be->ops->set_trace_hook(be->ctx, trace_cb, &tc) == CHEVC_OK);
    be->ops->destroy(be->ctx);
    ev = trace_find(&tc, CINED5500_MOCK_TRACE_CMD_DESTROY, count_before);
    CHECK(ev != NULL);
    if (ev != NULL) {
        CHECK(ev->value0 == 0); /* live buffers */
        CHECK(ev->value1 == 0); /* live surfaces */
    }
    CHECK(tc.bad == 0u);
}

/* ------------------------------------------------------------------------- */
/* 15. Destroy with live resources (cleanup; ASan verifies no leaks)         */
/* ------------------------------------------------------------------------- */

static void test_destroy_with_live_resources(void)
{
    trace_collector tc;
    chevc_backend *be = NULL;
    chevc_buffer b;
    chevc_surface s;
    cined5500_mock_stats st;
    const trace_rec *ev;

    memset(&tc, 0, sizeof(tc));
    CHECK(cined5500_mock_backend_create(NULL, &be) == CHEVC_OK);
    if (be == NULL) {
        return;
    }
    CHECK(init_backend(be, 0u, trace_cb, &tc) == CHEVC_OK);
    CHECK(alloc_input_buf(be, 128u, 0u, &b) == CHEVC_OK);
    CHECK(alloc_surface(be, 32u, 32u, 1u, 8u, 8u, 1u, 1u, &s) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &st) == CHEVC_OK);
    CHECK_U32(st.live_buffers, 1u);
    CHECK_U32(st.live_surfaces, 1u);
    /* resources deliberately not freed: destroy must release them */
    be->ops->destroy(be->ctx);
    ev = trace_find(&tc, CINED5500_MOCK_TRACE_CMD_DESTROY, 0u);
    CHECK(ev != NULL);
    if (ev != NULL) {
        CHECK(ev->value0 == 1);
        CHECK(ev->value1 == 1);
    }
}

int main(void)
{
    test_caps_and_disabled_hw();
    test_config_and_init_rules();
    test_load_firmware();
    test_buffers_alloc_free();
    test_surfaces_alloc_map_free();
    test_submit_sync_and_checksum();
    test_submit_tick_and_wait();
    test_scripted_faults();
    test_cancel_and_stale();
    test_reset_and_stale_discard();
    test_ownership_and_invalid_submit();
    test_submit_accept_rules_reverse();
    test_resolution_change_and_determinism();
    test_loop_1000();
    test_trace_consistency();
    test_destroy_with_live_resources();

    printf("tests/mock backend tests: %d checks, %d failures -> %s\n",
           g_checks, g_failures, (g_failures == 0) ? "PASS" : "FAIL");
    return (g_failures == 0) ? 0 : 1;
}
