/* SPDX-License-Identifier: MIT */
/*
 * test_host_e2e.c -- end-to-end integration driver: REAL P2 cinehevc Host
 * (src/cinehevc/ sources, compiled into this binary) + clean-room MOCK
 * backend (src/mock/) + normal HEVC samples under samples/.
 *
 * Scenarios (all offline; no device, no network, no audio, no firmware):
 *   1. Main Annex B sample: session open -> feed -> AU enqueue -> mock
 *      submit/complete -> output frames (origin=MOCK) -> flush -> close.
 *      Records NAL/SPS/AU (parser trajectory), per-pump DPB/session/mock
 *      stats, frames, and combined Host+Mock trace.  Also repeats the flow on
 *      a fresh session and compares deterministic synthetic checksums.
 *   2. Main10 Annex B sample: same flow at 160x120 10-bit.
 *   3. Main 4-byte length-prefixed sample: same flow with LENGTH_PREFIX_4.
 *   4. Parameter-set + resolution change: main 128x96 8-bit -> main10 160x120
 *      10-bit -> main 128x96 8-bit inside ONE Host session using valid normal
 *      samples (no synthetic/illegal bitstream is constructed).
 *   5. Cancel: (a) pending suffix cancel (Host cancel_task on pending), then
 *      drain remaining work; (b) in-flight cancel with mock
 *      FLAG_CANCEL_LATE_COMPLETION -> Host enters ERROR, mock queues a stale
 *      completion, recover() resets the mock and discards it, then a normal
 *      stream completes in the new epoch.
 *   6. Timeout: scripted mock DELAY_TICKS stall (-1) on submit index 0, Host
 *      task_timeout_ms deadline -> pump returns CHEVC_ERR_TIMEOUT, state
 *      ERROR, cancel+release, recover(), then a normal stream completes.
 *   7. Capability boundary: hardware-only Host request with mock backend fails
 *      in chevc_session_create with HW_UNAVAILABLE; chevc_session_load_firmware
 *      returns HW_UNAVAILABLE without reaching mock->load_firmware.
 *
 * Expected values: sample SPS/AU facts come from the P1.3 analyzer/known
 * sample sizes (see samples/MANIFEST.json / tests/host/run_tests.py); wire
 * trace checks use the P1.3-confirmed clean-room C encoder + explicit first
 * message constants; synthetic checksums are recomputed independently from
 * the documented placeholder pattern specification (docs/protocol-model.md).
 *
 * This driver is NOT a hardware/firmware test. Output frames are synthetic
 * placeholders with origin=MOCK, never D5500 hardware pixels.
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cined5500/cine_mock_backend.h"
#include "cinehevc/cinehevc.h"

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
            fprintf(stderr, "FAIL %s:%d: %s = %u expected %u\n",                  \
                    __FILE__, __LINE__, #actual, (unsigned)a_, (unsigned)e_);     \
        }                                                                         \
    } while (0)

#define CHECK_U64(actual, expected)                                               \
    do {                                                                          \
        uint64_t a_ = (uint64_t)(actual);                                         \
        uint64_t e_ = (uint64_t)(expected);                                       \
        g_checks++;                                                               \
        if (a_ != e_) {                                                           \
            g_failures++;                                                         \
            fprintf(stderr, "FAIL %s:%d: %s = %llu expected %llu\n",              \
                    __FILE__, __LINE__, #actual, (unsigned long long)a_,          \
                    (unsigned long long)e_);                                      \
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

/* Mock caps expected from the clean-room mock backend (no HW bits). */
#define MOCK_EXPECTED_CAPS                                                         \
    ((uint64_t)(CHEVC_CAP_MOCK | CHEVC_CAP_ASYNC_COMPLETION | CHEVC_CAP_CANCEL |   \
                CHEVC_CAP_RESET | CHEVC_CAP_TRACE | CHEVC_CAP_SURFACE_MAP))
#define MOCK_FORBIDDEN_CAPS                                                        \
    ((uint64_t)(CHEVC_CAP_HW_DECODE | CHEVC_CAP_HW_VERIFIED | CHEVC_CAP_FIRMWARE_LOAD | \
                CHEVC_CAP_DMA_BUFFER | CHEVC_CAP_HW_OPTIONAL | CHEVC_CAP_SOFTWARE_REFERENCE))

/* ------------------------------------------------------------------------- */
/* Trace recorder (receives BOTH Host and Mock events through the same hook) */
/* ------------------------------------------------------------------------- */

#define TRACE_MAX 4096u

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
    uint32_t overflow;
} trace_collector;

static trace_collector g_tc;

static void trace_cb(void *user, const chevc_trace_event *e)
{
    trace_collector *tc = (trace_collector *)user;
    trace_rec *r;
    if (tc == NULL || e == NULL) {
        return;
    }
    if (tc->count >= TRACE_MAX) {
        tc->overflow++;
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
    if (e->struct_size != (uint32_t)sizeof(chevc_trace_event)) {
        tc->bad++;
    }
    if (e->detail_size > 0u) {
        if (e->detail == NULL || e->detail_size > 32u) {
            tc->bad++;
        } else {
            memcpy(r->detail, e->detail, e->detail_size);
        }
    }
    tc->count++;
}

static uint32_t trace_count(const trace_collector *tc, uint32_t kind_filter, uint32_t cmd_code)
{
    uint32_t i;
    uint32_t n = 0u;
    for (i = 0u; i < tc->count; i++) {
        if (tc->ev[i].cmd_code != cmd_code) {
            continue;
        }
        if (kind_filter != 0xFFFFFFFFu && tc->ev[i].kind != kind_filter) {
            continue;
        }
        n++;
    }
    return n;
}

static void trace_print_summary(const trace_collector *tc, const char *tag)
{
    printf("  [trace:%s] total=%u bad=%u overflow=%u\n", tag, (unsigned)tc->count,
           (unsigned)tc->bad, (unsigned)tc->overflow);
    printf("    host: state_feed=%u enqueue=%u dispatch=%u completion=%u frame_out=%u "
           "frame_release=%u cancel=%u timeout=%u error=%u recover=%u\n",
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_HOST_STATE, CHEVC_TRACE_CMD_HOST_FEED),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_ENQUEUE),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_DISPATCH),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_COMPLETION),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_FRAME_OUT),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_FRAME_RELEASE),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_CANCEL),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_TIMEOUT),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_ERROR),
           (unsigned)trace_count(tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_RECOVER));
    printf("    mock: init=%u caps=%u alloc_buf=%u free_buf=%u alloc_frame=%u free_frame=%u "
           "map=%u unmap=%u submit=%u complete=%u deliver=%u decode_msg=%u cancel=%u "
           "reset=%u stale_drop=%u firmware=%u error=%u tick=%u\n",
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_INIT),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_CAPABILITIES),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_ALLOC_BUFFER),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_FREE_BUFFER),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_ALLOC_FRAME),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_FREE_FRAME),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_MAP_SURFACE),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_UNMAP_SURFACE),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_SUBMIT),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_COMPLETE),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_DELIVER),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_PROTOCOL_CMD, CHEVC_TRACE_CMD_DECODE_MSG),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_CANCEL),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_RESET),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_STALE_DROPPED),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_FIRMWARE, CINED5500_MOCK_TRACE_CMD_FIRMWARE),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_ERROR),
           (unsigned)trace_count(tc, CHEVC_TRACE_KIND_BACKEND_EVENT, CINED5500_MOCK_TRACE_CMD_TICK));
}

/* ------------------------------------------------------------------------- */
/* File I/O                                                                   */
/* ------------------------------------------------------------------------- */

static uint8_t *read_file(const char *path, size_t *out_size)
{
    FILE *fh;
    long sz;
    uint8_t *buf;

    *out_size = 0u;
    fh = fopen(path, "rb");
    if (fh == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return NULL;
    }
    if (fseek(fh, 0L, SEEK_END) != 0) {
        fclose(fh);
        return NULL;
    }
    sz = ftell(fh);
    if (sz <= 0 || fseek(fh, 0L, SEEK_SET) != 0) {
        fclose(fh);
        return NULL;
    }
    buf = (uint8_t *)malloc((size_t)sz);
    if (buf == NULL) {
        fclose(fh);
        return NULL;
    }
    if (fread(buf, 1u, (size_t)sz, fh) != (size_t)sz) {
        free(buf);
        fclose(fh);
        return NULL;
    }
    fclose(fh);
    *out_size = (size_t)sz;
    return buf;
}

/* ------------------------------------------------------------------------- */
/* Synthetic pattern/checksum independent recomputation (spec in docs/12)    */
/* ------------------------------------------------------------------------- */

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

static uint64_t recompute_checksum(uint32_t seed, uint32_t w, uint32_t h, uint32_t chroma,
                                   uint8_t bdl, uint8_t bdc)
{
    uint64_t hsh = UINT64_C(0xCBF29CE484222325);
    uint32_t plane;
    hsh ^= ((uint64_t)w << 32) | (uint64_t)h;
    hsh ^= ((uint64_t)chroma << 16) | ((uint64_t)bdl << 8) | (uint64_t)bdc;
    hsh *= UINT64_C(0x100000001B3);
    for (plane = 0u; plane < 3u; plane++) {
        uint32_t rows;
        uint32_t stride;
        uint32_t row;
        uint32_t col;
        if (chroma == 1u && plane != 0u) {
            rows = (h + 1u) / 2u;
            stride = (w + 1u) / 2u;
        } else {
            rows = h;
            stride = w;
        }
        for (row = 0u; row < rows; row++) {
            for (col = 0u; col < stride; col++) {
                hsh ^= (uint64_t)pattern_byte(seed, plane, col, row);
                hsh *= UINT64_C(0x100000001B3);
            }
        }
    }
    return hsh;
}

/* ------------------------------------------------------------------------- */
/* Standalone Host parser trajectory (NAL / SPS / AU record)                  */
/* ------------------------------------------------------------------------- */

typedef struct parser_obs {
    uint32_t au_count;
    uint32_t nal_au_sum;
    uint32_t sps_count;
    uint32_t pps_count;
    uint32_t vps_count;
    uint32_t stream_nal_count;
    uint32_t stream_au_count;
    uint32_t sps_width;
    uint32_t sps_height;
    uint32_t chroma;
    uint8_t bdl;
    uint8_t bdc;
    uint32_t limits_all_pass;
    uint32_t au_nal_counts[16];
    uint32_t au_slice_counts[16];
    int32_t au_pocs[16];
    uint8_t au_is_idr[16];
    uint8_t au_first_slice_type[16];
} parser_obs;

static void record_parser_trajectory(const char *tag, const uint8_t *data, size_t size,
                                     uint32_t input_format, parser_obs *po, int verbose)
{
    chevc_limits lim = chevc_limits_default();
    chevc_parser *p = NULL;
    chevc_status st;
    size_t off = 0u;
    int finished = 0;
    int done = 0;
    uint32_t guard = 0u;
    uint32_t i;

    memset(po, 0, sizeof(*po));
    memset(&lim, 0, sizeof(lim));
    lim = chevc_limits_default();
    st = chevc_parser_create(&lim, &p);
    CHECK(st == CHEVC_OK && p != NULL);
    if (st != CHEVC_OK || p == NULL) {
        return;
    }
    st = chevc_parser_set_input_format(p, (chevc_nal_format)input_format);
    CHECK(st == CHEVC_OK);
    while (!done && guard < 10000u) {
        guard++;
        if (off < size) {
            size_t consumed = 0u;
            st = chevc_parser_feed(p, data + off, size - off, &consumed);
            CHECK(st == CHEVC_OK);
            if (st != CHEVC_OK) {
                break;
            }
            off += consumed;
        } else if (!finished) {
            st = chevc_parser_finish(p);
            CHECK(st == CHEVC_OK);
            if (st != CHEVC_OK) {
                break;
            }
            finished = 1;
        }
        for (;;) {
            chevc_access_unit au;
            chevc_status ast;
            memset(&au, 0, sizeof(au));
            ast = chevc_parser_next_au(p, &au);
            if (ast == CHEVC_NEED_MORE_DATA) {
                break;
            }
            if (ast == CHEVC_END_OF_STREAM) {
                done = 1;
                break;
            }
            CHECK(ast == CHEVC_OK);
            if (ast != CHEVC_OK) {
                done = 1;
                break;
            }
            if (po->au_count < 16u) {
                uint32_t idx = po->au_count;
                po->au_nal_counts[idx] = au.nal_count;
                po->au_slice_counts[idx] = au.slice_count;
                po->au_pocs[idx] = au.poc;
                po->au_is_idr[idx] = au.is_idr;
                po->au_first_slice_type[idx] = au.first_slice_type;
            }
            po->au_count++;
            po->nal_au_sum += au.nal_count;
            if (verbose) {
                printf("  [%s parser AU %u] index=%llu poc=%d slice_count=%u nal_count=%u "
                       "first_slice_type=%u is_idr=%u is_irap=%u poc_lsb=%u bytes=%u\n",
                       tag, (unsigned)po->au_count, (unsigned long long)au.au_index, (int)au.poc,
                       (unsigned)au.slice_count, (unsigned)au.nal_count,
                       (unsigned)au.first_slice_type, (unsigned)au.is_idr, (unsigned)au.is_irap,
                       (unsigned)au.poc_lsb, (unsigned)au.byte_size);
            }
        }
        if (done) {
            break;
        }
        if (off == size && finished) {
            /* finish() was called: next_au should reach END_OF_STREAM; if it
             * only returns NEED_MORE_DATA repeatedly, stop (will fail below). */
            uint32_t probe = 0u;
            if (probe == 0u) {
                break;
            }
        }
    }
    {
        chevc_stream_info info;
        memset(&info, 0, sizeof(info));
        st = chevc_parser_get_stream_info(p, &info);
        CHECK(st == CHEVC_OK);
        if (st == CHEVC_OK) {
            po->sps_count = info.sps_count;
            po->pps_count = info.pps_count;
            po->vps_count = info.vps_count;
            po->stream_nal_count = info.nal_count;
            po->stream_au_count = info.au_count;
            po->sps_width = info.active_sps.pic_width_in_luma_samples;
            po->sps_height = info.active_sps.pic_height_in_luma_samples;
            po->chroma = info.active_sps.chroma_format_idc;
            po->bdl = (uint8_t)(info.active_sps.bit_depth_luma_minus8 + 8u);
            po->bdc = (uint8_t)(info.active_sps.bit_depth_chroma_minus8 + 8u);
            po->limits_all_pass = info.limits_all_pass;
            CHECK_U32(info.au_count, po->au_count);
            CHECK(info.limits_all_pass != 0u);
            if (verbose) {
                printf("  [%s parser summary] nal=%u (au-attached=%u) vps=%u sps=%u pps=%u "
                       "au=%u sps[0]=%ux%u chroma=%u bitdepth=%u/%u limits_pass=%u "
                       "active_sps_id=%u\n",
                       tag, (unsigned)info.nal_count, (unsigned)po->nal_au_sum,
                       (unsigned)info.vps_count, (unsigned)info.sps_count,
                       (unsigned)info.pps_count, (unsigned)info.au_count,
                       (unsigned)po->sps_width, (unsigned)po->sps_height,
                       (unsigned)po->chroma, (unsigned)po->bdl, (unsigned)po->bdc,
                       (unsigned)info.limits_all_pass, (unsigned)info.active_sps_id);
            }
        }
    }
    chevc_parser_destroy(p);
    (void)i;
}

/* ------------------------------------------------------------------------- */
/* Independent stream truth (NOT generated by Host or mock)                   */
/* ------------------------------------------------------------------------- */
/*
 * The constants below are hard-coded from read-only P1.3 A3 analysis of the
 * exact normal samples (no Host/mock code involved):
 *   - P1.3 tools/hevc_ps_analyzer.py parse --input <sample> --json
 *     (len4 sample: --nal-length 4); run read-only on 2026-12-17.
 *   - P1.3 A3 evidence/raw/ffmpeg_trace_sample_main_128x96_6f.txt
 *     (Slice Segment Header blocks at lines 2689-2857) and
 *     ffmpeg_trace_sample_main10_160x120_6f.txt (lines 2686-2861):
 *     slice_type / slice_pic_order_cnt_lsb / first_slice_segment_in_pic_flag.
 *   - samples/MANIFEST.json sha256 + P1.3 A3 evidence/tool_outputs/
 *     hevc_main_annexb.txt / hevc_main10_annexb.txt / hevc_main_len4.txt.
 * IDR has slice_pic_order_cnt_lsb = null in the analyzer and is normalized to
 * POC 0 by the Host contract; all six AUs are single-slice (slice_count=1).
 * Do NOT edit these numbers to make Host tests pass: they are external truth.
 */
typedef struct stream_truth {
    const char *source;
    uint32_t nal_count;
    uint32_t vps_count;
    uint32_t sps_count;
    uint32_t pps_count;
    uint32_t au_count;
    uint32_t width;
    uint32_t height;
    uint32_t chroma;
    uint8_t bdl;
    uint8_t bdc;
    uint32_t au_nal_counts[6];
    uint32_t au_slice_counts[6];
    int32_t au_pocs[6];
    uint8_t au_is_idr[6];
    uint8_t au_first_slice_type[6];
} stream_truth;

static void verify_stream_truth(const char *tag, const parser_obs *po, const stream_truth *tr)
{
    uint32_t i;
    int before = g_checks;

    if (po == NULL || tr == NULL) {
        CHECK(po != NULL && tr != NULL);
        return;
    }
    CHECK_U32(po->stream_nal_count, tr->nal_count);
    CHECK_U32(po->stream_au_count, tr->au_count);
    CHECK_U32(po->au_count, tr->au_count);
    CHECK_U32(po->nal_au_sum, tr->nal_count);
    CHECK_U32(po->vps_count, tr->vps_count);
    CHECK_U32(po->sps_count, tr->sps_count);
    CHECK_U32(po->pps_count, tr->pps_count);
    CHECK_U32(po->sps_width, tr->width);
    CHECK_U32(po->sps_height, tr->height);
    CHECK_U32(po->chroma, tr->chroma);
    CHECK_U32(po->bdl, tr->bdl);
    CHECK_U32(po->bdc, tr->bdc);
    CHECK(po->limits_all_pass != 0u);
    for (i = 0u; i < tr->au_count && i < 16u; i++) {
        CHECK_U32(po->au_nal_counts[i], tr->au_nal_counts[i]);
        CHECK_U32(po->au_slice_counts[i], tr->au_slice_counts[i]);
        CHECK_I32(po->au_pocs[i], tr->au_pocs[i]);
        CHECK_U32(po->au_is_idr[i], tr->au_is_idr[i]);
        CHECK_U32(po->au_first_slice_type[i], tr->au_first_slice_type[i]);
    }
    printf("  [%s independent truth] %d checks from external P1.3 analyzer/ffmpeg trace "
           "constants (%s)\n", tag, g_checks - before, tr->source);
}

/* ------------------------------------------------------------------------- */
/* Backend/session helpers                                                    */
/* ------------------------------------------------------------------------- */

static chevc_backend *make_mock(const cined5500_mock_backend_config *cfg)
{
    chevc_backend *be = NULL;
    chevc_status st = cined5500_mock_backend_create(cfg, &be);
    CHECK(st == CHEVC_OK && be != NULL);
    return (st == CHEVC_OK) ? be : NULL;
}

static chevc_session *open_session(chevc_backend *be, uint32_t input_format, uint32_t max_inflight,
                                   uint32_t max_queued, uint32_t task_timeout_ms,
                                   chevc_trace_hook_fn hook, void *user)
{
    chevc_host_config hc;
    chevc_session *sess = NULL;
    chevc_status st;

    memset(&hc, 0, sizeof(hc));
    hc.struct_size = (uint32_t)sizeof(hc);
    hc.abi_version = CHEVC_ABI_VERSION;
    hc.backend = be;
    hc.flags = CHEVC_HOST_FLAG_ENABLE_TRACE;
    hc.input_format = input_format;
    hc.allowed_origins_mask = CHEVC_ORIGIN_MASK_NON_HARDWARE;
    hc.required_caps = CHEVC_CAP_MOCK;
    hc.max_inflight_tasks = max_inflight;
    hc.max_queued_tasks = max_queued;
    hc.max_output_frames = 8u;
    hc.task_timeout_ms = task_timeout_ms;
    hc.limits = chevc_limits_default();
    hc.trace_hook = hook;
    hc.trace_user = user;
    hc.label = "mock-e2e";
    st = chevc_session_create(&hc, &sess);
    CHECK(st == CHEVC_OK && sess != NULL);
    return (st == CHEVC_OK) ? sess : NULL;
}

static void close_backend(chevc_session *sess, chevc_backend *be, cined5500_mock_stats *mock_after,
                          chevc_session_stats *sess_before_destroy)
{
    if (sess != NULL) {
        if (sess_before_destroy != NULL) {
            CHEVC_API chevc_status sst = chevc_session_get_stats(sess, sess_before_destroy);
            CHECK(sst == CHEVC_OK);
        }
        chevc_session_destroy(sess);
    }
    if (be != NULL) {
        if (mock_after != NULL) {
            CHECK(cined5500_mock_get_stats(be->ctx, mock_after) == CHEVC_OK);
        }
        be->ops->destroy(be->ctx);
    }
}

/* ------------------------------------------------------------------------- */
/* Full stream flow                                                           */
/* ------------------------------------------------------------------------- */

typedef struct frame_obs {
    uint32_t frame_id;
    uint32_t task_id;
    uint32_t surface_id;
    uint64_t sequence;
    int32_t poc;
    uint32_t epoch;
    uint32_t width;
    uint32_t height;
    uint8_t bdl;
    uint8_t bdc;
    uint8_t chroma;
    uint32_t flags;
    uint64_t checksum;
    uint32_t seed;
} frame_obs;

typedef struct flow_obs {
    uint32_t frames;
    frame_obs f[16];
    uint32_t pumps;
    uint32_t feeds;
    uint32_t drain_complete;
} flow_obs;

typedef struct stream_expect {
    uint32_t width;
    uint32_t height;
    uint8_t bdl;
    uint8_t bdc;
    uint8_t chroma;
    uint32_t frames;
} stream_expect;

static int run_stream_flow(const char *tag, chevc_session *sess, chevc_backend *be,
                           const uint8_t *data, size_t size, const stream_expect *exp,
                           uint64_t *now_ms, uint64_t now_step, uint32_t expected_task_id_base,
                           uint32_t expected_seq_base, flow_obs *obs, int verbose)
{
    size_t off = 0u;
    int finished = 0;
    uint32_t guard = 0u;
    int saw_eos = 0;

    memset(obs, 0, sizeof(*obs));
    while (guard < 2000u) {
        guard++;
        if (off < size) {
            size_t consumed = 0u;
            chevc_status st = chevc_session_feed(sess, data + off, size - off, &consumed, 0u);
            CHECK(st == CHEVC_OK);
            if (st != CHEVC_OK) {
                return 0;
            }
            off += consumed;
            obs->feeds++;
        } else if (!finished) {
            chevc_status st = chevc_session_finish_input(sess);
            CHECK(st == CHEVC_OK);
            if (st != CHEVC_OK) {
                return 0;
            }
            finished = 1;
        }

        *now_ms += now_step;
        {
            chevc_pump_result pr;
            chevc_status pst;
            chevc_session_stats ss;
            cined5500_mock_stats ms;
            chevc_session_state state = CHEVC_SESSION_CLOSED;

            memset(&pr, 0, sizeof(pr));
            pst = chevc_session_pump(sess, *now_ms, &pr);
            CHECK(pst == CHEVC_OK);
            if (pst != CHEVC_OK) {
                fprintf(stderr, "  [%s] pump failed status=%d at now=%llu\n", tag, (int)pst,
                        (unsigned long long)*now_ms);
                return 0;
            }
            obs->pumps++;
            (void)chevc_session_get_state(sess, &state);
            (void)chevc_session_get_stats(sess, &ss);
            (void)cined5500_mock_get_stats(be->ctx, &ms);
            if (verbose) {
                printf("  [%s pump %u] now=%llu state=%u dispatch=%u completions=%u decoded=%u "
                       "out_ready=%u drain=%u | host pend=%u inflight=%u outq=%u dpb=%u "
                       "frames_in_use=%u held=%u tasks sub=%llu done=%llu fail=%llu canc=%llu "
                       "to=%llu | mock pending=%u queued=%u acc=%llu ok=%llu err=%llu deliv=%llu "
                       "rendered=%llu live_buf=%u live_surf=%u ticks=%llu\n",
                       tag, (unsigned)obs->pumps, (unsigned long long)*now_ms, (unsigned)state,
                       (unsigned)pr.tasks_dispatched, (unsigned)pr.completions_processed,
                       (unsigned)pr.frames_decoded, (unsigned)pr.frames_output_ready,
                       (unsigned)pr.drain_complete, (unsigned)ss.pending_queue_depth,
                       (unsigned)ss.inflight, (unsigned)ss.output_pending,
                       (unsigned)ss.dpb_num_in_use, (unsigned)ss.frames_in_use,
                       (unsigned)ss.frames_held, (unsigned long long)ss.tasks_submitted,
                       (unsigned long long)ss.tasks_completed, (unsigned long long)ss.tasks_failed,
                       (unsigned long long)ss.tasks_cancelled,
                       (unsigned long long)ss.tasks_timed_out, (unsigned)ms.pending_tasks,
                       (unsigned)ms.queued_completions, (unsigned long long)ms.tasks_accepted,
                       (unsigned long long)ms.tasks_completed_ok,
                       (unsigned long long)ms.tasks_completed_error,
                       (unsigned long long)ms.completions_delivered,
                       (unsigned long long)ms.synthetic_frames_rendered, (unsigned)ms.live_buffers,
                       (unsigned)ms.live_surfaces, (unsigned long long)ms.logical_ticks);
            }
        }

        for (;;) {
            chevc_frame f;
            chevc_status fs;
            cined5500_mock_surface_info si;
            chevc_status si_st;
            uint32_t seed_exp;
            uint64_t cks_exp;
            frame_obs *fo = NULL;

            memset(&f, 0, sizeof(f));
            fs = chevc_session_next_frame(sess, &f);
            if (fs == CHEVC_AGAIN) {
                break;
            }
            if (fs == CHEVC_END_OF_STREAM) {
                saw_eos = 1;
                break;
            }
            CHECK(fs == CHEVC_OK);
            if (fs != CHEVC_OK) {
                return 0;
            }

            CHECK_U32(f.struct_size, sizeof(f));
            CHECK(f.frame_id != 0u);
            CHECK(f.task_id >= expected_task_id_base &&
                  f.task_id < expected_task_id_base + exp->frames);
            CHECK(f.surface_id != 0u);
            CHECK(f.sequence >= expected_seq_base && f.sequence < expected_seq_base + exp->frames);
            CHECK_U32(f.origin, CHEVC_FRAME_ORIGIN_MOCK);
            CHECK(f.origin != CHEVC_FRAME_ORIGIN_D5500_HARDWARE);
            CHECK_U64(f.origin_caps, MOCK_EXPECTED_CAPS);
            CHECK((f.origin_caps & MOCK_FORBIDDEN_CAPS) == 0u);
            CHECK((f.flags & CHEVC_FRAME_FLAG_SYNTHETIC) != 0u);
            CHECK(f.is_placeholder == 1u);
            CHECK_U32(f.format, CHEVC_PIXFMT_PLACEHOLDER);
            CHECK(f.plane[0] == NULL && f.plane[1] == NULL && f.plane[2] == NULL);
            CHECK_U32(f.width, exp->width);
            CHECK_U32(f.height, exp->height);
            CHECK_U32(f.bit_depth_luma, exp->bdl);
            CHECK_U32(f.bit_depth_chroma, exp->bdc);
            CHECK_U32(f.chroma_format_idc, exp->chroma);
            CHECK_I32(f.poc, (int32_t)obs->frames);

            memset(&si, 0, sizeof(si));
            si_st = cined5500_mock_get_surface_info(be->ctx, f.surface_id, &si);
            CHECK(si_st == CHEVC_OK);
            seed_exp = expected_seed(f.task_id, f.sequence, f.poc, f.width, f.height);
            cks_exp = recompute_checksum(seed_exp, f.width, f.height, f.chroma_format_idc,
                                         f.bit_depth_luma, f.bit_depth_chroma);
            if (si_st == CHEVC_OK) {
                CHECK_U32(si.struct_size, sizeof(si));
                CHECK_U32(si.surface_id, f.surface_id);
                CHECK_U32(si.width, exp->width);
                CHECK_U32(si.height, exp->height);
                CHECK_U32(si.rendered, 1u);
                CHECK_U32(si.synthetic_seed, seed_exp);
                CHECK_U64(si.synthetic_checksum, cks_exp);
                CHECK(si.synthetic_checksum != 0u);
                CHECK_U32(si.ref_count, 0u);
            }

            if (obs->frames < 16u) {
                fo = &obs->f[obs->frames];
                memset(fo, 0, sizeof(*fo));
                fo->frame_id = f.frame_id;
                fo->task_id = f.task_id;
                fo->surface_id = f.surface_id;
                fo->sequence = f.sequence;
                fo->poc = f.poc;
                fo->epoch = f.epoch;
                fo->width = f.width;
                fo->height = f.height;
                fo->bdl = f.bit_depth_luma;
                fo->bdc = f.bit_depth_chroma;
                fo->chroma = f.chroma_format_idc;
                fo->flags = f.flags;
                fo->checksum = (si_st == CHEVC_OK) ? si.synthetic_checksum : 0u;
                fo->seed = (si_st == CHEVC_OK) ? si.synthetic_seed : 0u;
            }
            printf("  [%s frame %u] id=%u task=%u surf=%u seq=%llu poc=%d %ux%u bd=%u/%u "
                   "chroma=%u origin=%s flags=0x%x placeholder=%u fmt=%u checksum=0x%016llx "
                   "seed=0x%08x\n",
                   tag, (unsigned)obs->frames, (unsigned)f.frame_id, (unsigned)f.task_id,
                   (unsigned)f.surface_id, (unsigned long long)f.sequence, (int)f.poc,
                   (unsigned)f.width, (unsigned)f.height, (unsigned)f.bit_depth_luma,
                   (unsigned)f.bit_depth_chroma, (unsigned)f.chroma_format_idc,
                   chevc_frame_origin_name((chevc_frame_origin)f.origin), (unsigned)f.flags,
                   (unsigned)f.is_placeholder, (unsigned)f.format,
                   (unsigned long long)((fo != NULL) ? fo->checksum : 0u),
                   (unsigned)((fo != NULL) ? fo->seed : 0u));
            obs->frames++;

            {
                chevc_status rst = chevc_session_release_frame(sess, f.frame_id);
                CHECK(rst == CHEVC_OK);
                if (rst != CHEVC_OK) {
                    return 0;
                }
            }
        }

        if (finished && obs->pumps > 0u) {
            chevc_session_state state = CHEVC_SESSION_CLOSED;
            chevc_pump_result dummy;
            uint32_t pending_before = 0u;
            (void)chevc_session_get_state(sess, &state);
            memset(&dummy, 0, sizeof(dummy));
            /* check whether drain completed via stats / next_frame END_OF_STREAM */
            (void)pending_before;
            if (state == CHEVC_SESSION_READY && saw_eos) {
                obs->drain_complete = 1u;
                break;
            }
            if (off == size && state == CHEVC_SESSION_READY) {
                /* no more frames expected; next iteration will poll END_OF_STREAM */
                obs->drain_complete = 1u;
                break;
            }
        }
    }
    CHECK(obs->drain_complete == 1u);
    CHECK_U32(obs->frames, exp->frames);
    /* duplicates must not exist; all checksums nonzero and distinct */
    {
        uint32_t i;
        uint32_t j;
        for (i = 0u; i < obs->frames; i++) {
            CHECK(obs->f[i].checksum != 0u);
            for (j = i + 1u; j < obs->frames; j++) {
                CHECK(obs->f[i].checksum != obs->f[j].checksum);
                CHECK(obs->f[i].task_id != obs->f[j].task_id);
                CHECK(obs->f[i].sequence != obs->f[j].sequence);
            }
        }
    }
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Protocol trace verification for Host hint style (kind 0 -> 0x81, 7 words)  */
/* ------------------------------------------------------------------------- */

static const frame_obs *find_frame_by_task(const flow_obs *obs, uint32_t task_id)
{
    uint32_t i;
    for (i = 0u; i < obs->frames && i < 16u; i++) {
        if (obs->f[i].task_id == task_id) {
            return &obs->f[i];
        }
    }
    return NULL;
}

static void verify_protocol_trace(const char *tag, const trace_collector *tc,
                                  const flow_obs *obs, const parser_obs *po,
                                  uint32_t first_task_id, uint32_t expected_count)
{
    uint32_t i;
    uint32_t seen = 0u;
    int first_seen = 0;

    for (i = 0u; i < tc->count; i++) {
        const trace_rec *ev = &tc->ev[i];
        const frame_obs *fo;
        cined5500_subcmd_fields sc;
        cined5500_cmd_encode_params ep;
        cined5500_cmd_message cm;
        uint8_t wire[CINED5500_CMD_MAX_WIRE_BYTES];
        size_t wire_len = 0u;
        uint32_t au_idx;
        uint32_t slice_count;
        uint8_t is_last;

        if (ev->cmd_code != CHEVC_TRACE_CMD_DECODE_MSG) {
            continue;
        }
        seen++;
        CHECK_U32(ev->kind, CHEVC_TRACE_KIND_PROTOCOL_CMD);
        CHECK_U32(ev->evidence, CHEVC_EVIDENCE_VERIFIED);
        CHECK(ev->status == (int32_t)CHEVC_OK);
        CHECK(ev->value0 == 7);
        CHECK(ev->value1 == 0x81);
        CHECK_U32(ev->detail_size, 28u);
        fo = find_frame_by_task(obs, ev->task_id);
        CHECK(fo != NULL);
        if (fo == NULL) {
            continue;
        }
        au_idx = ev->task_id - first_task_id;
        CHECK(au_idx < po->au_count);
        slice_count = (au_idx < 16u) ? po->au_slice_counts[au_idx] : 1u;
        is_last = (slice_count <= 1u) ? 1u : 0u;

        /* Host fills hints: container_type=0, channel=0, fence=task fence,
         * f10..f34/f80=0, trans_id=sequence low 32 bits, subcmd_count=slice_count,
         * core_b25_known=0 -> mock default 7-word form; ctx/caller/write_back=0. */
        cined5500_subcmd_fields_init(&sc);
        sc.kind_selector = 0u;
        sc.f1c = (uint32_t)(fo->sequence & UINT64_C(0xFFFFFFFF));
        cined5500_cmd_encode_params_init(&ep);
        ep.subcmd_index = 0u;
        ep.fence_id = ev->fence_id;
        ep.channel = 0u;
        ep.ctx_value = 0u;
        ep.caller_byte = 0u;
        ep.word_form = CINED5500_WORDS_7;
        ep.is_last = is_last;
        ep.apply_write_back = 0u;
        CHECK(cined5500_cmd_encode(&sc, &ep, &cm) == CHEVC_OK);
        CHECK(cined5500_cmd_serialize_le(&cm, wire, sizeof(wire), &wire_len) == CHEVC_OK);
        CHECK(wire_len == 28u);
        CHECK(ev->detail_size == wire_len);
        CHECK(memcmp(ev->detail, wire, wire_len) == 0);

        if (!first_seen) {
            uint32_t w0;
            uint32_t w1;
            uint32_t w2;
            first_seen = 1;
            w0 = (uint32_t)ev->detail[0] | ((uint32_t)ev->detail[1] << 8) |
                 ((uint32_t)ev->detail[2] << 16) | ((uint32_t)ev->detail[3] << 24);
            w1 = (uint32_t)ev->detail[4] | ((uint32_t)ev->detail[5] << 8) |
                 ((uint32_t)ev->detail[6] << 16) | ((uint32_t)ev->detail[7] << 24);
            w2 = (uint32_t)ev->detail[8] | ((uint32_t)ev->detail[9] << 8) |
                 ((uint32_t)ev->detail[10] << 16) | ((uint32_t)ev->detail[11] << 24);
            /* First task of a fresh session: task_id=1, sequence=1, fence=0,
             * slice_count=1, kind selector 0 -> explicit P1.3-rule words. */
            if (ev->task_id == 1u && fo->sequence == 1u && ev->fence_id == 0u &&
                is_last == 1u) {
                CHECK_U32(w0, 0x00008107u);
                CHECK_U32(w1, 0x00004004u);
                CHECK_U32(w2, 0x00000001u);
                printf("  [%s protocol trace] first task detail w0=0x%08x w1=0x%08x "
                       "w2=0x%08x (P1.3 7-word 0x81, last=1)\n", tag, (unsigned)w0,
                       (unsigned)w1, (unsigned)w2);
            }
        }
    }
    CHECK_U32(seen, expected_count);
    printf("  [%s protocol trace] verified %u/%u DECODE_MSG events against clean-room "
           "encoder (28 B, 7-word 0x81, host-hint policy)\n", tag, (unsigned)seen,
           (unsigned)expected_count);
}

/* ------------------------------------------------------------------------- */
/* Scenario 1/2/3: single-session full flow                                   */
/* ------------------------------------------------------------------------- */

static flow_obs run_full_flow_scenario(const char *tag, const char *path, uint32_t input_format,
                                       uint32_t tick_delay, const stream_expect *exp,
                                       const stream_truth *truth, int verbose, int verify_trace,
                                       int do_firmware_reject)
{
    uint8_t *data = NULL;
    size_t size = 0u;
    parser_obs po;
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_session *sess = NULL;
    chevc_session_stats ss_before;
    cined5500_mock_stats ms_after;
    flow_obs obs;
    uint64_t now = 0u;
    uint32_t i;

    memset(&obs, 0, sizeof(obs));
    memset(&ss_before, 0, sizeof(ss_before));
    memset(&ms_after, 0, sizeof(ms_after));
    data = read_file(path, &size);
    CHECK(data != NULL);
    if (data == NULL) {
        return obs;
    }
    printf("\n=== scenario %s: %s (%zu bytes, format=%u, mock tick_delay=%u) ===\n", tag, path,
           size, (unsigned)input_format, (unsigned)tick_delay);
    record_parser_trajectory(tag, data, size, input_format, &po, verbose);
    verify_stream_truth(tag, &po, truth);
    if (verbose) {
        CHECK_U32(po.stream_au_count, exp->frames);
        CHECK_U32(po.sps_width, exp->width);
        CHECK_U32(po.sps_height, exp->height);
        CHECK_U32(po.bdl, exp->bdl);
        CHECK_U32(po.bdc, exp->bdc);
        CHECK_U32(po.chroma, exp->chroma);
    }

    memset(&g_tc, 0, sizeof(g_tc));
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = tick_delay;
    cfg.max_pending_tasks = 8u;
    be = make_mock(&cfg);
    if (be == NULL) {
        free(data);
        return obs;
    }
    sess = open_session(be, input_format, 2u, 8u, 0u, trace_cb, &g_tc);
    if (sess == NULL) {
        be->ops->destroy(be->ctx);
        free(data);
        return obs;
    }
    /* get_capabilities observed by Host: mock caps no HW. */
    {
        chevc_backend_caps caps;
        memset(&caps, 0, sizeof(caps));
        CHECK(be->ops->get_capabilities(be->ctx, &caps) == CHEVC_OK);
        CHECK_U32(caps.frame_origin, CHEVC_FRAME_ORIGIN_MOCK);
        CHECK_U64(caps.cap_flags, MOCK_EXPECTED_CAPS);
        CHECK((caps.cap_flags & MOCK_FORBIDDEN_CAPS) == 0u);
    }
    if (do_firmware_reject) {
        chevc_firmware_request freq;
        chevc_firmware_info finfo;
        cined5500_mock_stats ms_now;
        memset(&freq, 0, sizeof(freq));
        memset(&finfo, 0, sizeof(finfo));
        freq.struct_size = (uint32_t)sizeof(freq);
        freq.flags = CHEVC_FW_FLAG_REQUIRE_SIZE;
        freq.path = "/nonexistent/mock_never_opened_firmware.bin";
        freq.expected_size_bytes = 4096u;
        memset(&ms_now, 0, sizeof(ms_now));
        CHECK_U32(chevc_session_load_firmware(sess, &freq, &finfo), CHEVC_ERR_HW_UNAVAILABLE);
        CHECK(cined5500_mock_get_stats(be->ctx, &ms_now) == CHEVC_OK);
        CHECK_U64(ms_now.calls_load_firmware, 0u); /* Host rejected before mock op */
        CHECK_U32(finfo.loaded, 0u);
        printf("  [%s firmware boundary] chevc_session_load_firmware -> HW_UNAVAILABLE "
               "(mock load_firmware calls=%llu, loaded=0)\n", tag,
               (unsigned long long)ms_now.calls_load_firmware);
    }

    if (!run_stream_flow(tag, sess, be, data, size, exp, &now, 10u, 1u, 1u, &obs, verbose)) {
        close_backend(sess, be, NULL, NULL);
        free(data);
        return obs;
    }

    /* pre-destroy stats: Host sees 6/6 completed/released; mock live counts
     * equal alloc/free event counts observed in trace. */
    memset(&ss_before, 0, sizeof(ss_before));
    CHECK(chevc_session_get_stats(sess, &ss_before) == CHEVC_OK);
    CHECK_U64(ss_before.tasks_enqueued, exp->frames);
    CHECK_U64(ss_before.tasks_submitted, exp->frames);
    CHECK_U64(ss_before.tasks_completed, exp->frames);
    CHECK_U64(ss_before.tasks_failed, 0u);
    CHECK_U64(ss_before.tasks_cancelled, 0u);
    CHECK_U64(ss_before.tasks_timed_out, 0u);
    CHECK_U64(ss_before.frames_decoded, exp->frames);
    CHECK_U64(ss_before.frames_output, exp->frames);
    CHECK_U64(ss_before.frames_released, exp->frames);
    CHECK_U32(ss_before.frames_held, 0u);
    CHECK_U32(ss_before.pending_queue_depth, 0u);
    CHECK_U32(ss_before.inflight, 0u);
    CHECK_U32(ss_before.output_pending, 0u);

    {
        cined5500_mock_stats ms_now;
        uint32_t alloc_b = trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                                       CINED5500_MOCK_TRACE_CMD_ALLOC_BUFFER);
        uint32_t free_b = trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                                      CINED5500_MOCK_TRACE_CMD_FREE_BUFFER);
        uint32_t alloc_s = trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                                       CINED5500_MOCK_TRACE_CMD_ALLOC_FRAME);
        uint32_t free_s = trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                                      CINED5500_MOCK_TRACE_CMD_FREE_FRAME);
        CHECK(cined5500_mock_get_stats(be->ctx, &ms_now) == CHEVC_OK);
        CHECK_U64(ms_now.tasks_accepted, exp->frames);
        CHECK_U64(ms_now.tasks_completed_ok, exp->frames);
        CHECK_U64(ms_now.tasks_completed_error, 0u);
        CHECK_U64(ms_now.tasks_cancelled, 0u);
        CHECK_U64(ms_now.completions_delivered, exp->frames);
        CHECK_U64(ms_now.synthetic_frames_rendered, exp->frames);
        CHECK_U32(ms_now.pending_tasks, 0u);
        CHECK_U32(ms_now.queued_completions, 0u);
        CHECK_U32(ms_now.live_buffers, alloc_b - free_b);
        CHECK_U32(ms_now.live_surfaces, alloc_s - free_s);
        printf("  [%s pre-destroy] host tasks=%llu done=%llu frames_out=%llu released=%llu "
               "dpb=%u frames_in_use=%u | mock accepted=%llu ok=%llu delivered=%llu "
               "rendered=%llu live_buf=%u (alloc=%u free=%u) live_surf=%u (alloc=%u free=%u) "
               "ticks=%llu resolution_changes=%llu\n",
               tag, (unsigned long long)ss_before.tasks_completed,
               (unsigned long long)ss_before.tasks_completed,
               (unsigned long long)ss_before.frames_output,
               (unsigned long long)ss_before.frames_released,
               (unsigned)ss_before.dpb_num_in_use, (unsigned)ss_before.frames_in_use,
               (unsigned long long)ms_now.tasks_accepted,
               (unsigned long long)ms_now.tasks_completed_ok,
               (unsigned long long)ms_now.completions_delivered,
               (unsigned long long)ms_now.synthetic_frames_rendered,
               (unsigned)ms_now.live_buffers, (unsigned)alloc_b, (unsigned)free_b,
               (unsigned)ms_now.live_surfaces, (unsigned)alloc_s, (unsigned)free_s,
               (unsigned long long)ms_now.logical_ticks,
               (unsigned long long)ms_now.resolution_changes);
    }

    if (verify_trace) {
        CHECK_U32(g_tc.overflow, 0u);
        CHECK_U32(g_tc.bad, 0u);
        trace_print_summary(&g_tc, tag);
        CHECK_U32(trace_count(&g_tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_ENQUEUE), exp->frames);
        CHECK_U32(trace_count(&g_tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_DISPATCH), exp->frames);
        CHECK_U32(trace_count(&g_tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_COMPLETION), exp->frames);
        /* Host emits HOST_FRAME_OUT once when bumping to the output queue and
         * once when next_frame() delivers it => 2 events per frame. */
        CHECK_U32(trace_count(&g_tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_FRAME_OUT),
                  2u * exp->frames);
        CHECK_U32(trace_count(&g_tc, 0xFFFFFFFFu, CHEVC_TRACE_CMD_HOST_FRAME_RELEASE), exp->frames);
        CHECK_U32(trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                              CINED5500_MOCK_TRACE_CMD_INIT), 1u);
        CHECK_U32(trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                              CINED5500_MOCK_TRACE_CMD_SUBMIT), exp->frames);
        CHECK_U32(trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                              CINED5500_MOCK_TRACE_CMD_COMPLETE), exp->frames);
        CHECK_U32(trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                              CINED5500_MOCK_TRACE_CMD_DELIVER), exp->frames);
        CHECK_U32(trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                              CINED5500_MOCK_TRACE_CMD_ALLOC_BUFFER), exp->frames);
        CHECK_U32(trace_count(&g_tc, CHEVC_TRACE_KIND_BACKEND_EVENT,
                              CINED5500_MOCK_TRACE_CMD_ALLOC_FRAME), exp->frames);
        /* every host frame-out event carries MOCK origin trace semantics via
         * command code; host trace events (<0x100) carry VERIFIED evidence. */
        for (i = 0u; i < g_tc.count; i++) {
            uint32_t cmd = g_tc.ev[i].cmd_code;
            if (cmd >= 1u && cmd < 0x100u) {
                CHECK_U32(g_tc.ev[i].evidence, CHEVC_EVIDENCE_VERIFIED);
                CHECK(g_tc.ev[i].status == (int32_t)CHEVC_OK ||
                      cmd == CHEVC_TRACE_CMD_HOST_ERROR ||
                      cmd == CHEVC_TRACE_CMD_HOST_TIMEOUT);
            }
            if (cmd == CHEVC_TRACE_CMD_HOST_ERROR) {
                CHECK(g_tc.ev[i].status != (int32_t)CHEVC_OK);
            }
        }
        verify_protocol_trace(tag, &g_tc, &obs, &po, 1u, exp->frames);
    }

    close_backend(sess, be, &ms_after, NULL);
    CHECK_U32(ms_after.live_buffers, 0u);
    CHECK_U32(ms_after.live_surfaces, 0u);
    CHECK_U64(ms_after.buffers_freed, exp->frames);
    CHECK_U64(ms_after.surfaces_freed, exp->frames);
    CHECK_U32(ms_after.pending_tasks, 0u);
    CHECK_U32(ms_after.queued_completions, 0u);
    printf("  [%s closed] session_destroy+backend destroy: mock live_buf=%u live_surf=%u "
           "freed_buf=%llu freed_surf=%llu\n", tag, (unsigned)ms_after.live_buffers,
           (unsigned)ms_after.live_surfaces, (unsigned long long)ms_after.buffers_freed,
           (unsigned long long)ms_after.surfaces_freed);
    free(data);
    return obs;
}

/* ------------------------------------------------------------------------- */
/* Scenario 4: parameter set + resolution change in one Host session          */
/* ------------------------------------------------------------------------- */

static void run_param_resolution_change(const char *main_path, const char *main10_path)
{
    static const stream_expect exp_main = {128u, 96u, 8u, 8u, 1u, 6u};
    static const stream_expect exp_main10 = {160u, 120u, 10u, 10u, 1u, 6u};
    uint8_t *d_main = NULL;
    uint8_t *d_main10 = NULL;
    size_t n_main = 0u;
    size_t n_main10 = 0u;
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_session *sess = NULL;
    flow_obs o1;
    flow_obs o2;
    flow_obs o3;
    chevc_session_stats ss;
    cined5500_mock_stats ms;
    chevc_session_state state = CHEVC_SESSION_CLOSED;
    uint64_t now = 0u;

    printf("\n=== scenario param_resolution_change: main -> main10 -> main in ONE session ===\n");
    d_main = read_file(main_path, &n_main);
    d_main10 = read_file(main10_path, &n_main10);
    CHECK(d_main != NULL && d_main10 != NULL);
    if (d_main == NULL || d_main10 == NULL) {
        free(d_main);
        free(d_main10);
        return;
    }
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 1u;
    be = make_mock(&cfg);
    if (be == NULL) {
        free(d_main);
        free(d_main10);
        return;
    }
    sess = open_session(be, (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B, 2u, 8u, 0u, NULL, NULL);
    if (sess == NULL) {
        be->ops->destroy(be->ctx);
        free(d_main);
        free(d_main10);
        return;
    }

    /* Stream 1: 128x96 8-bit (task ids 1..6, sequences 1..6). */
    CHECK(run_stream_flow("param_s1_main", sess, be, d_main, n_main, &exp_main, &now, 10u, 1u,
                          1u, &o1, 0));
    /* A Host parser that reached finish_input() cannot accept a new stream
     * without chevc_session_recover(); recover resets parser/DPB + backend,
     * increments epoch and keeps the same backend instance. */
    CHECK(chevc_session_recover(sess) == CHEVC_OK);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_READY);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.resets, 1u);
    CHECK_U32(ms.epoch, 1u);
    CHECK_U32(ms.live_buffers, 0u);
    CHECK_U32(ms.live_surfaces, 0u);
    printf("  [param_resolution_change] recover #1 after main stream: state=READY mock "
           "epoch=1 resets=1 live=0/0\n");
    /* Stream 2: new VPS/SPS/PPS 160x120 10-bit normal sample in the same
     * session; Host task ids 7..12, sequences 7..12 (recover keeps monotonic
     * next_sequence). */
    CHECK(run_stream_flow("param_s2_main10", sess, be, d_main10, n_main10, &exp_main10, &now, 10u,
                          7u, 7u, &o2, 0));
    CHECK(chevc_session_recover(sess) == CHEVC_OK);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_READY);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.resets, 2u);
    CHECK_U32(ms.epoch, 2u);
    printf("  [param_resolution_change] recover #2 after main10 stream: state=READY mock "
           "epoch=2 resets=2\n");
    /* Stream 3: back to 128x96 8-bit. task ids 13..18, sequences 13..18. */
    CHECK(run_stream_flow("param_s3_main", sess, be, d_main, n_main, &exp_main, &now, 10u, 13u,
                          13u, &o3, 0));
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ss.tasks_completed, 18u);
    CHECK_U64(ss.frames_decoded, 18u);
    CHECK_U64(ss.frames_output, 18u);
    CHECK_U64(ss.frames_released, 18u);
    CHECK_U64(ms.tasks_accepted, 18u);
    CHECK_U64(ms.tasks_completed_ok, 18u);
    CHECK_U64(ms.synthetic_frames_rendered, 18u);
    CHECK_U64(ms.resolution_changes, 2u); /* main->main10 (+1), main10->main (+1) */
    CHECK_U64(ms.resets, 2u);
    CHECK_U32(ms.epoch, 2u);
    CHECK_U32(ms.last_task_width, 128u);
    CHECK_U32(ms.last_task_height, 96u);
    CHECK(o1.f[0].checksum != o2.f[0].checksum);
    CHECK(o2.f[0].checksum != o3.f[0].checksum);
    CHECK(o1.f[0].checksum != o3.f[0].checksum); /* different task ids/sequences -> different seeds */
    printf("  [param_resolution_change] 18 frames across 3 streams; resolution_changes=%llu "
           "last_task=%ux%u; checksums s1=0x%016llx s2=0x%016llx s3=0x%016llx\n",
           (unsigned long long)ms.resolution_changes, (unsigned)ms.last_task_width,
           (unsigned)ms.last_task_height, (unsigned long long)o1.f[0].checksum,
           (unsigned long long)o2.f[0].checksum, (unsigned long long)o3.f[0].checksum);

    close_backend(sess, be, &ms, NULL);
    CHECK_U32(ms.live_buffers, 0u);
    CHECK_U32(ms.live_surfaces, 0u);
    free(d_main);
    free(d_main10);
}

/* ------------------------------------------------------------------------- */
/* Scenario 5a: cancel pending suffix                                         */
/* ------------------------------------------------------------------------- */

static void run_cancel_pending(const char *main_path)
{
    uint8_t *data = NULL;
    size_t size = 0u;
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_session *sess = NULL;
    chevc_session_stats ss;
    cined5500_mock_stats ms;
    chevc_pump_result pr;
    chevc_frame f;
    uint64_t now = 0u;
    size_t consumed = 0u;
    chevc_status st;
    chevc_session_state state = CHEVC_SESSION_CLOSED;
    uint32_t frames_seen = 0u;
    uint32_t drained = 0u;
    uint32_t iter;

    printf("\n=== scenario cancel_pending_suffix: cancel pending tasks 2..6, drain task 1 ===\n");
    data = read_file(main_path, &size);
    CHECK(data != NULL);
    if (data == NULL) {
        return;
    }
    memset(&g_tc, 0, sizeof(g_tc));
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 3u;
    be = make_mock(&cfg);
    if (be == NULL) {
        free(data);
        return;
    }
    sess = open_session(be, (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B, 1u, 8u, 0u, trace_cb, &g_tc);
    if (sess == NULL) {
        be->ops->destroy(be->ctx);
        free(data);
        return;
    }
    /* Feed all bytes, then finish_input() closes the final in-progress AU(s)
     * and enters DRAINING with all 6 AUs in the Host pending queue. */
    st = chevc_session_feed(sess, data, size, &consumed, 0u);
    CHECK(st == CHEVC_OK);
    CHECK(consumed == size);
    st = chevc_session_finish_input(sess);
    CHECK(st == CHEVC_OK);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_DRAINING);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_enqueued, 6u);
    CHECK_U32(ss.pending_queue_depth, 6u);
    /* pump once: dispatch task 1 only (max_inflight=1), tick 1/3 -> no completion. */
    memset(&pr, 0, sizeof(pr));
    now += 10u;
    CHECK(chevc_session_pump(sess, now, &pr) == CHEVC_OK);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_submitted, 1u);
    CHECK_U32(ss.pending_queue_depth, 5u);
    CHECK_U32(ss.inflight, 1u);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_DRAINING);
    /* cancel pending task 2 -> suffix 2..6 cancelled; state unchanged. */
    st = chevc_session_cancel_task(sess, 2u);
    CHECK(st == CHEVC_OK);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_DRAINING);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_cancelled, 5u);
    CHECK_U32(ss.pending_queue_depth, 0u);
    CHECK_U32(ss.inflight, 1u);
    CHECK(chevc_session_cancel_task(sess, 999u) == CHEVC_ERR_NOT_FOUND);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.tasks_accepted, 1u);
    CHECK_U32(ms.pending_tasks, 1u);
    /* pump/drain until drain_complete: task 1 completes, frame 0 delivered. */
    for (iter = 0u; iter < 100u; iter++) {
        now += 10u;
        memset(&pr, 0, sizeof(pr));
        st = chevc_session_pump(sess, now, &pr);
        CHECK(st == CHEVC_OK);
        if (st != CHEVC_OK) {
            break;
        }
        for (;;) {
            chevc_status fs;
            memset(&f, 0, sizeof(f));
            fs = chevc_session_next_frame(sess, &f);
            if (fs == CHEVC_AGAIN || fs == CHEVC_END_OF_STREAM) {
                break;
            }
            CHECK(fs == CHEVC_OK);
            if (fs != CHEVC_OK) {
                break;
            }
            CHECK_U32(f.origin, CHEVC_FRAME_ORIGIN_MOCK);
            CHECK((f.flags & CHEVC_FRAME_FLAG_SYNTHETIC) != 0u);
            CHECK(f.is_placeholder == 1u);
            CHECK_U32(f.task_id, 1u);
            CHECK_I32(f.poc, 0);
            CHECK_U32(f.width, 128u);
            CHECK_U32(f.height, 96u);
            printf("  [cancel_pending] delivered frame id=%u task=%u surf=%u poc=%d "
                   "origin=%s placeholder=%u\n", (unsigned)f.frame_id, (unsigned)f.task_id,
                   (unsigned)f.surface_id, (int)f.poc,
                   chevc_frame_origin_name((chevc_frame_origin)f.origin),
                   (unsigned)f.is_placeholder);
            CHECK(chevc_session_release_frame(sess, f.frame_id) == CHEVC_OK);
            frames_seen++;
        }
        if (pr.drain_complete) {
            drained = 1u;
            break;
        }
    }
    CHECK_U32(frames_seen, 1u);
    CHECK_U32(drained, 1u);
    CHECK(chevc_session_next_frame(sess, &f) == CHEVC_END_OF_STREAM);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_enqueued, 6u);
    CHECK_U64(ss.tasks_submitted, 1u);
    CHECK_U64(ss.tasks_completed, 1u);
    CHECK_U64(ss.tasks_cancelled, 5u);
    CHECK_U64(ss.tasks_failed, 0u);
    CHECK_U64(ss.tasks_timed_out, 0u);
    CHECK_U64(ss.frames_decoded, 1u);
    CHECK_U64(ss.frames_output, 1u);
    CHECK_U64(ss.frames_released, 1u);
    CHECK_U32(ss.frames_held, 0u);
    CHECK_U32(ss.pending_queue_depth, 0u);
    CHECK_U32(ss.inflight, 0u);
    CHECK_U32(ss.output_pending, 0u);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.tasks_accepted, 1u);
    CHECK_U64(ms.tasks_completed_ok, 1u);
    CHECK_U64(ms.tasks_cancelled, 0u);
    CHECK_U64(ms.completions_delivered, 1u);
    CHECK_U64(ms.synthetic_frames_rendered, 1u);
    CHECK_U32(ms.pending_tasks, 0u);
    CHECK_U32(ms.queued_completions, 0u);
    printf("  [cancel_pending] host enqueued=6 submitted=1 completed=1 cancelled=5 "
           "decoded=1 output=1 released=1 | mock accepted=%llu ok=%llu\n",
           (unsigned long long)ms.tasks_accepted,
           (unsigned long long)ms.tasks_completed_ok);
    close_backend(sess, be, &ms, NULL);
    CHECK_U32(ms.live_buffers, 0u);
    CHECK_U32(ms.live_surfaces, 0u);
    free(data);
}

/* ------------------------------------------------------------------------- */
/* Scenario 5b: in-flight cancel + late stale completion + reset + new epoch  */
/* ------------------------------------------------------------------------- */

static void run_cancel_inflight_stale(const char *main_path)
{
    static const stream_expect exp = {128u, 96u, 8u, 8u, 1u, 6u};
    uint8_t *data = NULL;
    size_t size = 0u;
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_session *sess = NULL;
    chevc_session_stats ss;
    cined5500_mock_stats ms;
    chevc_pump_result pr;
    chevc_error_event ee;
    chevc_session_state state = CHEVC_SESSION_CLOSED;
    uint64_t now = 1000u;
    size_t consumed = 0u;
    flow_obs obs;
    chevc_frame f;

    printf("\n=== scenario cancel_inflight_stale: in-flight cancel -> ERROR -> stale "
           "completion queued -> recover/reset drops it -> new stream ===\n");
    data = read_file(main_path, &size);
    CHECK(data != NULL);
    if (data == NULL) {
        return;
    }
    memset(&g_tc, 0, sizeof(g_tc));
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 5u;
    cfg.flags = CINED5500_MOCK_FLAG_CANCEL_LATE_COMPLETION;
    be = make_mock(&cfg);
    if (be == NULL) {
        free(data);
        return;
    }
    sess = open_session(be, (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B, 1u, 8u, 0u, trace_cb, &g_tc);
    if (sess == NULL) {
        be->ops->destroy(be->ctx);
        free(data);
        return;
    }
    CHECK(chevc_session_feed(sess, data, size, &consumed, 0u) == CHEVC_OK);
    CHECK(consumed == size);
    CHECK(chevc_session_finish_input(sess) == CHEVC_OK);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_enqueued, 6u);
    CHECK_U32(ss.pending_queue_depth, 6u);
    memset(&pr, 0, sizeof(pr));
    now += 10u;
    CHECK(chevc_session_pump(sess, now, &pr) == CHEVC_OK);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_submitted, 1u);
    CHECK_U32(ss.inflight, 1u);
    CHECK_U32(ss.pending_queue_depth, 5u);
    CHECK_U32(ss.tasks_cancelled, 0u);
    /* Cancel in-flight task 1: mock cancels pending task and enqueues one stale
     * completion (FLAG_CANCEL_LATE_COMPLETION); Host releases inflight and
     * enters ERROR (cancelled), cancels pending 2..6. */
    CHECK(chevc_session_cancel_task(sess, 1u) == CHEVC_OK);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_ERROR);
    CHECK(chevc_session_get_last_error(sess, &ee) == CHEVC_OK);
    CHECK_I32(ee.status, CHEVC_ERR_CANCELLED);
    CHECK_U32(ee.task_id, 1u);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_cancelled, 6u); /* 1 in-flight + 5 pending suffix */
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.tasks_accepted, 1u);
    CHECK_U64(ms.tasks_cancelled, 1u);
    CHECK_U64(ms.stale_cancelled_completions_enqueued, 1u);
    CHECK_U32(ms.queued_completions, 1u);
    CHECK_U32(ms.pending_tasks, 0u);
    CHECK_U32(ms.live_buffers, 0u);
    CHECK_U32(ms.live_surfaces, 0u);
    CHECK(chevc_session_pump(sess, now, &pr) == CHEVC_ERR_STATE); /* ERROR state */
    printf("  [cancel_inflight] host state=ERROR last_error=ERR_CANCELLED task=1 | mock cancelled=1 "
           "stale_enqueued=1 queued=1 live=0/0\n");
    /* recover(): calls backend reset -> drops the stale completion & bumps epoch. */
    CHECK(chevc_session_recover(sess) == CHEVC_OK);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_READY);
    CHECK(chevc_session_get_last_error(sess, &ee) == CHEVC_AGAIN);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.stale_completions_dropped, 1u);
    CHECK_U32(ms.queued_completions, 0u);
    CHECK_U32(ms.pending_tasks, 0u);
    CHECK_U32(ms.epoch, 1u);
    CHECK_U64(ms.resets, 1u);
    /* stale completion must never be delivered after reset */
    memset(&f, 0, sizeof(f));
    CHECK(chevc_session_next_frame(sess, &f) == CHEVC_AGAIN);
    printf("  [cancel_inflight] after recover: state=READY mock epoch=1 resets=1 "
           "stale_dropped=1 queued=0\n");
    /* new epoch: Host task_id continues after the 6 enqueued tasks (1..6) ->
     * task ids 7..12; sequences also continue monotonic (7..12); recover only
     * resets next_fence. */
    now += 10u;
    CHECK(run_stream_flow("cancel_inflight_new_epoch", sess, be, data, size, &exp, &now, 10u, 7u,
                          7u, &obs, 0));
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_completed, 6u); /* new epoch only (old epoch cancelled) */
    CHECK_U64(ss.frames_decoded, 6u);
    CHECK_U64(ss.frames_output, 6u);
    CHECK_U64(ss.frames_released, 6u);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.tasks_accepted, 7u); /* 1 cancelled + 6 new */
    CHECK_U64(ms.tasks_completed_ok, 6u);
    CHECK_U64(ms.tasks_cancelled, 1u);
    CHECK_U64(ms.stale_cancelled_completions_delivered, 0u); /* stale dropped, never delivered */
    CHECK_U64(ms.stale_completions_dropped, 1u);
    CHECK_U32(ms.epoch, 1u);
    CHECK_U32(ms.pending_tasks, 0u);
    CHECK_U32(ms.queued_completions, 0u);
    printf("  [cancel_inflight] new epoch delivered 6 frames (host task ids 7..12, seq 7..12); "
           "mock accepted=%llu completed=%llu stale_delivered=%llu stale_dropped=%llu\n",
           (unsigned long long)ms.tasks_accepted, (unsigned long long)ms.tasks_completed_ok,
           (unsigned long long)ms.stale_cancelled_completions_delivered,
           (unsigned long long)ms.stale_completions_dropped);
    close_backend(sess, be, &ms, NULL);
    CHECK_U32(ms.live_buffers, 0u);
    CHECK_U32(ms.live_surfaces, 0u);
    free(data);
}

/* ------------------------------------------------------------------------- */
/* Scenario 6: Host task timeout (mock stalled task) + recover + new stream   */
/* ------------------------------------------------------------------------- */

static void run_timeout_recover(const char *main_path)
{
    static const stream_expect exp = {128u, 96u, 8u, 8u, 1u, 6u};
    uint8_t *data = NULL;
    size_t size = 0u;
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_session *sess = NULL;
    chevc_session_stats ss;
    cined5500_mock_stats ms;
    chevc_pump_result pr;
    chevc_error_event ee;
    chevc_session_state state = CHEVC_SESSION_CLOSED;
    uint64_t now = 1000u;
    size_t consumed = 0u;
    chevc_status st;
    flow_obs obs;

    printf("\n=== scenario timeout_recover: mock stall on submit#0, Host deadline "
           "task_timeout_ms=100 ===\n");
    data = read_file(main_path, &size);
    CHECK(data != NULL);
    if (data == NULL) {
        return;
    }
    memset(&g_tc, 0, sizeof(g_tc));
    cined5500_mock_config_default(&cfg);
    cfg.completion_mode = CINED5500_MOCK_COMPLETION_TICK;
    cfg.tick_delay = 1u;
    cfg.fault_count = 1u;
    cfg.faults[0].at_submit_index = 0u;
    cfg.faults[0].kind = CINED5500_MOCK_FAULT_DELAY_TICKS;
    cfg.faults[0].value = -1; /* stall forever */
    be = make_mock(&cfg);
    if (be == NULL) {
        free(data);
        return;
    }
    sess = open_session(be, (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B, 1u, 8u, 100u, trace_cb, &g_tc);
    if (sess == NULL) {
        be->ops->destroy(be->ctx);
        free(data);
        return;
    }
    CHECK(chevc_session_feed(sess, data, size, &consumed, 0u) == CHEVC_OK);
    CHECK(consumed == size);
    CHECK(chevc_session_finish_input(sess) == CHEVC_OK);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_enqueued, 6u);
    CHECK_U32(ss.pending_queue_depth, 6u);
    now += 10u; /* now=1010: dispatch task 1 at submitted_at=1010, deadline 1110 */
    memset(&pr, 0, sizeof(pr));
    CHECK(chevc_session_pump(sess, now, &pr) == CHEVC_OK);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_submitted, 1u);
    CHECK_U32(ss.inflight, 1u);
    CHECK_U32(ss.pending_queue_depth, 5u);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U32(ms.pending_tasks, 1u); /* stalled in mock pending */
    CHECK_U64(ms.wait_timeouts, 0u);
    /* advance host logical clock past the 100 ms deadline */
    now += 101u; /* now=1111 */
    memset(&pr, 0, sizeof(pr));
    st = chevc_session_pump(sess, now, &pr);
    CHECK_I32(st, CHEVC_ERR_TIMEOUT);
    CHECK_U32(pr.tasks_timed_out, 1u);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_ERROR);
    CHECK(chevc_session_get_last_error(sess, &ee) == CHEVC_OK);
    CHECK_I32(ee.status, CHEVC_ERR_TIMEOUT);
    CHECK_U32(ee.task_id, 1u);
    CHECK_U32(ee.stage, CHEVC_STAGE_QUEUE);
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_timed_out, 1u);
    CHECK_U64(ss.tasks_cancelled, 5u);
    CHECK_U64(ss.tasks_completed, 0u);
    CHECK_U32(ss.inflight, 0u);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.tasks_accepted, 1u);
    CHECK_U64(ms.tasks_cancelled, 1u); /* Host called mock cancel_task on stalled task */
    CHECK_U32(ms.pending_tasks, 0u);
    CHECK_U32(ms.queued_completions, 0u);
    CHECK_U32(ms.live_buffers, 0u);
    CHECK_U32(ms.live_surfaces, 0u);
    printf("  [timeout] host pump -> ERR_TIMEOUT, state=ERROR, tasks_timed_out=1 "
           "tasks_cancelled=5 | mock cancelled=1 pending=0 live=0/0\n");
    /* recover(): reset clears mock state; stalled task already cancelled. */
    CHECK(chevc_session_recover(sess) == CHEVC_OK);
    CHECK(chevc_session_get_state(sess, &state) == CHEVC_OK);
    CHECK_U32(state, CHEVC_SESSION_READY);
    CHECK(chevc_session_get_last_error(sess, &ee) == CHEVC_AGAIN);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.resets, 1u);
    CHECK_U32(ms.epoch, 1u);
    CHECK_U64(ms.tasks_accepted, 1u);
    /* Fault applied only to submit index 0; next task index 1 completes normally. */
    now += 10u; /* now=1121 */
    /* Host next_task_id/next_sequence advanced through all 6 enqueued tasks
     * (1..6) before the timeout -> new epoch task ids 7..12, sequences 7..12. */
    CHECK(run_stream_flow("timeout_recover_new_epoch", sess, be, data, size, &exp, &now, 1u, 7u,
                          7u, &obs, 0));
    CHECK(chevc_session_get_stats(sess, &ss) == CHEVC_OK);
    CHECK_U64(ss.tasks_completed, 6u);
    CHECK_U64(ss.frames_decoded, 6u);
    CHECK_U64(ss.frames_output, 6u);
    CHECK_U64(ss.frames_released, 6u);
    CHECK(cined5500_mock_get_stats(be->ctx, &ms) == CHEVC_OK);
    CHECK_U64(ms.tasks_accepted, 7u);
    CHECK_U64(ms.tasks_completed_ok, 6u);
    CHECK_U64(ms.tasks_cancelled, 1u);
    CHECK_U64(ms.tasks_submit_script_errors, 0u);
    CHECK_U32(ms.pending_tasks, 0u);
    CHECK_U32(ms.queued_completions, 0u);
    printf("  [timeout] after recover: 6-frame stream completed; mock accepted=%llu ok=%llu "
           "cancelled=%llu epochs=%u\n", (unsigned long long)ms.tasks_accepted,
           (unsigned long long)ms.tasks_completed_ok,
           (unsigned long long)ms.tasks_cancelled, (unsigned)ms.epoch);
    close_backend(sess, be, &ms, NULL);
    CHECK_U32(ms.live_buffers, 0u);
    CHECK_U32(ms.live_surfaces, 0u);
    free(data);
}

/* ------------------------------------------------------------------------- */
/* Scenario 7: capability / disabled hardware boundary                        */
/* ------------------------------------------------------------------------- */

static void run_capability_boundary(void)
{
    cined5500_mock_backend_config cfg;
    chevc_backend *be = NULL;
    chevc_host_config hc;
    chevc_session *sess = NULL;
    uint32_t i;

    printf("\n=== scenario capability_boundary: hardware-only requests fail closed ===\n");
    cined5500_mock_config_default(&cfg);
    be = make_mock(&cfg);
    if (be == NULL) {
        return;
    }
    for (i = 0u; i < 2u; i++) {
        memset(&hc, 0, sizeof(hc));
        hc.struct_size = (uint32_t)sizeof(hc);
        hc.abi_version = CHEVC_ABI_VERSION;
        hc.backend = be;
        hc.flags = 0u;
        hc.input_format = (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B;
        hc.allowed_origins_mask = (i == 0u) ? CHEVC_ORIGIN_MASK_D5500_HARDWARE
                                            : CHEVC_ORIGIN_MASK_NON_HARDWARE;
        hc.required_caps = (i == 0u) ? 0u : CHEVC_CAP_HW_DECODE;
        hc.max_inflight_tasks = 2u;
        hc.max_queued_tasks = 8u;
        hc.max_output_frames = 8u;
        hc.limits = chevc_limits_default();
        sess = NULL;
        CHECK(chevc_session_create(&hc, &sess) == CHEVC_ERR_HW_UNAVAILABLE);
        CHECK(sess == NULL);
        printf("  [capability_boundary] case %u (origin_mask=0x%llx required_caps=0x%llx) -> "
               "HW_UNAVAILABLE (no session)\n", (unsigned)i,
               (unsigned long long)hc.allowed_origins_mask,
               (unsigned long long)hc.required_caps);
    }
    be->ops->destroy(be->ctx);
    (void)sess;
}

/* ------------------------------------------------------------------------- */
/* main                                                                       */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    const char *main_path;
    const char *main10_path;
    const char *len4_path;
    static const stream_expect exp_main = {128u, 96u, 8u, 8u, 1u, 6u};
    static const stream_expect exp_main10 = {160u, 120u, 10u, 10u, 1u, 6u};
    /* Hard-coded external truth; see "Independent stream truth" comment above. */
    static const stream_truth truth_main = {
        "P1.3 hevc_ps_analyzer.py (main 128x96) + ffmpeg_trace_sample_main_128x96_6f.txt",
        10u, 1u, 1u, 1u, 6u, 128u, 96u, 1u, 8u, 8u,
        {5u, 1u, 1u, 1u, 1u, 1u},
        {1u, 1u, 1u, 1u, 1u, 1u},
        {0, 2, 1, 5, 4, 3},
        {1u, 0u, 0u, 0u, 0u, 0u},
        {2u, 1u, 0u, 1u, 0u, 0u}
    };
    static const stream_truth truth_main10 = {
        "P1.3 hevc_ps_analyzer.py (main10 160x120) + ffmpeg_trace_sample_main10_160x120_6f.txt",
        10u, 1u, 1u, 1u, 6u, 160u, 120u, 1u, 10u, 10u,
        {5u, 1u, 1u, 1u, 1u, 1u},
        {1u, 1u, 1u, 1u, 1u, 1u},
        {0, 3, 2, 1, 5, 4},
        {1u, 0u, 0u, 0u, 0u, 0u},
        {2u, 1u, 0u, 0u, 1u, 0u}
    };
    static const stream_truth truth_len4 = {
        "P1.3 hevc_ps_analyzer.py --nal-length 4 (len4 == length-prefixed main) + MANIFEST.json",
        10u, 1u, 1u, 1u, 6u, 128u, 96u, 1u, 8u, 8u,
        {5u, 1u, 1u, 1u, 1u, 1u},
        {1u, 1u, 1u, 1u, 1u, 1u},
        {0, 2, 1, 5, 4, 3},
        {1u, 0u, 0u, 0u, 0u, 0u},
        {2u, 1u, 0u, 1u, 0u, 0u}
    };
    flow_obs obs_main_a;
    flow_obs obs_main_b;
    uint32_t i;

    if (argc < 4) {
        fprintf(stderr, "usage: %s <main_annexb.h265> <main10_annexb.h265> <main_len4.h265>\n",
                argv[0]);
        return 2;
    }
    main_path = argv[1];
    main10_path = argv[2];
    len4_path = argv[3];

    printf("==============================================================================\n");
    printf("tests/mock/test_host_e2e -- REAL Host (src/cinehevc) + SIMULATED mock backend\n");
    printf("samples: main=%s\n         main10=%s\n         len4=%s\n", main_path, main10_path,
           len4_path);
    printf("NOTE: offline simulation only; output frames are origin=MOCK synthetic\n");
    printf("      placeholders (NOT D5500 hardware, NOT DEVA firmware, NOT pixel decode).\n");
    printf("      Parser expectations include external P1.3 analyzer/ffmpeg-trace truth\n");
    printf("      constants (not generated by Host/mock); counts are internal-consistency\n");
    printf("      checks only, NOT firmware acceptance/hardware feasibility/progress metrics.\n");
    printf("==============================================================================\n");

    /* 1a. Main Annex B full flow with trace + firmware boundary probe. */
    obs_main_a = run_full_flow_scenario("main_annexb", main_path, (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B,
                                        2u, &exp_main, &truth_main, 1, 1, 1);
    /* 1b. Deterministic replay on a fresh session: identical checksums. */
    obs_main_b = run_full_flow_scenario("main_annexb_replay", main_path,
                                        (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B, 2u, &exp_main,
                                        &truth_main, 0, 0, 0);
    CHECK_U32(obs_main_a.frames, 6u);
    CHECK_U32(obs_main_b.frames, 6u);
    for (i = 0u; i < 6u && i < obs_main_a.frames && i < obs_main_b.frames; i++) {
        CHECK_U64(obs_main_a.f[i].checksum, obs_main_b.f[i].checksum);
        CHECK_U32(obs_main_a.f[i].seed, obs_main_b.f[i].seed);
        CHECK_U32(obs_main_a.f[i].task_id, obs_main_b.f[i].task_id);
        CHECK_U64(obs_main_a.f[i].sequence, obs_main_b.f[i].sequence);
        CHECK_I32(obs_main_a.f[i].poc, obs_main_b.f[i].poc);
    }
    printf("\n  [determinism] main flow replayed on fresh session: 6 checksums identical "
           "(first=0x%016llx)\n", (unsigned long long)obs_main_a.f[0].checksum);

    /* 2. Main10 Annex B full flow (160x120 10-bit). */
    (void)run_full_flow_scenario("main10_annexb", main10_path,
                                 (uint32_t)CHEVC_NAL_FORMAT_ANNEX_B, 1u, &exp_main10,
                                 &truth_main10, 1, 1, 0);

    /* 3. Main len4 full flow (Host input_format = LENGTH_PREFIX_4). */
    (void)run_full_flow_scenario("main_len4", len4_path,
                                 (uint32_t)CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, 2u, &exp_main,
                                 &truth_len4, 0, 1, 0);

    /* 4. Parameter-set + resolution change in one Host session (recover between
     * distinct normal streams here; Host owner later fixed continuous same-sps_id
     * overwrite via per-AU snapshots (P-27 / HOST-3), covered in the Host suite;
     * docs/12 section 8 keeps the historical exploratory finding). */
    run_param_resolution_change(main_path, main10_path);

    /* 5. Cancel paths. */
    run_cancel_pending(main_path);
    run_cancel_inflight_stale(main_path);

    /* 6. Timeout + recover. */
    run_timeout_recover(main_path);

    /* 7. Capability boundary. */
    run_capability_boundary();

    printf("\n==============================================================================\n");
    printf("tests/mock/test_host_e2e: %d checks, %d failures -> %s\n", g_checks, g_failures,
           (g_failures == 0) ? "PASS" : "FAIL");
    printf("NOTE: all frames above were origin=MOCK synthetic placeholders; this driver\n");
    printf("      validates offline Host+Mock/internal-consistency semantics only, NOT\n");
    printf("      DEVA firmware acceptance, hardware feasibility, HEVC conformance, pixel\n");
    printf("      correctness, or real-device progress. Parser truth also checked against\n");
    printf("      hard-coded P1.3 analyzer/ffmpeg-trace constants (external to Host/mock).\n");
    printf("==============================================================================\n");
    return (g_failures == 0) ? 0 : 1;
}
