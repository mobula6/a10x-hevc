/* SPDX-License-Identifier: MIT */
/*
 * test_session.c -- Host session state machine tests against the scriptable
 * MOCK fixture backend (tests/host/chevc_test_backend.c) and the null/disabled
 * backend (CHEVC_ERR_HW_UNAVAILABLE path).  No hardware or device is used.
 */
#include <string.h>

#include "test_util.h"
#include "cinehevc/chevc_null_backend.h"

typedef struct trace_cap {
    chevc_trace_event ev[512];
    int n;
} trace_cap;

static void capture_trace(void *user_data, const chevc_trace_event *ev)
{
    trace_cap *t = (trace_cap *)user_data;
    if (t != NULL && ev != NULL && t->n < 512)
        t->ev[t->n++] = *ev;
}

typedef struct frame_cap {
    uint32_t frame_id;
    uint32_t task_id;
    int32_t poc;
    uint32_t origin;
    uint32_t flags;
    uint32_t width;
    uint32_t height;
    uint32_t pic_w;
    uint32_t pic_h;
    uint32_t crop_l;
    uint32_t crop_r;
    uint32_t crop_t;
    uint32_t crop_b;
    uint32_t format;
    uint8_t placeholder;
    uint8_t bdl;
    uint8_t bdc;
    uint8_t chroma;
    uint8_t conf_flag;
    uint8_t subw;
    uint8_t subh;
} frame_cap;

static void cfg_init(chevc_host_config *cfg, const chevc_backend *be, chevc_nal_format fmt,
                     uint64_t origins, uint64_t req_caps, uint32_t flags, uint32_t timeout_ms,
                     uint32_t max_inflight)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->struct_size = (uint32_t)sizeof(*cfg);
    cfg->abi_version = CHEVC_ABI_VERSION;
    cfg->backend = be;
    cfg->flags = flags;
    cfg->input_format = (uint32_t)fmt;
    cfg->allowed_origins_mask = origins;
    cfg->required_caps = req_caps;
    cfg->max_inflight_tasks = max_inflight;
    cfg->task_timeout_ms = timeout_ms;
    cfg->limits = chevc_limits_default();
}

static void accumulate_pump(chevc_pump_result *acc, const chevc_pump_result *p)
{
    acc->tasks_dispatched += p->tasks_dispatched;
    acc->completions_processed += p->completions_processed;
    acc->frames_decoded += p->frames_decoded;
    acc->frames_output_ready += p->frames_output_ready;
    acc->tasks_timed_out += p->tasks_timed_out;
    acc->tasks_failed += p->tasks_failed;
    acc->tasks_cancelled += p->tasks_cancelled;
    acc->queue_depth = p->queue_depth;
    acc->inflight = p->inflight;
    acc->output_pending = p->output_pending;
    acc->drain_complete = p->drain_complete;
    acc->last_status = p->last_status;
}

/* Drive feed/pump/next_frame/release until drain completes or an error. */
static chevc_status drive_full(chevc_session *s, const uint8_t *data, size_t size, uint64_t start_now,
                               frame_cap *frames, int max_frames, int *out_frame_count,
                               chevc_pump_result *out_total)
{
    size_t off = 0;
    int finished = 0;
    uint64_t now = start_now;
    int count = 0;
    int guard = 0;
    chevc_pump_result total;
    chevc_status st = CHEVC_OK;

    memset(&total, 0, sizeof(total));
    total.struct_size = (uint32_t)sizeof(total);
    for (;;) {
        chevc_pump_result pr;
        chevc_frame fr;
        chevc_status fst;

        if (!finished) {
            size_t c = 0;
            st = chevc_session_feed(s, data + off, size - off, &c, 0u);
            off += c;
            if (st != CHEVC_OK)
                break;
        }
        memset(&pr, 0, sizeof(pr));
        st = chevc_session_pump(s, now, &pr);
        accumulate_pump(&total, &pr);
        if (st != CHEVC_OK)
            break;
        for (;;) {
            fst = chevc_session_next_frame(s, &fr);
            if (fst != CHEVC_OK)
                break;
            if (frames != NULL && count < max_frames) {
                memset(&frames[count], 0, sizeof(frames[count]));
                frames[count].frame_id = fr.frame_id;
                frames[count].task_id = fr.task_id;
                frames[count].poc = fr.poc;
                frames[count].origin = fr.origin;
                frames[count].flags = fr.flags;
                frames[count].width = fr.width;
                frames[count].height = fr.height;
                frames[count].pic_w = fr.pic_width_in_luma_samples;
                frames[count].pic_h = fr.pic_height_in_luma_samples;
                frames[count].crop_l = fr.conf_win_left_offset;
                frames[count].crop_r = fr.conf_win_right_offset;
                frames[count].crop_t = fr.conf_win_top_offset;
                frames[count].crop_b = fr.conf_win_bottom_offset;
                frames[count].format = fr.format;
                frames[count].placeholder = fr.is_placeholder;
                frames[count].bdl = fr.bit_depth_luma;
                frames[count].bdc = fr.bit_depth_chroma;
                frames[count].chroma = fr.chroma_format_idc;
                frames[count].conf_flag = fr.conformance_window_flag;
                frames[count].subw = fr.sub_width_c;
                frames[count].subh = fr.sub_height_c;
            }
            count++;
            st = chevc_session_release_frame(s, fr.frame_id);
            if (st != CHEVC_OK)
                break;
        }
        if (st != CHEVC_OK)
            break;
        if (fst != CHEVC_AGAIN && fst != CHEVC_END_OF_STREAM) {
            st = fst;
            break;
        }
        if (off >= size && !finished) {
            st = chevc_session_finish_input(s);
            if (st != CHEVC_OK)
                break;
            finished = 1;
        }
        if (pr.drain_complete)
            break;
        now++;
        if (++guard > 200000) {
            st = CHEVC_ERR_STATE;
            break;
        }
    }
    if (out_frame_count != NULL)
        *out_frame_count = count;
    if (out_total != NULL)
        *out_total = total;
    return st;
}

/* ------------------------------------------------------------------------- */
/* Full mock decode on the three normal samples                               */
/* ------------------------------------------------------------------------- */

static void test_session_full_mock_decode(void)
{
    size_t size = 0;
    uint8_t *data = tu_read_file(g_path_main, &size);
    struct chevc_backend *be = NULL;
    void *bctx;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    chevc_status st;
    frame_cap frames[16];
    int nframes = 0;
    chevc_pump_result total;
    chevc_session_stats stats;
    chevc_session_state state;
    chevc_error_event ev;
    trace_cap trc;
    chevc_frame fr;
    int i;

    CHECK(data != NULL);
    memset(&trc, 0, sizeof(trc));
    CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
    bctx = chevc_test_backend_ctx(be);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_MOCK,
             CHEVC_HOST_FLAG_ENABLE_TRACE, 0, 2);
    cfg.trace_hook = capture_trace;
    cfg.trace_user = &trc;
    cfg.label = "host-test";
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK(s != NULL);
    if (s == NULL) {
        free(data);
        return;
    }
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_READY);
    CHECK_ST(chevc_session_next_frame(s, &fr), CHEVC_AGAIN);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_AGAIN);

    st = drive_full(s, data, size, 0, frames, 16, &nframes, &total);
    CHECK_ST(st, CHEVC_OK);
    CHECK_EQ_U(nframes, 6);
    CHECK_EQ_U(total.drain_complete, 1);
    CHECK_EQ_U(total.tasks_dispatched, 6);
    CHECK_EQ_U(total.completions_processed, 6);
    CHECK_EQ_U(total.frames_decoded, 6);
    CHECK_EQ_U(total.frames_output_ready, 6);
    CHECK_EQ_U(total.tasks_failed, 0);
    CHECK_EQ_U(total.tasks_timed_out, 0);
    CHECK_EQ_U(total.last_status, 0);
    /* frames are emitted in display (POC) order 0..5 */
    {
        const int32_t exp_poc[6] = {0, 1, 2, 3, 4, 5};
        const uint32_t exp_task[6] = {1, 3, 2, 6, 5, 4}; /* display order -> decode-order task ids */
        for (i = 0; i < 6 && i < nframes; i++) {
            CHECK_EQ_I(frames[i].poc, exp_poc[i]);
            CHECK_EQ_U(frames[i].task_id, exp_task[i]);
            CHECK_EQ_U(frames[i].origin, CHEVC_FRAME_ORIGIN_MOCK);
            CHECK((frames[i].flags & CHEVC_FRAME_FLAG_SYNTHETIC) != 0u);
            CHECK_EQ_U(frames[i].placeholder, 1);
            CHECK_EQ_U(frames[i].format, CHEVC_PIXFMT_PLACEHOLDER);
            CHECK_EQ_U(frames[i].width, 128);
            CHECK_EQ_U(frames[i].height, 96);
            CHECK_EQ_U(frames[i].bdl, 8);
            CHECK_EQ_U(frames[i].bdc, 8);
            CHECK_EQ_U(frames[i].chroma, 1);
        }
        CHECK((frames[0].flags & CHEVC_FRAME_FLAG_KEYFRAME) != 0u);
        CHECK((frames[0].flags & CHEVC_FRAME_FLAG_IDR) != 0u);
        CHECK((frames[0].flags & CHEVC_FRAME_FLAG_REFERENCE) != 0u);
        CHECK((frames[0].flags & CHEVC_FRAME_FLAG_EOS_FLUSH) == 0u);
        CHECK((frames[1].flags & CHEVC_FRAME_FLAG_REFERENCE) == 0u);
        CHECK((frames[2].flags & CHEVC_FRAME_FLAG_REFERENCE) != 0u);
        CHECK((frames[3].flags & CHEVC_FRAME_FLAG_REFERENCE) == 0u);
        CHECK((frames[4].flags & CHEVC_FRAME_FLAG_REFERENCE) != 0u);
        CHECK((frames[5].flags & CHEVC_FRAME_FLAG_REFERENCE) != 0u);
        CHECK((frames[4].flags & CHEVC_FRAME_FLAG_EOS_FLUSH) != 0u);
        CHECK((frames[5].flags & CHEVC_FRAME_FLAG_EOS_FLUSH) != 0u);
    }
    CHECK_ST(chevc_session_next_frame(s, &fr), CHEVC_END_OF_STREAM);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_READY);
    CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
    CHECK_EQ_U(stats.epoch, 0);
    CHECK_EQ_U(stats.pending_queue_depth, 0);
    CHECK_EQ_U(stats.inflight, 0);
    CHECK_EQ_U(stats.frames_held, 0);
    CHECK_EQ_U(stats.output_pending, 0);
    CHECK_EQ_U(stats.access_units_parsed, 6);
    CHECK_EQ_U(stats.tasks_enqueued, 6);
    CHECK_EQ_U(stats.tasks_submitted, 6);
    CHECK_EQ_U(stats.tasks_completed, 6);
    CHECK_EQ_U(stats.tasks_failed, 0);
    CHECK_EQ_U(stats.tasks_timed_out, 0);
    CHECK_EQ_U(stats.tasks_cancelled, 0);
    CHECK_EQ_U(stats.frames_decoded, 6);
    CHECK_EQ_U(stats.frames_output, 6);
    CHECK_EQ_U(stats.frames_released, 6);
    CHECK(stats.reorder_bumps > 0u);

    /* Last submitted task descriptor inspected through the fixture */
    {
        chevc_task_desc last;
        uint8_t last_in[256];
        uint32_t last_len = 0;
        CHECK(chevc_test_backend_last_task(bctx, &last) == 1);
        CHECK_EQ_U(last.struct_size, sizeof(chevc_task_desc));
        CHECK_EQ_U(last.task_id, 6);
        CHECK_EQ_U(last.au_index, 5);
        CHECK_EQ_U(last.slice_count, 1);
        CHECK_EQ_U(last.slice_type, 0);
        CHECK_EQ_U(last.nal_unit_type, 0);
        CHECK_EQ_U(last.is_idr, 0);
        CHECK_EQ_U(last.is_reference, 0);
        CHECK_EQ_U(last.output_flag, 1);
        CHECK_EQ_U(last.width, 128);
        CHECK_EQ_U(last.height, 96);
        CHECK_EQ_I(last.poc, 3);
        CHECK_EQ_U(last.bit_depth_luma, 8);
        CHECK_EQ_U(last.bit_depth_chroma, 8);
        CHECK_EQ_U(last.chroma_format_idc, 1);
        CHECK_EQ_U(last.input_format, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4);
        CHECK_EQ_U(last.input_size, 185 + 4);
        CHECK_EQ_U(last.ref_count, 4);
        CHECK_EQ_U(last.rps.num_negative_pics, 2);
        CHECK_EQ_U(last.rps.num_positive_pics, 2);
        CHECK_EQ_U(last.rps.num_delta_pocs, 4);
        CHECK_EQ_U(last.hints.struct_size, sizeof(chevc_cmd_trace_hints));
        CHECK_EQ_U(last.hints.container_word0, CHEVC_D5500_CONTAINER_WORD0);
        CHECK_EQ_U(last.hints.container_magic, CHEVC_D5500_CONTAINER_MAGIC);
        CHECK_EQ_U(last.hints.subcmd_opcode, CHEVC_D5500_SUBCMD_OPCODE);
        CHECK_EQ_U(last.hints.subcmd_len, CHEVC_D5500_SUBCMD_LEN);
        CHECK_EQ_U(last.hints.subcmd_count, 1);
        CHECK_EQ_U(last.hints.last_subcommand_rule, 1);
        CHECK_EQ_U(last.hints.core_b25_known, 0);
        CHECK_EQ_U(last.hints.fence_id, last.fence_id & 0xFFFu);
        CHECK_EQ_U(last.hints.hevc_reg_group_mask,
                   CHEVC_REG_GROUP_SLICE | CHEVC_REG_GROUP_ENTROPY | CHEVC_REG_GROUP_RENDER |
                       CHEVC_REG_GROUP_SCALING);
        CHECK(chevc_test_backend_last_input(bctx, last_in, sizeof(last_in), &last_len) == 1);
        CHECK_EQ_U(last_len, 185 + 4);
        if (last_len == 189) {
            uint32_t nal_len = ((uint32_t)last_in[0] << 24) | ((uint32_t)last_in[1] << 16) |
                               ((uint32_t)last_in[2] << 8) | last_in[3];
            CHECK_EQ_U(nal_len, 185);
            CHECK_EQ_U(last_in[4], 0x00); /* TRAIL_N type 0 */
            CHECK_EQ_U(last_in[5], 0x01); /* tid_plus1 1 */
        }
    }
    CHECK_EQ_U(chevc_test_backend_submitted_count(bctx), 6);
    CHECK_EQ_U(chevc_test_backend_completed_count(bctx), 6);

    /* Trace capture: host + backend events with correct evidence tags */
    {
        int saw_dispatch = 0, saw_completion = 0, saw_frame_out = 0, saw_release = 0, saw_backend = 0;
        for (i = 0; i < trc.n; i++) {
            const chevc_trace_event *e = &trc.ev[i];
            CHECK_EQ_U(e->struct_size, sizeof(*e));
            if (e->cmd_code < 0x100u)
                CHECK_EQ_U(e->evidence, chevc_trace_cmd_evidence(e->cmd_code));
            if (e->cmd_code == CHEVC_TRACE_CMD_HOST_DISPATCH) {
                saw_dispatch++;
                CHECK_EQ_U(e->evidence, CHEVC_EVIDENCE_VERIFIED);
            }
            if (e->cmd_code == CHEVC_TRACE_CMD_HOST_COMPLETION)
                saw_completion++;
            if (e->cmd_code == CHEVC_TRACE_CMD_HOST_FRAME_OUT)
                saw_frame_out++;
            if (e->cmd_code == CHEVC_TRACE_CMD_HOST_FRAME_RELEASE)
                saw_release++;
            if (e->kind == CHEVC_TRACE_KIND_BACKEND_EVENT && e->cmd_code == 0x1000u)
                saw_backend++;
        }
        CHECK(saw_dispatch >= 6);
        CHECK(saw_completion >= 6);
        CHECK(saw_frame_out >= 6);
        CHECK(saw_release >= 6);
        CHECK(saw_backend >= 6);
    }

    chevc_session_destroy(s);
    CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0);
    be->ops->destroy(be->ctx);
    free(data);
}

static void test_session_len4_hvcc_and_misuse(void)
{
    size_t dsize = 0, hsize = 0;
    uint8_t *data = tu_read_file(g_path_len4, &dsize);
    uint8_t *hvcc = tu_read_file(g_path_hvcc, &hsize);
    struct chevc_backend *be = NULL;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    frame_cap frames[8];
    int nframes = 0;
    chevc_pump_result total;
    chevc_status st;
    chevc_firmware_request freq;
    chevc_firmware_info finfo;
    int i;

    CHECK(data != NULL && hvcc != NULL);
    CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, CHEVC_ORIGIN_MASK_NON_HARDWARE,
             CHEVC_CAP_MOCK, 0, 0, 2);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_import_hvcc(s, hvcc, hsize, NULL), CHEVC_OK);
    st = drive_full(s, data, dsize, 0, frames, 8, &nframes, &total);
    CHECK_ST(st, CHEVC_OK);
    CHECK_EQ_U(nframes, 6);
    for (i = 0; i < nframes && i < 6; i++)
        CHECK_EQ_I(frames[i].poc, i);
    CHECK_EQ_U(frames[0].origin, CHEVC_FRAME_ORIGIN_MOCK);
    chevc_session_destroy(s);
    s = NULL;

    /* firmware forward rule on mock backend: HW_UNAVAILABLE, no firmware bundled */
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    memset(&freq, 0, sizeof(freq));
    freq.struct_size = (uint32_t)sizeof(freq);
    freq.path = "/nonexistent/firmware.bin";
    CHECK_ST(chevc_session_load_firmware(s, &freq, &finfo), CHEVC_ERR_HW_UNAVAILABLE);
    CHECK_ST(chevc_session_load_firmware(s, NULL, &finfo), CHEVC_ERR_INVALID_ARGUMENT);
    freq.path = NULL;
    CHECK_ST(chevc_session_load_firmware(s, &freq, &finfo), CHEVC_ERR_INVALID_ARGUMENT);
    freq.path = "x";
    freq.struct_size = 3;
    CHECK_ST(chevc_session_load_firmware(s, &freq, &finfo), CHEVC_ERR_INVALID_ARGUMENT);
    chevc_session_destroy(s);
    s = NULL;

    /* hvcC import only in READY */
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    {
        size_t off = 0;
        size_t c = 0;
        chevc_pump_result pr;
        st = chevc_session_feed(s, data, dsize, &c, 0u);
        off = c;
        CHECK_ST(st, CHEVC_OK);
        CHECK_EQ_U(off, dsize);
        CHECK_ST(chevc_session_import_hvcc(s, hvcc, hsize, NULL), CHEVC_ERR_STATE);
        memset(&pr, 0, sizeof(pr));
        CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
        CHECK_ST(chevc_session_finish_input(s), CHEVC_OK);
        CHECK_ST(chevc_session_feed(s, data, 4, &c, 0u), CHEVC_ERR_STATE);
    }
    chevc_session_destroy(s);
    s = NULL;

    /* empty stream: finish_input then pump drains to READY with drain_complete */
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_finish_input(s), CHEVC_OK);
    {
        chevc_pump_result pr;
        memset(&pr, 0, sizeof(pr));
        CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
        CHECK_EQ_U(pr.drain_complete, 1);
        CHECK_EQ_U(pr.tasks_dispatched, 0);
    }
    {
        chevc_frame fr;
        CHECK_ST(chevc_session_next_frame(s, &fr), CHEVC_END_OF_STREAM);
    }
    chevc_session_destroy(s);

    /* query argument checks */
    CHECK_ST(chevc_session_get_state(NULL, NULL), CHEVC_ERR_INVALID_ARGUMENT);
    CHECK_ST(chevc_session_get_stats(NULL, NULL), CHEVC_ERR_INVALID_ARGUMENT);
    CHECK_ST(chevc_session_get_last_error(NULL, NULL), CHEVC_ERR_INVALID_ARGUMENT);
    chevc_session_destroy(NULL);
    be->ops->destroy(be->ctx);
    free(data);
    free(hvcc);
}

/* ------------------------------------------------------------------------- */
/* session_create validation and HW_UNAVAILABLE proofs                        */
/* ------------------------------------------------------------------------- */

static chevc_status fake_get_caps(void *ctx, chevc_backend_caps *caps)
{
    *caps = *(const chevc_backend_caps *)ctx;
    return CHEVC_OK;
}

static void test_session_create_validation(void)
{
    struct chevc_backend *be = NULL;
    void *bctx;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    const chevc_backend *nb = chevc_null_backend_get();
    chevc_backend_caps caps;
    chevc_backend_ops ops;
    struct chevc_backend fb;
    chevc_backend_ops bad_ops;
    struct chevc_backend bad_be;

    CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
    bctx = chevc_test_backend_ctx(be);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, 0, 0, 0, 0);

    /* config / backend handle validation */
    CHECK_ST(chevc_session_create(NULL, &s), CHEVC_ERR_INVALID_ARGUMENT);
    CHECK_ST(chevc_session_create(&cfg, NULL), CHEVC_ERR_INVALID_ARGUMENT);
    {
        chevc_host_config bad = cfg;
        bad.struct_size = 8;
        CHECK_ST(chevc_session_create(&bad, &s), CHEVC_ERR_INVALID_ARGUMENT);
        bad = cfg;
        bad.abi_version = 12345;
        CHECK_ST(chevc_session_create(&bad, &s), CHEVC_ERR_INVALID_ARGUMENT);
        bad = cfg;
        bad.backend = NULL;
        CHECK_ST(chevc_session_create(&bad, &s), CHEVC_ERR_INVALID_ARGUMENT);
        bad = cfg;
        bad.allowed_origins_mask = 0;
        CHECK_ST(chevc_session_create(&bad, &s), CHEVC_ERR_INVALID_ARGUMENT);
        bad = cfg;
        bad.input_format = 7;
        CHECK_ST(chevc_session_create(&bad, &s), CHEVC_ERR_INVALID_ARGUMENT);
        bad = cfg;
        bad.flags = 0x80000000u;
        CHECK_ST(chevc_session_create(&bad, &s), CHEVC_ERR_INVALID_ARGUMENT);
    }
    /* bad backend ops table */
    ops = *be->ops;
    bad_ops = ops;
    bad_ops.struct_size = 4;
    bad_be.struct_size = (uint32_t)sizeof(bad_be);
    bad_be.abi_version = CHEVC_BACKEND_ABI_VERSION;
    bad_be.ctx = bctx;
    bad_be.ops = &bad_ops;
    cfg.backend = &bad_be;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_BACKEND_UNAVAILABLE);
    bad_ops = ops;
    bad_ops.submit_task = NULL;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_BACKEND_UNAVAILABLE);
    bad_ops = ops;
    bad_ops.name = NULL;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_BACKEND_UNAVAILABLE);
    bad_ops = ops;
    bad_ops.abi_version = 2;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_BACKEND_UNAVAILABLE);
    {
        struct chevc_backend abi_bad = {sizeof(struct chevc_backend), 99, bctx, be->ops};
        cfg.backend = &abi_bad;
        CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_INVALID_ARGUMENT);
        abi_bad = (struct chevc_backend){sizeof(struct chevc_backend), CHEVC_BACKEND_ABI_VERSION, bctx, NULL};
        cfg.backend = &abi_bad;
        CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_BACKEND_UNAVAILABLE);
    }
    cfg.backend = be;

    /* mock backend: hardware-only session fails with HW_UNAVAILABLE */
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_D5500_HARDWARE, CHEVC_CAP_HW_DECODE, 0, 0, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_HW_UNAVAILABLE);
    CHECK(s == NULL);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_HW_DECODE, 0, 0, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_HW_UNAVAILABLE);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_FIRMWARE_LOAD, 0, 0, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_UNSUPPORTED);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_SOFTWARE_REFERENCE, 0, 0, 0, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);
    CHECK(s == NULL);

    /* null/disabled backend proof: requesting D5500 hardware */
    cfg_init(&cfg, nb, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_D5500_HARDWARE, CHEVC_CAP_HW_DECODE, 0, 0, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_HW_UNAVAILABLE);
    CHECK(s == NULL);
    cfg_init(&cfg, nb, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, 0, 0, 0, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);
    cfg_init(&cfg, nb, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_ALL, 0, 0, 0, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_HW_UNAVAILABLE);
    CHECK(s == NULL);

    /* capability / origin consistency via fake get_capabilities */
    memset(&caps, 0, sizeof(caps));
    caps.struct_size = (uint32_t)sizeof(caps);
    caps.abi_version = CHEVC_BACKEND_ABI_VERSION;
    memcpy(caps.name, "fake", 5);
    fb.struct_size = (uint32_t)sizeof(fb);
    fb.abi_version = CHEVC_BACKEND_ABI_VERSION;
    fb.ctx = &caps;
    fb.ops = &ops;
    ops = *be->ops;
    ops.get_capabilities = fake_get_caps;
    cfg_init(&cfg, &fb, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_ALL, 0, 0, 0, 0);

    caps.cap_flags = 0;
    caps.frame_origin = CHEVC_FRAME_ORIGIN_UNKNOWN;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);

    caps.cap_flags = CHEVC_CAP_SOFTWARE_REFERENCE;
    caps.frame_origin = CHEVC_FRAME_ORIGIN_MOCK; /* MOCK without CAP_MOCK */
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);

    caps.cap_flags = CHEVC_CAP_MOCK;
    caps.frame_origin = CHEVC_FRAME_ORIGIN_D5500_HARDWARE; /* HW without HW_DECODE */
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);

    caps.cap_flags = CHEVC_CAP_MOCK | CHEVC_CAP_HW_DECODE;
    caps.frame_origin = CHEVC_FRAME_ORIGIN_MOCK; /* HW capability mixed with MOCK origin */
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);

    caps.cap_flags = CHEVC_CAP_MOCK;
    caps.frame_origin = CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE; /* missing SW cap */
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);

    caps.cap_flags = CHEVC_CAP_MOCK;
    caps.frame_origin = 7; /* invalid enum */
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);

    caps.cap_flags = CHEVC_CAP_MOCK;
    caps.frame_origin = CHEVC_FRAME_ORIGIN_MOCK;
    /* allowed mask excludes backend origin (not hardware-only mask) */
    cfg.allowed_origins_mask = CHEVC_ORIGIN_MASK_SOFTWARE_REFERENCE;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_ORIGIN_VIOLATION);
    cfg.allowed_origins_mask = CHEVC_ORIGIN_MASK_D5500_HARDWARE;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_HW_UNAVAILABLE);
    /* required capabilities missing */
    cfg.allowed_origins_mask = CHEVC_ORIGIN_MASK_ALL;
    cfg.required_caps = CHEVC_CAP_TRACE;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_UNSUPPORTED);
    cfg.required_caps = CHEVC_CAP_HW_VERIFIED;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_HW_UNAVAILABLE);
    /* invalid reported capabilities struct */
    caps.struct_size = 4;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_BACKEND_UNAVAILABLE);
    caps.struct_size = (uint32_t)sizeof(caps);

    /* valid mock config with required TRACE succeeds */
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_MOCK | CHEVC_CAP_TRACE,
             0, 0, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK(s != NULL);
    if (s != NULL)
        chevc_session_destroy(s);
    /* out-of-range queue bounds */
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, 0, 0, 0, 100000);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_ERR_INVALID_ARGUMENT);
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* Timeout / cancel / recover / error paths                                   */
/* ------------------------------------------------------------------------- */

static void test_session_timeout_and_recover(void)
{
    size_t size = 0;
    uint8_t *data = tu_read_file(g_path_main, &size);
    struct chevc_backend *be = NULL;
    void *bctx;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    chevc_pump_result pr;
    chevc_session_state state;
    chevc_error_event ev;
    chevc_session_stats stats;
    size_t c = 0;
    frame_cap frames[8];
    int nframes = 0;
    chevc_pump_result total;
    trace_cap trc;
    int i, saw_timeout = 0, saw_error = 0, saw_recover = 0;

    CHECK(data != NULL);
    memset(&trc, 0, sizeof(trc));
    CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
    bctx = chevc_test_backend_ctx(be);
    chevc_test_backend_set_auto_complete(bctx, 0);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_MOCK,
             CHEVC_HOST_FLAG_ENABLE_TRACE, 100, 1);
    cfg.trace_hook = capture_trace;
    cfg.trace_user = &trc;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);

    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    CHECK_EQ_U(c, size);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
    CHECK_EQ_U(pr.tasks_dispatched, 1);
    CHECK_EQ_U(pr.inflight, 1);
    CHECK_EQ_U(pr.queue_depth, 5);
    CHECK_EQ_U(chevc_test_backend_submitted_count(bctx), 1);
    CHECK_EQ_U(chevc_test_backend_held_completions(bctx), 1);

    /* before the deadline: nothing happens */
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 50, &pr), CHEVC_OK);
    CHECK_EQ_U(pr.inflight, 1);
    CHECK_EQ_U(pr.tasks_timed_out, 0);

    /* at the deadline: poll once (AGAIN), cancel_task, fatal TIMEOUT */
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 100, &pr), CHEVC_ERR_TIMEOUT);
    CHECK_EQ_U(pr.tasks_timed_out, 1);
    CHECK_EQ_U(pr.inflight, 0);
    CHECK_EQ_U(pr.queue_depth, 0);
    CHECK_EQ_U(pr.last_status, CHEVC_ERR_TIMEOUT);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
    CHECK_EQ_U(ev.status, CHEVC_ERR_TIMEOUT);
    CHECK_EQ_U(ev.stage, CHEVC_STAGE_QUEUE);
    CHECK_EQ_U(ev.task_id, 1);
    CHECK_EQ_I(ev.poc, 0);
    CHECK(chevc_test_backend_cancel_count(bctx) >= 1u);
    CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0);
    CHECK_ST(chevc_session_next_frame(s, NULL), CHEVC_ERR_INVALID_ARGUMENT);
    {
        chevc_frame fr;
        CHECK_ST(chevc_session_next_frame(s, &fr), CHEVC_ERR_STATE);
    }
    for (i = 0; i < trc.n; i++) {
        if (trc.ev[i].cmd_code == CHEVC_TRACE_CMD_HOST_TIMEOUT)
            saw_timeout++;
        if (trc.ev[i].cmd_code == CHEVC_TRACE_CMD_HOST_ERROR)
            saw_error++;
    }
    CHECK_EQ_U(saw_timeout, 1);
    CHECK_EQ_U(saw_error, 1);

    /* recover resets backend/DPB/parser and bumps epoch */
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_READY);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_AGAIN);
    CHECK_EQ_U(chevc_test_backend_reset_count(bctx), 1);
    CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
    CHECK_EQ_U(stats.epoch, 1);
    CHECK_EQ_U(stats.pending_queue_depth, 0);
    for (i = 0; i < trc.n; i++)
        if (trc.ev[i].cmd_code == CHEVC_TRACE_CMD_HOST_RECOVER)
            saw_recover++;
    CHECK_EQ_U(saw_recover, 1);

    /* decode again in epoch 1 (all completions auto) -> AFTER_RECOVERY flag */
    chevc_test_backend_set_auto_complete(bctx, 1);
    CHECK_ST(drive_full(s, data, size, 0, frames, 8, &nframes, &total), CHEVC_OK);
    CHECK_EQ_U(nframes, 6);
    for (i = 0; i < nframes && i < 6; i++) {
        CHECK_EQ_I(frames[i].poc, i);
        CHECK((frames[i].flags & CHEVC_FRAME_FLAG_AFTER_RECOVERY) != 0u);
        CHECK((frames[i].flags & CHEVC_FRAME_FLAG_SYNTHETIC) != 0u);
        CHECK_EQ_U(frames[i].origin, CHEVC_FRAME_ORIGIN_MOCK);
    }
    chevc_session_destroy(s);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0);
    be->ops->destroy(be->ctx);
    free(data);
}

static void test_session_cancel_paths(void)
{
    size_t size = 0;
    uint8_t *data = tu_read_file(g_path_main, &size);
    struct chevc_backend *be = NULL;
    void *bctx;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    chevc_pump_result pr;
    chevc_session_state state;
    chevc_error_event ev;
    chevc_session_stats stats;
    size_t c = 0;
    chevc_status st;
    frame_cap frames[8];
    int nframes = 0;

    CHECK(data != NULL);
    CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
    bctx = chevc_test_backend_ctx(be);

    /* --- Cancel pending task 3: cancels pending suffix 3..6, prefix still decodes --- */
    chevc_test_backend_set_auto_complete(bctx, 0);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_MOCK, 0, 0, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    CHECK_EQ_U(c, size);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
    CHECK_EQ_U(pr.inflight, 1);
    CHECK_EQ_U(pr.queue_depth, 5);
    CHECK_ST(chevc_session_cancel_task(s, 3), CHEVC_OK);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_DRAINING);
    CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
    CHECK_EQ_U(stats.tasks_cancelled, 4); /* task 3,4,5,6 */
    CHECK_EQ_U(stats.pending_queue_depth, 1);
    CHECK_EQ_U(chevc_test_backend_cancel_count(bctx), 0); /* pending cancel -> no backend call */
    CHECK_ST(chevc_session_cancel_task(s, 99), CHEVC_ERR_NOT_FOUND);
    CHECK_ST(chevc_session_finish_input(s), CHEVC_OK);
    /* drive remaining prefix with explicit release */
    {
        int guard = 0;
        uint64_t now = 1;
        for (;;) {
            chevc_frame fr;
            chevc_status fst;
            chevc_test_backend_release_all(bctx);
            memset(&pr, 0, sizeof(pr));
            st = chevc_session_pump(s, now++, &pr);
            CHECK_ST(st, CHEVC_OK);
            if (st != CHEVC_OK)
                break;
            for (;;) {
                fst = chevc_session_next_frame(s, &fr);
                if (fst != CHEVC_OK)
                    break;
                if (nframes < 8) {
                    frames[nframes].poc = fr.poc;
                    frames[nframes].origin = fr.origin;
                }
                nframes++;
                CHECK_ST(chevc_session_release_frame(s, fr.frame_id), CHEVC_OK);
            }
            if (pr.drain_complete)
                break;
            if (++guard > 1000)
                break;
        }
    }
    CHECK_EQ_U(nframes, 2); /* only tasks 1 and 2 (poc 0, 2) remain */
    if (nframes == 2) {
        CHECK_EQ_I(frames[0].poc, 0);
        CHECK_EQ_I(frames[1].poc, 2);
    }
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_READY);
    chevc_session_destroy(s);
    s = NULL;

    /* --- Cancel inflight task: session ERROR, recover required --- */
    chevc_test_backend_set_auto_complete(bctx, 0);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_MOCK, 0, 0, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
    CHECK_ST(chevc_session_cancel_task(s, 1), CHEVC_OK);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
    CHECK_EQ_U(ev.status, CHEVC_ERR_CANCELLED);
    CHECK(chevc_test_backend_cancel_count(bctx) >= 1u);
    CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
    CHECK_EQ_U(stats.tasks_cancelled, 6);
    CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_READY);
    chevc_session_destroy(s);
    s = NULL;

    /* --- cancel_all with inflight task -> ERROR --- */
    chevc_test_backend_set_auto_complete(bctx, 0);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
    CHECK_ST(chevc_session_cancel_all(s), CHEVC_OK);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
    CHECK_EQ_U(ev.status, CHEVC_ERR_CANCELLED);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    chevc_session_destroy(s);
    s = NULL;

    /* --- cancel_all with only pending tasks -> no ERROR --- */
    chevc_test_backend_set_auto_complete(bctx, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
    CHECK_EQ_U(stats.pending_queue_depth, 6);
    CHECK_ST(chevc_session_cancel_all(s), CHEVC_OK);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_DRAINING);
    CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
    CHECK_EQ_U(stats.pending_queue_depth, 0);
    CHECK_EQ_U(stats.tasks_cancelled, 6);
    CHECK_ST(chevc_session_finish_input(s), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
    CHECK_EQ_U(pr.drain_complete, 1);
    chevc_session_destroy(s);
    s = NULL;

    /* --- recover refused while consumer holds a frame --- */
    chevc_test_backend_set_auto_complete(bctx, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    {
        chevc_frame fr;
        int guard = 0;
        for (;;) {
            memset(&pr, 0, sizeof(pr));
            st = chevc_session_pump(s, (uint64_t)guard, &pr);
            CHECK_ST(st, CHEVC_OK);
            if (st != CHEVC_OK)
                break;
            if (chevc_session_next_frame(s, &fr) == CHEVC_OK)
                break; /* hold this frame */
            if (pr.drain_complete || ++guard > 100)
                break;
        }
        CHECK_ST(chevc_session_recover(s), CHEVC_ERR_STATE);
        CHECK_ST(chevc_session_release_frame(s, fr.frame_id), CHEVC_OK);
        CHECK_ST(chevc_session_release_frame(s, fr.frame_id), CHEVC_ERR_NOT_FOUND);
        CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    }
    chevc_session_destroy(s);
    CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0);
    be->ops->destroy(be->ctx);
    free(data);
}

static void test_session_backend_errors_and_origins(void)
{
    size_t size = 0;
    uint8_t *data = tu_read_file(g_path_main, &size);
    struct chevc_backend *be = NULL;
    void *bctx;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    chevc_pump_result pr;
    chevc_session_state state;
    chevc_error_event ev;
    chevc_session_stats stats;
    chevc_status st;
    size_t c = 0;

    CHECK(data != NULL);
    CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
    bctx = chevc_test_backend_ctx(be);

    /* --- completion reports failure (with D5500-style result code) --- */
    chevc_test_backend_set_auto_complete(bctx, 1);
    chevc_test_backend_set_completion_failure(bctx, (int32_t)CHEVC_ERR_BACKEND_FAILURE, 1, 0x8010u, 0xC7u);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_MOCK, 0, 0, 2);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_ERR_BACKEND_FAILURE);
    CHECK_EQ_U(pr.tasks_failed, 1);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
    CHECK_EQ_U(ev.status, CHEVC_ERR_BACKEND_FAILURE);
    CHECK_EQ_U(ev.stage, CHEVC_STAGE_BACKEND);
    CHECK_EQ_U(ev.detail_code, 0x8010u);
    CHECK_EQ_U(ev.task_id, 1);
    CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
    CHECK_EQ_U(stats.tasks_failed, 1);
    CHECK_EQ_U(stats.tasks_cancelled, 5);
    CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0);
    /* reset failure during recovery keeps ERROR */
    chevc_test_backend_set_reset_failure(bctx, (int32_t)CHEVC_ERR_HW_UNAVAILABLE, 1);
    CHECK_ST(chevc_session_recover(s), CHEVC_ERR_HW_UNAVAILABLE);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_READY);
    chevc_session_destroy(s);
    s = NULL;

    /* --- submit_task HW_UNAVAILABLE is fatal --- */
    chevc_test_backend_set_auto_complete(bctx, 1);
    chevc_test_backend_set_submit_failure(bctx, (int32_t)CHEVC_ERR_HW_UNAVAILABLE, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_ERR_HW_UNAVAILABLE);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
    CHECK_EQ_U(ev.status, CHEVC_ERR_HW_UNAVAILABLE);
    CHECK_EQ_U(ev.stage, CHEVC_STAGE_BACKEND);
    CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    chevc_session_destroy(s);
    s = NULL;

    /* --- submit_task QUEUE_FULL: retried later without error --- */
    chevc_test_backend_set_submit_failure(bctx, (int32_t)CHEVC_ERR_QUEUE_FULL, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
    CHECK_EQ_U(pr.tasks_dispatched, 0);
    CHECK_EQ_U(pr.inflight, 0);
    CHECK_EQ_U(pr.queue_depth, 6);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 1, &pr), CHEVC_OK);
    CHECK_EQ_U(pr.tasks_dispatched, 1);
    CHECK_EQ_U(pr.queue_depth, 5);
    chevc_session_destroy(s);
    s = NULL;

    /* --- alloc_buffer / alloc_frame failures are fatal --- */
    chevc_test_backend_set_alloc_failure(bctx, (int32_t)CHEVC_ERR_HW_UNAVAILABLE, 0, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_ERR_HW_UNAVAILABLE);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    chevc_session_destroy(s);
    s = NULL;

    chevc_test_backend_set_alloc_failure(bctx, (int32_t)CHEVC_ERR_BACKEND_FAILURE, 1, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_ERR_BACKEND_FAILURE);
    CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
    CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    chevc_session_destroy(s);
    s = NULL;

    /* --- completion origin mismatch -> ORIGIN_VIOLATION, frame never delivered --- */
    chevc_test_backend_set_override_completion_origin(bctx, CHEVC_FRAME_ORIGIN_D5500_HARDWARE, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_ERR_ORIGIN_VIOLATION);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
    CHECK_EQ_U(ev.status, CHEVC_ERR_ORIGIN_VIOLATION);
    {
        chevc_frame fr;
        CHECK_ST(chevc_session_next_frame(s, &fr), CHEVC_ERR_STATE);
    }
    chevc_test_backend_set_override_completion_origin(bctx, 0, 0);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    chevc_session_destroy(s);
    s = NULL;

    /* --- alloc_frame claiming D5500_HARDWARE origin on a MOCK backend --- */
    chevc_test_backend_set_override_frame_origin(bctx, CHEVC_FRAME_ORIGIN_D5500_HARDWARE, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_ERR_ORIGIN_VIOLATION);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
    CHECK_EQ_U(ev.status, CHEVC_ERR_ORIGIN_VIOLATION);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0);
    chevc_test_backend_set_override_frame_origin(bctx, 0, 0);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    chevc_session_destroy(s);
    s = NULL;

    /* --- requires_firmware without a firmware path -> FIRMWARE error --- */
    chevc_test_backend_set_requires_firmware(bctx, 1);
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
    memset(&pr, 0, sizeof(pr));
    CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_ERR_FIRMWARE);
    CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
    CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
    CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
    CHECK_EQ_U(ev.status, CHEVC_ERR_FIRMWARE);
    CHECK_EQ_U(ev.stage, CHEVC_STAGE_FIRMWARE);
    CHECK_ST(chevc_session_recover(s), CHEVC_OK);
    chevc_test_backend_set_requires_firmware(bctx, 0);
    chevc_session_destroy(s);
    s = NULL;

    /* --- strict limits reject the sample when dpb limit is lowered --- */
    {
        chevc_host_config scfg;
        cfg_init(&scfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_MOCK,
                 CHEVC_HOST_FLAG_STRICT_LIMITS, 0, 2);
        scfg.limits.max_dpb_pictures = 4; /* sample SPS dpb_size = 5 */
        CHECK_ST(chevc_session_create(&scfg, &s), CHEVC_OK);
        st = chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM);
        CHECK_ST(st, CHEVC_ERR_LIMIT_EXCEEDED);
        CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
        CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
        CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
        CHECK_EQ_U(ev.status, CHEVC_ERR_LIMIT_EXCEEDED);
        CHECK_EQ_U(ev.stage, CHEVC_STAGE_BITSTREAM);
        CHECK_ST(chevc_session_recover(s), CHEVC_OK);
        chevc_session_destroy(s);
        s = NULL;
    }

    /* --- timeout race: completion arrives before the deadline --- */
    {
        chevc_host_config tcfg;
        cfg_init(&tcfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE, CHEVC_CAP_MOCK, 0, 100, 1);
        chevc_test_backend_set_auto_complete(bctx, 0);
        CHECK_ST(chevc_session_create(&tcfg, &s), CHEVC_OK);
        CHECK_ST(chevc_session_feed(s, data, 64, &c, 0u), CHEVC_OK);
        memset(&pr, 0, sizeof(pr));
        CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
        /* feed only 64 bytes: no AU finalized yet, so force a task by feeding whole */
        chevc_session_destroy(s);
        s = NULL;
        CHECK_ST(chevc_session_create(&tcfg, &s), CHEVC_OK);
        CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
        memset(&pr, 0, sizeof(pr));
        CHECK_ST(chevc_session_pump(s, 0, &pr), CHEVC_OK);
        CHECK_EQ_U(pr.inflight, 1);
        chevc_test_backend_release(bctx, 1);
        memset(&pr, 0, sizeof(pr));
        CHECK_ST(chevc_session_pump(s, 50, &pr), CHEVC_OK); /* well before deadline */
        CHECK_EQ_U(pr.completions_processed, 1);
        CHECK_EQ_U(pr.frames_decoded, 1);
        CHECK_EQ_U(pr.tasks_timed_out, 0);
        CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
        CHECK_EQ_U(state, CHEVC_SESSION_DRAINING); /* input EOS already signalled */
        CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_AGAIN);
        chevc_session_destroy(s);
        s = NULL;
    }

    be->ops->destroy(be->ctx);
    free(data);
}

/* Load and concatenate two sample files (for HOST-3 continuous SPS tests). */
static int load_concat(const char *p1, const char *p2, uint8_t **out_data, size_t *out_size)
{
    size_t s1 = 0, s2 = 0;
    uint8_t *a = tu_read_file(p1, &s1);
    uint8_t *b = tu_read_file(p2, &s2);
    uint8_t *cat;

    if (a == NULL || b == NULL) {
        free(a);
        free(b);
        return 0;
    }
    cat = (uint8_t *)malloc(s1 + s2);
    if (cat == NULL) {
        free(a);
        free(b);
        return 0;
    }
    memcpy(cat, a, s1);
    memcpy(cat + s1, b, s2);
    free(a);
    free(b);
    *out_data = cat;
    *out_size = s1 + s2;
    return 1;
}

/*
 * HOST-1 regression: max_inflight_tasks=2, a completion failure arrives while
 * the sibling task's completion is already queued inside the backend (and not
 * yet polled).  The backend still references the sibling's input buffer and
 * output surface: cancel returns NOT_FOUND and free_buffer/free_frame return
 * CHEVC_ERR_STATE.  The Host must retain those descriptors in its deferred
 * list, then release them after backend->reset() in recover() and destroy().
 */
static void test_session_error_path_deferred_release(void)
{
    size_t size = 0;
    uint8_t *data = tu_read_file(g_path_main, &size);
    int variant;

    CHECK(data != NULL);
    if (data == NULL)
        return;

    for (variant = 0; variant < 2; variant++) {
        struct chevc_backend *be = NULL;
        void *bctx;
        chevc_host_config cfg;
        chevc_session *s = NULL;
        chevc_status st;
        size_t c = 0;
        chevc_pump_result pr;
        chevc_session_state state;
        chevc_error_event ev;
        uint64_t now = 0;
        int guard = 0;

        CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
        bctx = chevc_test_backend_ctx(be);
        chevc_test_backend_set_ref_hold(bctx, 1);
        /* Third accepted submit (ordinal 2) fails its completion; the next
         * task (fourth submit) is already in flight and its completion is
         * queued behind the failing one in the same backend pump. */
        chevc_test_backend_set_completion_failure_at(bctx, 2, (int32_t)CHEVC_ERR_BACKEND_FAILURE,
                                                     0x1234u, 0x77u);
        cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE,
                 CHEVC_CAP_MOCK, 0, 1000, 2);
        cfg.max_queued_tasks = 8;
        cfg.max_output_frames = 8;
        CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
        CHECK_ST(chevc_session_feed(s, data, size, &c, CHEVC_FEED_FLAG_END_OF_STREAM), CHEVC_OK);
        memset(&pr, 0, sizeof(pr));
        for (;;) {
            memset(&pr, 0, sizeof(pr));
            st = chevc_session_pump(s, now, &pr);
            if (st != CHEVC_OK)
                break;
            now += 33;
            if (++guard > 200)
                break;
        }
        CHECK_ST(st, CHEVC_ERR_BACKEND_FAILURE);
        CHECK_EQ_U(pr.tasks_failed, 1);
        CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
        CHECK_EQ_U(state, CHEVC_SESSION_ERROR);
        CHECK_ST(chevc_session_get_last_error(s, &ev), CHEVC_OK);
        CHECK_EQ_U(ev.status, CHEVC_ERR_BACKEND_FAILURE);
        CHECK(chevc_test_backend_queued_completions(bctx) >= 1u);
        CHECK(chevc_test_backend_open_buffers(bctx) >= 1u);
        CHECK(chevc_test_backend_open_frames(bctx) >= 1u);
        if (variant == 0) {
            CHECK_ST(chevc_session_recover(s), CHEVC_OK);
            CHECK_EQ_U(chevc_test_backend_reset_count(bctx), 1u);
            CHECK_EQ_U(chevc_test_backend_queued_completions(bctx), 0u);
            CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0u);
            CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0u);
            CHECK_ST(chevc_session_get_state(s, &state), CHEVC_OK);
            CHECK_EQ_U(state, CHEVC_SESSION_READY);
            chevc_session_destroy(s);
            s = NULL;
        } else {
            /* destroy without recover must also reset + flush deferred frees */
            chevc_session_destroy(s);
            s = NULL;
            CHECK_EQ_U(chevc_test_backend_reset_count(bctx), 1u);
            CHECK_EQ_U(chevc_test_backend_queued_completions(bctx), 0u);
        }
        CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0u);
        CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0u);
        be->ops->destroy(be->ctx);
    }
    free(data);
}

/*
 * HOST-2 regression: tasks/surfaces/frames use conformance-cropped visible
 * luma dimensions by default and expose coded pre-crop geometry metadata:
 *   128x96 8-bit main   -> 128x96 visible, 128x96 coded, no crop
 *   160x120 10-bit main10 -> 160x120 visible, 160x120 coded, no crop
 *   1920x1080 VT 30f stream -> 1920x1080 visible, 1920x1088 coded, crop bottom 4
 */
static void test_session_geometry_visible_cropped(void)
{
    struct chevc_backend *be = NULL;
    void *bctx;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    chevc_status st;
    frame_cap frames[64];
    int nframes = 0;
    chevc_pump_result total;
    chevc_task_desc td;
    chevc_session_stats stats;
    size_t size = 0;
    uint8_t *data;
    int i;

    CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
    bctx = chevc_test_backend_ctx(be);

    /* --- 128x96 8-bit main sample --- */
    data = tu_read_file(g_path_main, &size);
    CHECK(data != NULL);
    if (data != NULL) {
        cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE,
                 CHEVC_CAP_MOCK, 0, 1000, 4);
        CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
        st = drive_full(s, data, size, 0, frames, 64, &nframes, &total);
        CHECK_ST(st, CHEVC_OK);
        CHECK_EQ_U(nframes, 6);
        for (i = 0; i < nframes && i < 64; i++) {
            CHECK_EQ_U(frames[i].width, 128);
            CHECK_EQ_U(frames[i].height, 96);
            CHECK_EQ_U(frames[i].pic_w, 128);
            CHECK_EQ_U(frames[i].pic_h, 96);
            CHECK_EQ_U(frames[i].conf_flag, 0);
            CHECK_EQ_U(frames[i].crop_b, 0);
            CHECK_EQ_U(frames[i].subw, 2);
            CHECK_EQ_U(frames[i].subh, 2);
            CHECK_EQ_U(frames[i].bdl, 8);
            CHECK_EQ_U(frames[i].bdc, 8);
        }
        memset(&td, 0, sizeof(td));
        CHECK(chevc_test_backend_last_task(bctx, &td) == 1);
        CHECK_EQ_U(td.width, 128);
        CHECK_EQ_U(td.height, 96);
        CHECK_EQ_U(td.pic_width_in_luma_samples, 128);
        CHECK_EQ_U(td.pic_height_in_luma_samples, 96);
        CHECK_EQ_U(td.conformance_window_flag, 0);
        chevc_session_destroy(s);
        s = NULL;
        CHECK(chevc_test_backend_open_buffers(bctx) == 0u && chevc_test_backend_open_frames(bctx) == 0u);
        free(data);
    }

    /* --- 160x120 10-bit main10 sample --- */
    data = tu_read_file(g_path_main10, &size);
    CHECK(data != NULL);
    if (data != NULL) {
        cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE,
                 CHEVC_CAP_MOCK, 0, 1000, 4);
        CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
        st = drive_full(s, data, size, 0, frames, 64, &nframes, &total);
        CHECK_ST(st, CHEVC_OK);
        CHECK_EQ_U(nframes, 6);
        for (i = 0; i < nframes && i < 64; i++) {
            CHECK_EQ_U(frames[i].poc, i);
            CHECK_EQ_U(frames[i].width, 160);
            CHECK_EQ_U(frames[i].height, 120);
            CHECK_EQ_U(frames[i].pic_w, 160);
            CHECK_EQ_U(frames[i].pic_h, 120);
            CHECK_EQ_U(frames[i].conf_flag, 0);
            CHECK_EQ_U(frames[i].bdl, 10);
            CHECK_EQ_U(frames[i].bdc, 10);
        }
        memset(&td, 0, sizeof(td));
        CHECK(chevc_test_backend_last_task(bctx, &td) == 1);
        CHECK_EQ_U(td.width, 160);
        CHECK_EQ_U(td.height, 120);
        CHECK_EQ_U(td.pic_width_in_luma_samples, 160);
        CHECK_EQ_U(td.pic_height_in_luma_samples, 120);
        CHECK_EQ_U(td.bit_depth_luma, 10);
        CHECK_EQ_U(td.bit_depth_chroma, 10);
        chevc_session_destroy(s);
        s = NULL;
        free(data);
    }

    /* --- 1920x1080@30 VT sample: visible 1920x1080 vs coded 1920x1088 --- */
    data = tu_read_file(g_path_vt30, &size);
    CHECK(data != NULL);
    if (data != NULL) {
        cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE,
                 CHEVC_CAP_MOCK, 0, 1000, 4);
        CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
        memset(frames, 0, sizeof(frames));
        st = drive_full(s, data, size, 0, frames, 64, &nframes, &total);
        CHECK_ST(st, CHEVC_OK);
        CHECK_EQ_U(nframes, 30);
        for (i = 0; i < nframes && i < 64; i++) {
            CHECK_EQ_U(frames[i].poc, i);
            CHECK_EQ_U(frames[i].width, 1920);
            CHECK_EQ_U(frames[i].height, 1080);
            CHECK_EQ_U(frames[i].pic_w, 1920);
            CHECK_EQ_U(frames[i].pic_h, 1088);
            CHECK_EQ_U(frames[i].conf_flag, 1);
            CHECK_EQ_U(frames[i].crop_l, 0);
            CHECK_EQ_U(frames[i].crop_r, 0);
            CHECK_EQ_U(frames[i].crop_t, 0);
            CHECK_EQ_U(frames[i].crop_b, 4);
            CHECK_EQ_U(frames[i].subw, 2);
            CHECK_EQ_U(frames[i].subh, 2);
            CHECK_EQ_U(frames[i].bdl, 8);
            CHECK_EQ_U(frames[i].bdc, 8);
        }
        memset(&td, 0, sizeof(td));
        CHECK(chevc_test_backend_last_task(bctx, &td) == 1);
        CHECK_EQ_U(td.width, 1920);
        CHECK_EQ_U(td.height, 1080);
        CHECK_EQ_U(td.pic_width_in_luma_samples, 1920);
        CHECK_EQ_U(td.pic_height_in_luma_samples, 1088);
        CHECK_EQ_U(td.conformance_window_flag, 1);
        CHECK_EQ_U(td.conf_win_bottom_offset, 4);
        CHECK_EQ_U(td.sub_width_c, 2);
        CHECK_EQ_U(td.sub_height_c, 2);
        memset(&stats, 0, sizeof(stats));
        CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
        CHECK_EQ_U(stats.tasks_completed, 30);
        CHECK_EQ_U(stats.tasks_failed, 0);
        chevc_session_destroy(s);
        s = NULL;
        free(data);
    }

    be->ops->destroy(be->ctx);
}

/*
 * HOST-3 regression: concatenate main 128x96 8-bit + main10 160x120 10-bit
 * normal streams in ONE session without EOS/finish_input/recover in between.
 * Both use sps_id/pps_id 0.  Every AU must keep the parameters captured at
 * its first slice: main frames (including the last delayed AU) stay
 * 128x96/8-bit, main10 frames become 160x120/10-bit.
 */
static void test_session_continuous_sps_overwrite(void)
{
    uint8_t *cat = NULL;
    size_t cat_size = 0;
    struct chevc_backend *be = NULL;
    void *bctx;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    chevc_status st;
    frame_cap frames[16];
    int nframes = 0;
    chevc_pump_result total;
    chevc_session_stats stats;
    chevc_task_desc td;
    int i;

    CHECK(load_concat(g_path_main, g_path_main10, &cat, &cat_size) == 1);
    if (cat == NULL)
        return;

    CHECK_ST(chevc_test_backend_create(&be), CHEVC_OK);
    bctx = chevc_test_backend_ctx(be);
    cfg_init(&cfg, be, CHEVC_NAL_FORMAT_ANNEX_B, CHEVC_ORIGIN_MASK_NON_HARDWARE,
             CHEVC_CAP_MOCK, 0, 1000, 2);
    cfg.max_queued_tasks = 32;
    cfg.max_output_frames = 32;
    CHECK_ST(chevc_session_create(&cfg, &s), CHEVC_OK);
    memset(frames, 0, sizeof(frames));
    st = drive_full(s, cat, cat_size, 0, frames, 16, &nframes, &total);
    CHECK_ST(st, CHEVC_OK);
    if (st == CHEVC_OK) {
        CHECK_EQ_U(nframes, 12);
        CHECK_EQ_U(total.drain_complete, 1);
        CHECK_EQ_U(total.tasks_failed, 0);
        for (i = 0; i < nframes && i < 16; i++) {
            if (i < 6) {
                CHECK_EQ_U(frames[i].poc, i);
                CHECK_EQ_U(frames[i].width, 128);
                CHECK_EQ_U(frames[i].height, 96);
                CHECK_EQ_U(frames[i].pic_w, 128);
                CHECK_EQ_U(frames[i].pic_h, 96);
                CHECK_EQ_U(frames[i].bdl, 8);
                CHECK_EQ_U(frames[i].bdc, 8);
            } else {
                CHECK_EQ_U(frames[i].poc, i - 6);
                CHECK_EQ_U(frames[i].width, 160);
                CHECK_EQ_U(frames[i].height, 120);
                CHECK_EQ_U(frames[i].pic_w, 160);
                CHECK_EQ_U(frames[i].pic_h, 120);
                CHECK_EQ_U(frames[i].bdl, 10);
                CHECK_EQ_U(frames[i].bdc, 10);
            }
            CHECK_EQ_U(frames[i].origin, (uint32_t)CHEVC_FRAME_ORIGIN_MOCK);
            CHECK_EQ_U(frames[i].placeholder, 1);
        }
        memset(&stats, 0, sizeof(stats));
        CHECK_ST(chevc_session_get_stats(s, &stats), CHEVC_OK);
        CHECK_EQ_U(stats.tasks_enqueued, 12);
        CHECK_EQ_U(stats.tasks_completed, 12);
        CHECK_EQ_U(stats.tasks_failed, 0);
        memset(&td, 0, sizeof(td));
        CHECK(chevc_test_backend_last_task(bctx, &td) == 1);
        CHECK_EQ_U(td.width, 160);
        CHECK_EQ_U(td.height, 120);
        CHECK_EQ_U(td.bit_depth_luma, 10);
        CHECK_EQ_U(td.bit_depth_chroma, 10);
        CHECK_EQ_U(td.pic_width_in_luma_samples, 160);
        CHECK_EQ_U(td.pic_height_in_luma_samples, 120);
    }
    chevc_session_destroy(s);
    CHECK_EQ_U(chevc_test_backend_open_buffers(bctx), 0u);
    CHECK_EQ_U(chevc_test_backend_open_frames(bctx), 0u);
    be->ops->destroy(be->ctx);
    free(cat);
}

void register_session_tests(void)
{
    register_test("session_full_mock_decode", test_session_full_mock_decode);
    register_test("session_len4_hvcc_misuse", test_session_len4_hvcc_and_misuse);
    register_test("session_create_validation", test_session_create_validation);
    register_test("session_timeout_recover", test_session_timeout_and_recover);
    register_test("session_cancel_paths", test_session_cancel_paths);
    register_test("session_backend_errors_origins", test_session_backend_errors_and_origins);
    register_test("session_error_path_deferred_release", test_session_error_path_deferred_release);
    register_test("session_geometry_visible_cropped", test_session_geometry_visible_cropped);
    register_test("session_continuous_sps_overwrite", test_session_continuous_sps_overwrite);
}
