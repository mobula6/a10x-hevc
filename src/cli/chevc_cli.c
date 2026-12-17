/* SPDX-License-Identifier: MIT */
/*
 * chevc_cli.c -- offline CLI for the cinehevc Host prototype.
 *
 *   cinehevc_cli --input FILE --format annexb|len4|len2|len1
 *                --backend offline|none|mock [--json] [--hvcc FILE]
 *                [--strict] [--trace] [--max-inflight N] [--timeout MS]
 *
 * Modes:
 *   offline : pure Host parser + DPB simulation (no backend at all)
 *   none    : attaches the disabled/null backend (chevc_null_backend.h) and
 *             requests D5500 hardware -> proves the CHEVC_ERR_HW_UNAVAILABLE path
 *   mock    : attaches a mock backend provided at link time through the weak
 *             symbol chevc_cli_mock_provider_create() (the project mock lives
 *             in src/mock; host tests link tests/host/chevc_test_backend.c);
 *             every produced frame is still origin=MOCK with SYNTHETIC flag.
 *
 * Never touches devices, firmware images, network or audio.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cinehevc/cinehevc.h"
#include "cinehevc/cinehevc_backend.h"
#include "cinehevc/chevc_null_backend.h"

/* Weak default: no mock provider linked.  A strong definition overrides it. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((weak)) struct chevc_backend *chevc_cli_mock_provider_create(void)
{
    return NULL;
}
#else
struct chevc_backend *chevc_cli_mock_provider_create(void);
#endif

/* ------------------------------------------------------------------------- */
/* Small dynamic helpers                                                     */
/* ------------------------------------------------------------------------- */

static void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1u);
    if (q == NULL) {
        fprintf(stderr, "cinehevc_cli: out of memory\n");
        exit(70);
    }
    return q;
}

static uint8_t *read_file(const char *path, size_t *out_size)
{
    FILE *f = fopen(path, "rb");
    long sz;
    uint8_t *buf;
    size_t got;

    if (f == NULL)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    sz = ftell(f);
    if (sz < 0 || sz > (long)(64 * 1024 * 1024)) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    buf = (uint8_t *)malloc((size_t)sz ? (size_t)sz : 1u);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) {
        free(buf);
        return NULL;
    }
    *out_size = (size_t)sz;
    return buf;
}

/* ------------------------------------------------------------------------- */
/* Analysis data collected by the pure Host parser                           */
/* ------------------------------------------------------------------------- */

typedef struct cli_nal {
    uint32_t index;
    uint32_t size;
    uint8_t type;
    uint8_t layer_id;
    uint8_t tid_plus1;
} cli_nal;

typedef struct cli_au {
    uint64_t au_index;
    int32_t poc;
    uint32_t poc_lsb;
    uint32_t nal_count;
    uint32_t slice_count;
    uint32_t byte_size;
    uint32_t first_nal_type;
    uint8_t slice_type;
    uint8_t is_idr;
    uint8_t is_irap;
    uint8_t no_output_of_prior_pics;
    uint8_t has_aud;
    uint8_t has_sei;
    uint8_t has_ps;
    uint8_t rps_is_explicit;
    uint32_t rps_neg;
    uint32_t rps_pos;
    uint32_t rps_delta;
    uint8_t sao_luma;
    uint8_t sao_chroma;
    int16_t slice_qp_delta;
    uint32_t slice_header_bytes;
    uint8_t pic_output_flag;
} cli_au;

typedef struct cli_dpb_event {
    char type[16];
    uint32_t au_index;
    uint32_t slot;
    uint32_t surface_id;
    uint32_t task_id;
    int32_t poc;
    uint32_t flags;
} cli_dpb_event;

typedef struct cli_type_count {
    char name[24];
    uint32_t count;
} cli_type_count;

typedef struct cli_frame_rec {
    uint32_t frame_id;
    uint32_t task_id;
    int32_t poc;
    uint32_t origin;
    uint32_t flags;
    uint8_t is_placeholder;
    uint8_t bit_depth_luma;
    uint8_t bit_depth_chroma;
    uint8_t chroma_format_idc;
    uint32_t width;
    uint32_t height;
    uint32_t format;
} cli_frame_rec;

typedef struct cli_trace_rec {
    uint32_t kind;
    uint32_t cmd_code;
    uint32_t evidence;
    int32_t status;
    uint32_t task_id;
    int64_t value0;
    int64_t value1;
} cli_trace_rec;

typedef struct cli_analysis {
    int parsed;
    chevc_status error_status;
    const char *error_stage;
    char error_msg[128];
    cli_nal *nals;
    uint32_t nal_count, nal_cap;
    cli_type_count type_counts[64];
    uint32_t type_count_n;
    cli_au *aus;
    uint32_t au_count, au_cap;
    cli_dpb_event *events;
    uint32_t event_count, event_cap;
    cli_frame_rec *frames;
    uint32_t frame_count, frame_cap;
    cli_trace_rec *trace;
    uint32_t trace_count, trace_cap;
    chevc_stream_info stream_info;
    chevc_vps_info vps[1];
    uint32_t vps_n;
    chevc_sps_info sps[CHEVC_MAX_SPS_SLOTS];
    uint32_t sps_n;
    chevc_pps_info pps[CHEVC_MAX_PPS_SLOTS];
    uint32_t pps_n;
    uint32_t dpb_outputs;
    uint32_t dpb_begins;
    int dpb_created;
} cli_analysis;

static void add_type_count(cli_analysis *a, const char *name)
{
    uint32_t i;
    for (i = 0; i < a->type_count_n; i++) {
        if (strcmp(a->type_counts[i].name, name) == 0) {
            a->type_counts[i].count++;
            return;
        }
    }
    if (a->type_count_n < 64u) {
        snprintf(a->type_counts[a->type_count_n].name, sizeof(a->type_counts[0].name), "%s", name);
        a->type_counts[a->type_count_n].count = 1;
        a->type_count_n++;
    }
}

static void add_nal(cli_analysis *a, const chevc_nal_ref *n)
{
    cli_nal *e;
    if (a->nal_count == a->nal_cap) {
        a->nal_cap = a->nal_cap ? a->nal_cap * 2u : 64u;
        a->nals = (cli_nal *)xrealloc(a->nals, (size_t)a->nal_cap * sizeof(cli_nal));
    }
    e = &a->nals[a->nal_count];
    e->index = a->nal_count;
    e->size = n->size;
    e->type = n->nal_unit_type;
    e->layer_id = n->nuh_layer_id;
    e->tid_plus1 = n->nuh_temporal_id_plus1;
    a->nal_count++;
    add_type_count(a, chevc_nal_type_name(n->nal_unit_type));
}

static void add_au(cli_analysis *a, const cli_au *au)
{
    if (a->au_count == a->au_cap) {
        a->au_cap = a->au_cap ? a->au_cap * 2u : 16u;
        a->aus = (cli_au *)xrealloc(a->aus, (size_t)a->au_cap * sizeof(cli_au));
    }
    a->aus[a->au_count++] = *au;
}

static cli_dpb_event *add_event(cli_analysis *a, const char *type, uint32_t au_index,
                                uint32_t slot, uint32_t surface_id, uint32_t task_id,
                                int32_t poc, uint32_t flags)
{
    cli_dpb_event *e;
    if (a->event_count == a->event_cap) {
        a->event_cap = a->event_cap ? a->event_cap * 2u : 32u;
        a->events = (cli_dpb_event *)xrealloc(a->events, (size_t)a->event_cap * sizeof(cli_dpb_event));
    }
    e = &a->events[a->event_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->type, sizeof(e->type), "%s", type);
    e->au_index = au_index;
    e->slot = slot;
    e->surface_id = surface_id;
    e->task_id = task_id;
    e->poc = poc;
    e->flags = flags;
    return e;
}

static void add_frame(cli_analysis *a, const chevc_frame *f)
{
    cli_frame_rec *r;
    if (a->frame_count == a->frame_cap) {
        a->frame_cap = a->frame_cap ? a->frame_cap * 2u : 16u;
        a->frames = (cli_frame_rec *)xrealloc(a->frames, (size_t)a->frame_cap * sizeof(cli_frame_rec));
    }
    r = &a->frames[a->frame_count++];
    memset(r, 0, sizeof(*r));
    r->frame_id = f->frame_id;
    r->task_id = f->task_id;
    r->poc = f->poc;
    r->origin = f->origin;
    r->flags = f->flags;
    r->is_placeholder = f->is_placeholder;
    r->bit_depth_luma = f->bit_depth_luma;
    r->bit_depth_chroma = f->bit_depth_chroma;
    r->chroma_format_idc = f->chroma_format_idc;
    r->width = f->width;
    r->height = f->height;
    r->format = f->format;
}

static void cli_trace_hook(void *user_data, const chevc_trace_event *ev)
{
    cli_analysis *a = (cli_analysis *)user_data;
    cli_trace_rec *r;
    if (a == NULL || ev == NULL)
        return;
    if (a->trace_count == a->trace_cap) {
        a->trace_cap = a->trace_cap ? a->trace_cap * 2u : 32u;
        a->trace = (cli_trace_rec *)xrealloc(a->trace, (size_t)a->trace_cap * sizeof(cli_trace_rec));
    }
    r = &a->trace[a->trace_count++];
    r->kind = ev->kind;
    r->cmd_code = ev->cmd_code;
    r->evidence = ev->evidence;
    r->status = ev->status;
    r->task_id = ev->task_id;
    r->value0 = ev->value0;
    r->value1 = ev->value1;
}

static void analysis_set_error(cli_analysis *a, chevc_status st, const char *stage, const char *msg)
{
    if (a->error_status != CHEVC_OK)
        return;
    a->error_status = st;
    a->error_stage = stage;
    snprintf(a->error_msg, sizeof(a->error_msg), "%s", msg ? msg : "");
}

/* Simulated DPB handling for one parsed AU (offline mode). */
static void offline_dpb_process(cli_analysis *a, chevc_parser *parser, const chevc_access_unit *au,
                                chevc_dpb **dpb_io, uint32_t *next_surface)
{
    chevc_dpb *dpb = *dpb_io;
    const chevc_slice_info *sl = &au->slices[0];
    chevc_sps_info sps;
    chevc_rps rps;
    chevc_slice_header_ext ext;
    chevc_dpb_picture_req req;
    chevc_dpb_output out;
    chevc_status st;
    uint32_t slot = 0;
    uint32_t surface_id;
    uint32_t i;
    int ref_nal;

    /*
     * HOST-3: use the parser's immutable per-AU SPS/PPS/RPS snapshot so a
     * same-id parameter-set overwrite later in the stream cannot re-bind an
     * already returned AU (e.g. concatenated main + main10 normal streams).
     */
    memset(&sps, 0, sizeof(sps));
    memset(&rps, 0, sizeof(rps));
    st = chevc_parser_get_au_params(parser, &sps, NULL, &rps);
    if (st != CHEVC_OK) {
        analysis_set_error(a, CHEVC_ERR_INVALID_BITSTREAM, "dpb", "missing AU parameter snapshot");
        return;
    }
    memset(&ext, 0, sizeof(ext));
    ext.pic_output_flag = 1;
    (void)chevc_parser_get_slice_ext(parser, 0, &ext);
    if (dpb == NULL) {
        chevc_dpb_config dcfg;
        memset(&dcfg, 0, sizeof(dcfg));
        dcfg.struct_size = (uint32_t)sizeof(dcfg);
        dcfg.max_dpb_pictures = 0; /* default 16 */
        dcfg.max_surfaces = 0;     /* default 22 */
        dcfg.max_num_reorder_pics = sps.sps_max_num_reorder_pics;
        st = chevc_dpb_create(&dcfg, &dpb);
        if (st != CHEVC_OK) {
            analysis_set_error(a, st, "dpb", "dpb_create failed");
            return;
        }
        a->dpb_created = 1;
        *dpb_io = dpb;
    }
    /* H.265 RPS reference marking runs before the current picture reserves
     * its DPB slot; apply it first so stale references free storage at full
     * DPB capacity (e.g. VideoToolbox 1080p streams with dpb_size=5). */
    st = chevc_dpb_apply_rps(dpb, au->poc, &rps);
    if (st != CHEVC_OK) {
        add_event(a, "error", (uint32_t)au->au_index, 0, 0, (uint32_t)au->au_index + 1u, au->poc,
                  (uint32_t)st);
        analysis_set_error(a, st, "dpb", "dpb_apply_rps failed (missing reference)");
        return;
    }
    surface_id = ++(*next_surface);
    memset(&req, 0, sizeof(req));
    req.struct_size = (uint32_t)sizeof(req);
    req.surface_id = surface_id;
    req.task_id = (uint32_t)au->au_index + 1u;
    req.poc = au->poc;
    req.nal_unit_type = sl->nal_unit_type;
    req.is_idr = au->is_idr;
    req.is_irap = au->is_irap;
    req.is_bla = sl->is_bla;
    req.is_cra = sl->is_cra;
    req.no_output_of_prior_pics_flag = au->no_output_of_prior_pics_flag;
    ref_nal = !(sl->nal_unit_type <= 8u && (sl->nal_unit_type & 1u) == 0u);
    req.is_reference = (uint8_t)ref_nal;
    req.output_flag = ext.pic_output_flag ? 1u : 0u;
    req.needed_for_output = req.output_flag;
    st = chevc_dpb_begin_picture(dpb, &req, &slot);
    if (st != CHEVC_OK) {
        add_event(a, "error", (uint32_t)au->au_index, 0, surface_id, req.task_id, au->poc, (uint32_t)st);
        analysis_set_error(a, st, "dpb", "dpb_begin_picture failed");
        return;
    }
    a->dpb_begins++;
    add_event(a, "apply_rps", (uint32_t)au->au_index, slot, surface_id, req.task_id, au->poc,
              (rps.num_negative_pics << 16) | rps.num_positive_pics);
    add_event(a, "begin", (uint32_t)au->au_index, slot, surface_id, req.task_id, au->poc, 0);
    st = chevc_dpb_mark_decoded(dpb, slot);
    if (st != CHEVC_OK) {
        analysis_set_error(a, st, "dpb", "dpb_mark_decoded failed");
        return;
    }
    add_event(a, "mark_decoded", (uint32_t)au->au_index, slot, surface_id, req.task_id, au->poc, 0);
    for (i = 0; i < 64u; i++) {
        st = chevc_dpb_next_output(dpb, 0u, &out);
        if (st != CHEVC_OK)
            break;
        add_event(a, "output", (uint32_t)au->au_index, out.slot_index, out.surface_id, out.task_id,
                  out.poc, out.flags);
        a->dpb_outputs++;
        (void)chevc_dpb_release_output(dpb, out.slot_index);
        add_event(a, "release", (uint32_t)au->au_index, out.slot_index, out.surface_id, out.task_id,
                  out.poc, 0);
    }
}

static void offline_dpb_flush(cli_analysis *a, chevc_dpb *dpb)
{
    chevc_dpb_output out;
    uint32_t i;
    if (dpb == NULL)
        return;
    for (i = 0; i < 64u; i++) {
        chevc_status st = chevc_dpb_next_output(dpb, 1u, &out);
        if (st != CHEVC_OK)
            break;
        add_event(a, "output", 0u, out.slot_index, out.surface_id, out.task_id, out.poc, out.flags);
        a->dpb_outputs++;
        (void)chevc_dpb_release_output(dpb, out.slot_index);
        add_event(a, "release", 0u, out.slot_index, out.surface_id, out.task_id, out.poc, 0);
    }
}

static void run_analysis(cli_analysis *a, const uint8_t *data, size_t size, chevc_nal_format fmt,
                         const uint8_t *hvcc, size_t hvcc_size, int strict_limits)
{
    chevc_parser *p = NULL;
    chevc_status st;
    chevc_dpb *dpb = NULL;
    uint32_t next_surface = 0;
    size_t off = 0;
    int finished = 0;

    memset(a, 0, sizeof(*a));
    a->stream_info.struct_size = (uint32_t)sizeof(a->stream_info);
    st = chevc_parser_create(NULL, &p);
    if (st != CHEVC_OK) {
        analysis_set_error(a, st, "parser", "parser_create failed");
        return;
    }
    st = chevc_parser_set_input_format(p, fmt);
    if (st != CHEVC_OK) {
        analysis_set_error(a, st, "parser", "set_input_format failed");
        chevc_parser_destroy(p);
        return;
    }
    if (hvcc != NULL) {
        st = chevc_parser_import_hvcc(p, hvcc, hvcc_size, NULL);
        if (st != CHEVC_OK) {
            analysis_set_error(a, st, "hvcc", "hvcC import failed");
            chevc_parser_destroy(p);
            return;
        }
    }
    for (;;) {
        chevc_access_unit au;
        chevc_status ast;
        size_t consumed = 0;

        if (!finished) {
            st = chevc_parser_feed(p, data + off, size - off, &consumed);
            off += consumed;
            if (st != CHEVC_OK) {
                analysis_set_error(a, st, "bitstream", "parser_feed rejected input");
                break;
            }
            if (strict_limits) {
                chevc_stream_info si;
                chevc_parser_get_stream_info(p, &si);
                if (si.limit_violations != 0u) {
                    analysis_set_error(a, CHEVC_ERR_LIMIT_EXCEEDED, "bitstream", "limit violation (strict)");
                    break;
                }
            }
        }
        ast = chevc_parser_next_au(p, &au);
        if (ast == CHEVC_OK) {
            cli_au rec;
            uint32_t i;

            memset(&rec, 0, sizeof(rec));
            rec.au_index = au.au_index;
            rec.poc = au.poc;
            rec.poc_lsb = au.poc_lsb;
            rec.nal_count = au.nal_count;
            rec.slice_count = au.slice_count;
            rec.byte_size = au.byte_size;
            rec.first_nal_type = au.slices[0].nal_unit_type;
            rec.slice_type = au.first_slice_type;
            rec.is_idr = au.is_idr;
            rec.is_irap = au.is_irap;
            rec.no_output_of_prior_pics = au.no_output_of_prior_pics_flag;
            rec.has_aud = au.has_aud;
            rec.has_sei = au.has_sei;
            rec.has_ps = au.has_parameter_sets;
            for (i = 0; i < au.nal_count; i++)
                add_nal(a, &au.nals[i]);
            {
                chevc_slice_header_ext ext;
                chevc_rps rps;
                memset(&ext, 0, sizeof(ext));
                ext.pic_output_flag = 1;
                (void)chevc_parser_get_slice_ext(p, 0, &ext);
                rec.sao_luma = ext.slice_sao_luma_flag;
                rec.sao_chroma = ext.slice_sao_chroma_flag;
                rec.slice_qp_delta = ext.slice_qp_delta;
                rec.slice_header_bytes = ext.slice_header_bytes;
                rec.pic_output_flag = ext.pic_output_flag;
                if (chevc_parser_get_au_params(p, NULL, NULL, &rps) == CHEVC_OK) {
                    rec.rps_neg = rps.num_negative_pics;
                    rec.rps_pos = rps.num_positive_pics;
                    rec.rps_delta = rps.num_delta_pocs;
                    rec.rps_is_explicit = au.slices[0].explicit_slice_rps;
                }
            }
            add_au(a, &rec);
            offline_dpb_process(a, p, &au, &dpb, &next_surface);
            if (a->error_status != CHEVC_OK)
                break;
            continue;
        }
        if (ast != CHEVC_NEED_MORE_DATA && ast != CHEVC_END_OF_STREAM) {
            analysis_set_error(a, ast, "bitstream", "next_au failed");
            break;
        }
        if (!finished) {
            if (off >= size) {
                st = chevc_parser_finish(p);
                if (st != CHEVC_OK) {
                    analysis_set_error(a, st, "bitstream", "truncated or invalid trailing NAL");
                    break;
                }
                finished = 1;
                continue;
            }
            if (consumed == 0u && ast == CHEVC_NEED_MORE_DATA) {
                /* should not happen; guard against livelock */
                analysis_set_error(a, CHEVC_ERR_STATE, "parser", "parser made no progress");
                break;
            }
            continue;
        }
        break; /* END_OF_STREAM after finish */
    }
    if (a->error_status == CHEVC_OK && finished)
        offline_dpb_flush(a, dpb);
    a->parsed = (a->error_status == CHEVC_OK);
    if (dpb != NULL)
        chevc_dpb_destroy(dpb);

    /* Collect stream summary and parameter sets before destroying the parser. */
    (void)chevc_parser_get_stream_info(p, &a->stream_info);
    {
        chevc_vps_info v;
        uint32_t i;
        if (chevc_parser_get_vps(p, 0, &v) == CHEVC_OK && a->vps_n < 1u)
            a->vps[a->vps_n++] = v;
        for (i = 0; i < CHEVC_MAX_SPS_SLOTS && a->sps_n < CHEVC_MAX_SPS_SLOTS; i++) {
            chevc_sps_info s;
            if (chevc_parser_get_sps(p, i, &s) == CHEVC_OK)
                a->sps[a->sps_n++] = s;
        }
        for (i = 0; i < CHEVC_MAX_PPS_SLOTS && a->pps_n < CHEVC_MAX_PPS_SLOTS; i++) {
            chevc_pps_info pp;
            if (chevc_parser_get_pps(p, i, &pp) == CHEVC_OK)
                a->pps[a->pps_n++] = pp;
        }
    }
    chevc_parser_destroy(p);
}

/* ------------------------------------------------------------------------- */
/* Session mode (none / mock)                                                */
/* ------------------------------------------------------------------------- */

typedef struct cli_session_outcome {
    char mode[16];
    char status[32];
    char backend_name[32];
    char backend_detail[96];
    uint32_t origin;
    uint64_t cap_flags;
    int32_t error_status;
    uint32_t error_stage;
    char error_msg[128];
    chevc_session_stats stats;
    chevc_pump_result pump_total;
    uint32_t have_stats;
    uint32_t have_pump;
    int exit_code;
} cli_session_outcome;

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

static void run_none_backend(cli_analysis *a, chevc_nal_format fmt, int strict, int trace,
                             int max_inflight, uint32_t timeout_ms, cli_session_outcome *out)
{
    chevc_host_config cfg;
    chevc_session *s = NULL;
    const chevc_backend *be = chevc_null_backend_get();
    chevc_status st;

    memset(out, 0, sizeof(*out));
    snprintf(out->mode, sizeof(out->mode), "none");
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.abi_version = CHEVC_ABI_VERSION;
    cfg.backend = be;
    cfg.flags = (strict ? CHEVC_HOST_FLAG_STRICT_LIMITS : 0u) |
                ((trace || a != NULL) ? CHEVC_HOST_FLAG_ENABLE_TRACE : 0u);
    cfg.input_format = (uint32_t)fmt;
    /* Request real D5500 hardware -> fail-closed HW_UNAVAILABLE with null backend. */
    cfg.allowed_origins_mask = CHEVC_ORIGIN_MASK_D5500_HARDWARE;
    cfg.required_caps = CHEVC_CAP_HW_DECODE;
    cfg.max_inflight_tasks = (uint32_t)(max_inflight > 0 ? max_inflight : 1);
    cfg.task_timeout_ms = timeout_ms;
    cfg.limits = chevc_limits_default();
    if (a != NULL && trace)
        cfg.trace_hook = cli_trace_hook;
    if (cfg.trace_hook != NULL)
        cfg.trace_user = a;
    st = chevc_session_create(&cfg, &s);
    if (s != NULL) {
        /* Must never happen with the disabled backend. */
        chevc_session_destroy(s);
        snprintf(out->status, sizeof(out->status), "error");
        out->error_status = CHEVC_ERR_PROTOCOL;
        snprintf(out->error_msg, sizeof(out->error_msg), "null backend unexpectedly created a session");
        out->exit_code = 1;
        return;
    }
    out->error_status = (int32_t)st;
    if (st == CHEVC_ERR_HW_UNAVAILABLE) {
        snprintf(out->status, sizeof(out->status), "hw_unavailable");
        snprintf(out->error_msg, sizeof(out->error_msg),
                 "null/disabled backend refused D5500 hardware session (HW_UNAVAILABLE)");
        out->exit_code = (a != NULL && a->error_status != CHEVC_OK) ? 1 : 2;
    } else {
        snprintf(out->status, sizeof(out->status), "%s", chevc_status_name(st));
        snprintf(out->error_msg, sizeof(out->error_msg), "session_create failed");
        out->exit_code = 1;
    }
    /* Report the backend's declared identity (read-only; no init succeeded). */
    {
        chevc_backend_caps caps;
        memset(&caps, 0, sizeof(caps));
        caps.struct_size = (uint32_t)sizeof(caps);
        caps.abi_version = CHEVC_BACKEND_ABI_VERSION;
        if (be->ops->get_capabilities(be->ctx, &caps) == CHEVC_OK) {
            snprintf(out->backend_name, sizeof(out->backend_name), "%s", caps.name);
            snprintf(out->backend_detail, sizeof(out->backend_detail), "%s", caps.detail);
            out->origin = caps.frame_origin;
            out->cap_flags = caps.cap_flags;
        }
    }
}

static void run_mock_backend(cli_analysis *a, const uint8_t *data, size_t size, chevc_nal_format fmt,
                             const uint8_t *hvcc, size_t hvcc_size, int strict, int trace,
                             int max_inflight, uint32_t timeout_ms, cli_session_outcome *out)
{
    struct chevc_backend *be;
    chevc_host_config cfg;
    chevc_session *s = NULL;
    chevc_status st;
    size_t off = 0;
    uint64_t now = 0;
    int finished = 0;
    int guard = 0;
    chevc_pump_result total;

    memset(out, 0, sizeof(*out));
    snprintf(out->mode, sizeof(out->mode), "mock");
    memset(&total, 0, sizeof(total));
    total.struct_size = (uint32_t)sizeof(total);

    be = chevc_cli_mock_provider_create();
    if (be == NULL) {
        snprintf(out->status, sizeof(out->status), "mock_unavailable");
        snprintf(out->error_msg, sizeof(out->error_msg), "no mock provider linked into this CLI binary");
        out->error_status = CHEVC_ERR_BACKEND_UNAVAILABLE;
        out->exit_code = 3;
        return;
    }
    if (be->struct_size != (uint32_t)sizeof(struct chevc_backend) ||
        be->ops == NULL || be->ops->get_capabilities == NULL) {
        snprintf(out->status, sizeof(out->status), "error");
        snprintf(out->error_msg, sizeof(out->error_msg), "mock provider returned an invalid backend");
        out->error_status = CHEVC_ERR_BACKEND_UNAVAILABLE;
        out->exit_code = 1;
        be->ops->destroy(be->ctx);
        return;
    }
    {
        chevc_backend_caps caps;
        memset(&caps, 0, sizeof(caps));
        caps.struct_size = (uint32_t)sizeof(caps);
        caps.abi_version = CHEVC_BACKEND_ABI_VERSION;
        if (be->ops->get_capabilities(be->ctx, &caps) == CHEVC_OK) {
            snprintf(out->backend_name, sizeof(out->backend_name), "%s", caps.name);
            snprintf(out->backend_detail, sizeof(out->backend_detail), "%s", caps.detail);
            out->origin = caps.frame_origin;
            out->cap_flags = caps.cap_flags;
        }
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.abi_version = CHEVC_ABI_VERSION;
    cfg.backend = be;
    cfg.flags = (strict ? CHEVC_HOST_FLAG_STRICT_LIMITS : 0u) |
                (trace ? CHEVC_HOST_FLAG_ENABLE_TRACE : 0u);
    cfg.input_format = (uint32_t)fmt;
    cfg.allowed_origins_mask = CHEVC_ORIGIN_MASK_NON_HARDWARE | CHEVC_ORIGIN_MASK_D5500_HARDWARE;
    cfg.required_caps = 0;
    cfg.max_inflight_tasks = (uint32_t)(max_inflight > 0 ? max_inflight : CHEVC_DEFAULT_MAX_INFLIGHT_TASKS);
    cfg.max_queued_tasks = CHEVC_DEFAULT_MAX_QUEUED_TASKS;
    cfg.max_output_frames = CHEVC_DEFAULT_MAX_OUTPUT_FRAMES;
    cfg.task_timeout_ms = timeout_ms;
    cfg.limits = chevc_limits_default();
    if (trace) {
        cfg.trace_hook = cli_trace_hook;
        cfg.trace_user = a;
    }
    cfg.label = "cinehevc_cli";
    st = chevc_session_create(&cfg, &s);
    if (st != CHEVC_OK) {
        snprintf(out->status, sizeof(out->status), "%s", chevc_status_name(st));
        out->error_status = (int32_t)st;
        snprintf(out->error_msg, sizeof(out->error_msg), "session_create failed");
        out->exit_code = (st == CHEVC_ERR_HW_UNAVAILABLE) ? 2 : 1;
        be->ops->destroy(be->ctx);
        return;
    }
    if (hvcc != NULL) {
        st = chevc_session_import_hvcc(s, hvcc, hvcc_size, NULL);
        if (st != CHEVC_OK) {
            snprintf(out->status, sizeof(out->status), "%s", chevc_status_name(st));
            out->error_status = (int32_t)st;
            snprintf(out->error_msg, sizeof(out->error_msg), "hvcC import failed");
            out->exit_code = 1;
            goto finish;
        }
    }
    for (;;) {
        size_t consumed = 0;
        chevc_pump_result pr;
        chevc_frame fr;
        chevc_status fst;

        if (!finished) {
            st = chevc_session_feed(s, data + off, size - off, &consumed, 0u);
            off += consumed;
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
            if (fst == CHEVC_OK) {
                add_frame(a, &fr);
                (void)chevc_session_release_frame(s, fr.frame_id);
                continue;
            }
            if (fst == CHEVC_END_OF_STREAM)
                break;
            break;
        }
        if (off >= size && !finished) {
            st = chevc_session_finish_input(s);
            if (st != CHEVC_OK)
                break;
            finished = 1;
            continue;
        }
        if (off >= size && finished && total.drain_complete)
            break;
        if (++guard > 200000) {
            st = CHEVC_ERR_STATE;
            break;
        }
        now += 1;
    }
    /* Drain any final frames already ready. */
    {
        chevc_frame fr;
        while (chevc_session_next_frame(s, &fr) == CHEVC_OK) {
            add_frame(a, &fr);
            (void)chevc_session_release_frame(s, fr.frame_id);
        }
    }
    if (st != CHEVC_OK) {
        snprintf(out->status, sizeof(out->status), "%s", chevc_status_name(st));
        out->error_status = (int32_t)st;
        {
            chevc_error_event ev;
            if (chevc_session_get_last_error(s, &ev) == CHEVC_OK) {
                out->error_stage = ev.stage;
                snprintf(out->error_msg, sizeof(out->error_msg), "%s", ev.message);
            }
        }
        out->exit_code = 1;
    } else if (total.drain_complete) {
        snprintf(out->status, sizeof(out->status), "ok");
        out->exit_code = 0;
    } else {
        snprintf(out->status, sizeof(out->status), "incomplete");
        out->exit_code = 1;
    }
finish:
    if (chevc_session_get_stats(s, &out->stats) == CHEVC_OK)
        out->have_stats = 1;
    out->pump_total = total;
    out->have_pump = 1;
    chevc_session_destroy(s);
    be->ops->destroy(be->ctx);
}

/* ------------------------------------------------------------------------- */
/* JSON output                                                               */
/* ------------------------------------------------------------------------- */

static void json_print_string(const char *s)
{
    putchar('"');
    for (; *s != '\0'; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"': fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\n': fputs("\\n", stdout); break;
        case '\r': fputs("\\r", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        default:
            if (c < 0x20u)
                printf("\\u%04x", (unsigned)c);
            else
                putchar((int)c);
            break;
        }
    }
    putchar('"');
}

static const char *fmt_name(chevc_nal_format f)
{
    switch (f) {
    case CHEVC_NAL_FORMAT_ANNEX_B: return "annexb";
    case CHEVC_NAL_FORMAT_LENGTH_PREFIX_4: return "len4";
    case CHEVC_NAL_FORMAT_LENGTH_PREFIX_2: return "len2";
    case CHEVC_NAL_FORMAT_LENGTH_PREFIX_1: return "len1";
    default: return "unknown";
    }
}

static const char *slice_type_name(uint8_t t)
{
    switch (t) {
    case 0: return "B";
    case 1: return "P";
    case 2: return "I";
    default: return "?";
    }
}

static void print_json(const cli_analysis *a, const cli_session_outcome *so, const char *input_path,
                       chevc_nal_format fmt, size_t input_size)
{
    uint32_t i;

    printf("{\n");
    printf("  \"schema\": \"cinehevc-cli-v1\",\n");
    printf("  \"tool\": \"cinehevc_cli\",\n");
    printf("  \"input\": {\"path\": ");
    json_print_string(input_path);
    printf(", \"format\": \"%s\", \"bytes\": %llu},\n", fmt_name(fmt), (unsigned long long)input_size);
    printf("  \"backend\": {\"mode\": \"%s\", \"name\": ", so ? so->mode : "offline");
    if (so != NULL && so->backend_name[0] != '\0')
        json_print_string(so->backend_name);
    else
        fputs("null", stdout);
    printf(", \"origin\": ");
    if (so != NULL && so->backend_name[0] != '\0')
        printf("\"%s\"", chevc_frame_origin_name((chevc_frame_origin)so->origin));
    else
        fputs("null", stdout);
    printf(", \"cap_flags\": %llu", (unsigned long long)(so ? so->cap_flags : 0u));
    if (so != NULL && so->backend_detail[0] != '\0') {
        printf(", \"detail\": ");
        json_print_string(so->backend_detail);
    }
    printf(", \"status\": ");
    if (so != NULL)
        json_print_string(so->status);
    else
        json_print_string(a->error_status == CHEVC_OK ? "ok" : chevc_status_name(a->error_status));
    printf("},\n");

    printf("  \"stream\": {\"nal_count\": %u, \"au_count\": %u, \"vps_count\": %u, \"sps_count\": %u, "
           "\"pps_count\": %u, \"limit_violations\": %u, \"limits_all_pass\": %s, "
           "\"eos_seen\": %s, \"eob_seen\": %s, \"last_error\": %d},\n",
           a->stream_info.nal_count, a->stream_info.au_count, a->stream_info.vps_count,
           a->stream_info.sps_count, a->stream_info.pps_count, a->stream_info.limit_violations,
           a->stream_info.limits_all_pass ? "true" : "false",
           a->stream_info.eos_seen ? "true" : "false", a->stream_info.eob_seen ? "true" : "false",
           (int)a->stream_info.last_error);

    printf("  \"nal_type_counts\": {");
    for (i = 0; i < a->type_count_n; i++) {
        if (i)
            printf(", ");
        json_print_string(a->type_counts[i].name);
        printf(": %u", a->type_counts[i].count);
    }
    printf("},\n");

    printf("  \"vps\": [");
    for (i = 0; i < a->vps_n; i++) {
        const chevc_vps_info *v = &a->vps[i];
        if (i)
            printf(", ");
        printf("{\"vps_id\": %u, \"max_layers_minus1\": %u, \"max_sub_layers_minus1\": %u, "
               "\"temporal_id_nesting\": %s, \"profile_idc\": %u, \"level_idc\": %u, "
               "\"num_layer_sets_minus1\": %u}",
               v->vps_id, v->vps_max_layers_minus1, v->vps_max_sub_layers_minus1,
               v->vps_temporal_id_nesting_flag ? "true" : "false", v->ptl.general_profile_idc,
               v->ptl.general_level_idc, v->vps_num_layer_sets_minus1);
    }
    printf("],\n");

    printf("  \"sps\": [");
    for (i = 0; i < a->sps_n; i++) {
        const chevc_sps_info *s = &a->sps[i];
        if (i)
            printf(", ");
        printf("{\"sps_id\": %u, \"vps_id\": %u, \"profile_idc\": %u, \"level_idc\": %u, "
               "\"tier_flag\": %u, \"profile_compatibility_flags\": %u, \"constraint_bits\": \"%02x%02x%02x%02x%02x%02x\", "
               "\"chroma_format_idc\": %u, \"bit_depth_luma\": %u, \"bit_depth_chroma\": %u, "
               "\"width\": %u, \"height\": %u, \"coded_width\": %u, \"coded_height\": %u, "
               "\"conformance_window_flag\": %s, \"log2_ctb_size\": %u, \"ctb_width\": %u, \"ctb_height\": %u, "
               "\"log2_max_pic_order_cnt_lsb\": %u, \"dpb_size\": %u, \"sps_max_num_reorder_pics\": %u, "
               "\"sps_max_latency_increase_plus1\": %u, \"num_short_term_ref_pic_sets\": %u, "
               "\"long_term_ref_pics_present\": %s, \"temporal_mvp_enabled\": %s, "
               "\"strong_intra_smoothing_enabled\": %s, \"vui_parameters_present\": %s}",
               s->sps_id, s->vps_id, s->ptl.general_profile_idc, s->ptl.general_level_idc,
               s->ptl.general_tier_flag, s->ptl.general_profile_compatibility_flags,
               s->ptl.general_constraint_bits[0], s->ptl.general_constraint_bits[1],
               s->ptl.general_constraint_bits[2], s->ptl.general_constraint_bits[3],
               s->ptl.general_constraint_bits[4], s->ptl.general_constraint_bits[5],
               s->chroma_format_idc, s->bit_depth_luma_minus8 + 8, s->bit_depth_chroma_minus8 + 8,
               s->pic_width_in_luma_samples, s->pic_height_in_luma_samples, s->coded_width,
               s->coded_height, s->conformance_window_flag ? "true" : "false", s->log2_ctb_size,
               s->ctb_width, s->ctb_height, s->log2_max_pic_order_cnt_lsb, s->dpb_size,
               s->sps_max_num_reorder_pics, s->max_latency_increase_plus1,
               s->num_short_term_ref_pic_sets, s->long_term_ref_pics_present_flag ? "true" : "false",
               s->sps_temporal_mvp_enabled_flag ? "true" : "false",
               s->strong_intra_smoothing_enabled_flag ? "true" : "false",
               s->vui_parameters_present_flag ? "true" : "false");
    }
    printf("],\n");

    printf("  \"pps\": [");
    for (i = 0; i < a->pps_n; i++) {
        const chevc_pps_info *p = &a->pps[i];
        if (i)
            printf(", ");
        printf("{\"pps_id\": %u, \"sps_id\": %u, \"dependent_slice_segments_enabled\": %s, "
               "\"output_flag_present\": %s, \"num_extra_slice_header_bits\": %u, "
               "\"entropy_coding_sync_enabled\": %s, \"tiles_enabled\": %s, "
               "\"weighted_pred\": %s, \"weighted_bipred\": %s, \"init_qp_minus26\": %d, "
               "\"deblocking_filter_control_present\": %s, \"loop_filter_across_slices_enabled\": %s, "
               "\"slice_segment_header_extension_present\": %s}",
               p->pps_id, p->sps_id, p->dependent_slice_segments_enabled_flag ? "true" : "false",
               p->output_flag_present_flag ? "true" : "false", p->num_extra_slice_header_bits,
               p->entropy_coding_sync_enabled_flag ? "true" : "false",
               p->tiles_enabled_flag ? "true" : "false", p->weighted_pred_flag ? "true" : "false",
               p->weighted_bipred_flag ? "true" : "false", (int)p->init_qp_minus26,
               p->deblocking_filter_control_present_flag ? "true" : "false",
               p->loop_filter_across_slices_enabled_flag ? "true" : "false",
               p->slice_segment_header_extension_present_flag ? "true" : "false");
    }
    printf("],\n");

    printf("  \"nals\": [");
    for (i = 0; i < a->nal_count; i++) {
        const cli_nal *n = &a->nals[i];
        if (i)
            printf(", ");
        printf("{\"index\": %u, \"type\": %u, \"type_name\": \"%s\", \"size\": %u, "
               "\"layer_id\": %u, \"temporal_id_plus1\": %u}",
               n->index, (unsigned)n->type, chevc_nal_type_name(n->type), n->size,
               (unsigned)n->layer_id, (unsigned)n->tid_plus1);
    }
    printf("],\n");

    printf("  \"access_units\": [");
    for (i = 0; i < a->au_count; i++) {
        const cli_au *u = &a->aus[i];
        if (i)
            printf(", ");
        printf("{\"au_index\": %llu, \"poc\": %d, \"poc_lsb\": %u, \"first_nal_type\": %u, "
               "\"first_nal_type_name\": \"%s\", \"slice_type\": %u, \"slice_type_name\": \"%s\", "
               "\"slices\": %u, \"nals\": %u, \"byte_size\": %u, \"is_idr\": %s, \"is_irap\": %s, "
               "\"no_output_of_prior_pics\": %s, \"has_aud\": %s, \"has_sei\": %s, \"has_parameter_sets\": %s, "
               "\"pic_output_flag\": %s, \"sao_luma\": %s, \"sao_chroma\": %s, \"slice_qp_delta\": %d, "
               "\"slice_header_bytes\": %u, \"rps\": {\"source\": \"%s\", \"neg\": %u, \"pos\": %u, \"delta_pocs\": %u}}",
               (unsigned long long)u->au_index, u->poc, u->poc_lsb, (unsigned)u->first_nal_type,
               chevc_nal_type_name((uint8_t)u->first_nal_type), (unsigned)u->slice_type,
               slice_type_name(u->slice_type), u->slice_count, u->nal_count, u->byte_size,
               u->is_idr ? "true" : "false", u->is_irap ? "true" : "false",
               u->no_output_of_prior_pics ? "true" : "false", u->has_aud ? "true" : "false",
               u->has_sei ? "true" : "false", u->has_ps ? "true" : "false",
               u->pic_output_flag ? "true" : "false", u->sao_luma ? "true" : "false",
               u->sao_chroma ? "true" : "false", (int)u->slice_qp_delta, u->slice_header_bytes,
               u->rps_is_explicit ? "slice_explicit" : "sps_or_idr",
               u->rps_neg, u->rps_pos, u->rps_delta);
    }
    printf("],\n");

    printf("  \"dpb_events\": [");
    for (i = 0; i < a->event_count; i++) {
        const cli_dpb_event *e = &a->events[i];
        if (i)
            printf(", ");
        printf("{\"type\": \"%s\", \"au_index\": %u, \"slot\": %u, \"surface_id\": %u, "
               "\"task_id\": %u, \"poc\": %d, \"flags\": %u}",
               e->type, e->au_index, e->slot, e->surface_id, e->task_id, e->poc, e->flags);
    }
    printf("],\n");

    printf("  \"frames\": [");
    for (i = 0; i < a->frame_count; i++) {
        const cli_frame_rec *f = &a->frames[i];
        if (i)
            printf(", ");
        printf("{\"frame_id\": %u, \"task_id\": %u, \"poc\": %d, \"origin\": \"%s\", \"flags\": %u, "
               "\"synthetic\": %s, \"is_placeholder\": %s, \"width\": %u, \"height\": %u, "
               "\"format\": %u, \"bit_depth_luma\": %u, \"bit_depth_chroma\": %u, \"chroma_format_idc\": %u}",
               f->frame_id, f->task_id, f->poc, chevc_frame_origin_name((chevc_frame_origin)f->origin),
               f->flags, (f->flags & CHEVC_FRAME_FLAG_SYNTHETIC) ? "true" : "false",
               f->is_placeholder ? "true" : "false", f->width, f->height, f->format,
               (unsigned)f->bit_depth_luma, (unsigned)f->bit_depth_chroma, (unsigned)f->chroma_format_idc);
    }
    printf("],\n");

    printf("  \"stats\": {");
    printf("\"access_units_parsed\": %u, \"dpb_begins\": %u, \"dpb_outputs\": %u, \"frames_output\": %u",
           a->stream_info.au_count, a->dpb_begins, a->dpb_outputs, a->frame_count);
    if (so != NULL && so->have_stats) {
        const chevc_session_stats *st = &so->stats;
        printf(", \"session\": {\"epoch\": %u, \"state\": %u, \"pending_queue_depth\": %u, \"inflight\": %u, "
               "\"dpb_num_in_use\": %u, \"frames_in_use\": %u, \"frames_held\": %u, \"output_pending\": %u, "
               "\"access_units_parsed\": %llu, \"tasks_enqueued\": %llu, \"tasks_submitted\": %llu, "
               "\"tasks_completed\": %llu, \"tasks_failed\": %llu, \"tasks_timed_out\": %llu, "
               "\"tasks_cancelled\": %llu, \"frames_decoded\": %llu, \"frames_output\": %llu, "
               "\"frames_released\": %llu, \"reorder_bumps\": %llu}",
               st->epoch, st->state, st->pending_queue_depth, st->inflight, st->dpb_num_in_use,
               st->frames_in_use, st->frames_held, st->output_pending,
               (unsigned long long)st->access_units_parsed, (unsigned long long)st->tasks_enqueued,
               (unsigned long long)st->tasks_submitted, (unsigned long long)st->tasks_completed,
               (unsigned long long)st->tasks_failed, (unsigned long long)st->tasks_timed_out,
               (unsigned long long)st->tasks_cancelled, (unsigned long long)st->frames_decoded,
               (unsigned long long)st->frames_output, (unsigned long long)st->frames_released,
               (unsigned long long)st->reorder_bumps);
    }
    if (so != NULL && so->have_pump) {
        const chevc_pump_result *pr = &so->pump_total;
        printf(", \"pump\": {\"tasks_dispatched\": %u, \"completions_processed\": %u, \"frames_decoded\": %u, "
               "\"frames_output_ready\": %u, \"tasks_timed_out\": %u, \"tasks_failed\": %u, "
               "\"tasks_cancelled\": %u, \"queue_depth\": %u, \"inflight\": %u, \"output_pending\": %u, "
               "\"drain_complete\": %u, \"last_status\": %d}",
               pr->tasks_dispatched, pr->completions_processed, pr->frames_decoded,
               pr->frames_output_ready, pr->tasks_timed_out, pr->tasks_failed, pr->tasks_cancelled,
               pr->queue_depth, pr->inflight, pr->output_pending, pr->drain_complete,
               (int)pr->last_status);
    }
    printf("},\n");

    if (a->trace_count > 0u) {
        printf("  \"trace\": [");
        for (i = 0; i < a->trace_count; i++) {
            const cli_trace_rec *t = &a->trace[i];
            if (i)
                printf(", ");
            printf("{\"kind\": %u, \"cmd_code\": %u, \"evidence\": \"%s\", \"status\": %d, "
                   "\"task_id\": %u, \"value0\": %lld, \"value1\": %lld}",
                   t->kind, t->cmd_code, chevc_evidence_name((chevc_evidence)t->evidence),
                   (int)t->status, t->task_id, (long long)t->value0, (long long)t->value1);
        }
        printf("],\n");
    }

    printf("  \"errors\": [");
    {
        int first = 1;
        if (a->error_status != CHEVC_OK) {
            printf("{\"stage\": \"%s\", \"status\": \"%s\", \"code\": %d, \"message\": ",
                   a->error_stage ? a->error_stage : "unknown", chevc_status_name(a->error_status),
                   (int)a->error_status);
            json_print_string(a->error_msg);
            printf("}");
            first = 0;
        }
        if (so != NULL && so->error_status != 0) {
            if (!first)
                printf(", ");
            printf("{\"stage\": \"backend\", \"status\": \"%s\", \"code\": %d, \"message\": ",
                   chevc_status_name((chevc_status)so->error_status), (int)so->error_status);
            json_print_string(so->error_msg);
            printf("}");
            first = 0;
        }
        (void)first;
    }
    printf("],\n");

    printf("  \"status\": ");
    if (so != NULL)
        json_print_string(so->status);
    else
        json_print_string(a->error_status == CHEVC_OK ? "ok" : chevc_status_name(a->error_status));
    printf("\n}\n");
}

static void print_text(const cli_analysis *a, const cli_session_outcome *so, const char *input_path,
                       chevc_nal_format fmt, size_t input_size)
{
    uint32_t i;
    printf("cinehevc_cli (offline HEVC Host prototype)\n");
    printf("  input: %s (%s, %llu bytes)\n", input_path, fmt_name(fmt), (unsigned long long)input_size);
    printf("  backend mode: %s", so ? so->mode : "offline");
    if (so != NULL && so->backend_name[0] != '\0')
        printf(" (%s, origin=%s, status=%s)", so->backend_name,
               chevc_frame_origin_name((chevc_frame_origin)so->origin), so->status);
    else if (so != NULL)
        printf(" (status=%s)", so->status);
    printf("\n");
    printf("  NALs: %u (", a->stream_info.nal_count);
    for (i = 0; i < a->type_count_n; i++) {
        if (i)
            printf(", ");
        printf("%s=%u", a->type_counts[i].name, a->type_counts[i].count);
    }
    printf(")\n");
    for (i = 0; i < a->sps_n; i++) {
        const chevc_sps_info *s = &a->sps[i];
        printf("  SPS[%u]: %ux%u (coded %ux%u) chroma=%u bitdepth=%u/%u profile=%u level=%u "
               "log2_ctb=%u ctb_grid=%ux%u log2_poc_lsb=%u dpb_size=%u reorder=%u st_rps=%u\n",
               s->sps_id, s->pic_width_in_luma_samples, s->pic_height_in_luma_samples,
               s->coded_width, s->coded_height, s->chroma_format_idc, s->bit_depth_luma_minus8 + 8,
               s->bit_depth_chroma_minus8 + 8, s->ptl.general_profile_idc, s->ptl.general_level_idc,
               s->log2_ctb_size, s->ctb_width, s->ctb_height, s->log2_max_pic_order_cnt_lsb,
               s->dpb_size, s->sps_max_num_reorder_pics, s->num_short_term_ref_pic_sets);
    }
    for (i = 0; i < a->pps_n; i++) {
        const chevc_pps_info *p = &a->pps[i];
        printf("  PPS[%u]: sps=%u tiles=%u entropy_sync=%u weighted_pred=%u weighted_bipred=%u "
               "init_qp_minus26=%d\n",
               p->pps_id, p->sps_id, p->tiles_enabled_flag, p->entropy_coding_sync_enabled_flag,
               p->weighted_pred_flag, p->weighted_bipred_flag, (int)p->init_qp_minus26);
    }
    for (i = 0; i < a->au_count; i++) {
        const cli_au *u = &a->aus[i];
        printf("  AU[%llu]: type=%s(%u) slice_type=%s poc=%d poc_lsb=%u slices=%u nals=%u bytes=%u "
               "idr=%u irap=%u rps=%u/%u/%u\n",
               (unsigned long long)u->au_index, chevc_nal_type_name((uint8_t)u->first_nal_type),
               (unsigned)u->first_nal_type, slice_type_name(u->slice_type), u->poc, u->poc_lsb,
               u->slice_count, u->nal_count, u->byte_size, u->is_idr, u->is_irap,
               u->rps_neg, u->rps_pos, u->rps_delta);
    }
    for (i = 0; i < a->event_count; i++) {
        const cli_dpb_event *e = &a->events[i];
        printf("  DPB %-12s slot=%u poc=%d surface=%u task=%u au=%u flags=%u\n", e->type, e->slot,
               e->poc, e->surface_id, e->task_id, e->au_index, e->flags);
    }
    if (so != NULL && so->have_stats) {
        const chevc_session_stats *st = &so->stats;
        printf("  session stats: epoch=%u state=%u enqueued=%llu submitted=%llu completed=%llu "
               "failed=%llu timed_out=%llu cancelled=%llu frames_out=%llu frames_released=%llu "
               "frames_held=%u reorder_bumps=%llu\n",
               st->epoch, st->state, (unsigned long long)st->tasks_enqueued,
               (unsigned long long)st->tasks_submitted, (unsigned long long)st->tasks_completed,
               (unsigned long long)st->tasks_failed, (unsigned long long)st->tasks_timed_out,
               (unsigned long long)st->tasks_cancelled, (unsigned long long)st->frames_output,
               (unsigned long long)st->frames_released, st->frames_held,
               (unsigned long long)st->reorder_bumps);
    }
    if (a->error_status != CHEVC_OK)
        printf("  error: %s (%d) at stage %s: %s\n", chevc_status_name(a->error_status),
               (int)a->error_status, a->error_stage ? a->error_stage : "?", a->error_msg);
    if (so != NULL && so->error_status != 0)
        printf("  backend error: %s (%d): %s\n", chevc_status_name((chevc_status)so->error_status),
               (int)so->error_status, so->error_msg);
    printf("  status: %s\n",
           so ? so->status : (a->error_status == CHEVC_OK ? "ok" : chevc_status_name(a->error_status)));
}

/* ------------------------------------------------------------------------- */
/* main                                                                      */
/* ------------------------------------------------------------------------- */

static void usage(void)
{
    printf("usage: cinehevc_cli --input FILE [--format annexb|len4|len2|len1] "
           "[--backend offline|none|mock] [--json] [--hvcc FILE] [--strict] [--trace] "
           "[--max-inflight N] [--timeout MS]\n");
}

int main(int argc, char **argv)
{
    const char *input_path = NULL;
    const char *backend_mode = "offline";
    const char *hvcc_path = NULL;
    chevc_nal_format fmt = CHEVC_NAL_FORMAT_ANNEX_B;
    int json = 0, strict = 0, trace = 0, max_inflight = 0;
    uint32_t timeout_ms = 0;
    uint8_t *data = NULL, *hvcc = NULL;
    size_t size = 0, hvcc_size = 0;
    cli_analysis analysis;
    cli_session_outcome outcome;
    int have_outcome = 0;
    int exit_code = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) {
            input_path = argv[++i];
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            const char *f = argv[++i];
            if (strcmp(f, "annexb") == 0)
                fmt = CHEVC_NAL_FORMAT_ANNEX_B;
            else if (strcmp(f, "len4") == 0)
                fmt = CHEVC_NAL_FORMAT_LENGTH_PREFIX_4;
            else if (strcmp(f, "len2") == 0)
                fmt = CHEVC_NAL_FORMAT_LENGTH_PREFIX_2;
            else if (strcmp(f, "len1") == 0)
                fmt = CHEVC_NAL_FORMAT_LENGTH_PREFIX_1;
            else {
                fprintf(stderr, "cinehevc_cli: unknown format %s\n", f);
                return 64;
            }
        } else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
            backend_mode = argv[++i];
        } else if (strcmp(argv[i], "--hvcc") == 0 && i + 1 < argc) {
            hvcc_path = argv[++i];
        } else if (strcmp(argv[i], "--json") == 0) {
            json = 1;
        } else if (strcmp(argv[i], "--strict") == 0) {
            strict = 1;
        } else if (strcmp(argv[i], "--trace") == 0) {
            trace = 1;
        } else if (strcmp(argv[i], "--max-inflight") == 0 && i + 1 < argc) {
            max_inflight = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            long t = atol(argv[++i]);
            timeout_ms = (t > 0) ? (uint32_t)t : 0u;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage();
            return 0;
        } else {
            fprintf(stderr, "cinehevc_cli: unknown or incomplete option '%s'\n", argv[i]);
            usage();
            return 64;
        }
    }
    if (input_path == NULL) {
        fprintf(stderr, "cinehevc_cli: --input FILE is required\n");
        usage();
        return 64;
    }
    if (strcmp(backend_mode, "offline") != 0 && strcmp(backend_mode, "none") != 0 &&
        strcmp(backend_mode, "mock") != 0) {
        fprintf(stderr, "cinehevc_cli: unknown backend mode %s\n", backend_mode);
        return 64;
    }
    data = read_file(input_path, &size);
    if (data == NULL) {
        fprintf(stderr, "cinehevc_cli: cannot read input file %s\n", input_path);
        return 66;
    }
    if (hvcc_path != NULL) {
        hvcc = read_file(hvcc_path, &hvcc_size);
        if (hvcc == NULL) {
            fprintf(stderr, "cinehevc_cli: cannot read hvcc file %s\n", hvcc_path);
            free(data);
            return 66;
        }
    }

    run_analysis(&analysis, data, size, fmt, hvcc, hvcc_size, strict);

    if (strcmp(backend_mode, "offline") == 0) {
        exit_code = (analysis.error_status == CHEVC_OK) ? 0 : 1;
    } else if (strcmp(backend_mode, "none") == 0) {
        /* Only run the session probe when the offline analysis succeeded; the
         * probe itself is independent of the stream. */
        run_none_backend(&analysis, fmt, strict, trace, max_inflight, timeout_ms, &outcome);
        have_outcome = 1;
        exit_code = outcome.exit_code;
    } else {
        if (analysis.error_status != CHEVC_OK) {
            memset(&outcome, 0, sizeof(outcome));
            snprintf(outcome.mode, sizeof(outcome.mode), "mock");
            snprintf(outcome.status, sizeof(outcome.status), "bitstream_error");
            outcome.exit_code = 1;
            have_outcome = 1;
            exit_code = 1;
        } else {
            run_mock_backend(&analysis, data, size, fmt, hvcc, hvcc_size, strict, trace,
                             max_inflight, timeout_ms, &outcome);
            have_outcome = 1;
            exit_code = outcome.exit_code;
        }
    }

    if (json)
        print_json(&analysis, have_outcome ? &outcome : NULL, input_path, fmt, size);
    else
        print_text(&analysis, have_outcome ? &outcome : NULL, input_path, fmt, size);

    free(analysis.nals);
    free(analysis.aus);
    free(analysis.events);
    free(analysis.frames);
    free(analysis.trace);
    free(hvcc);
    free(data);
    return exit_code;
}
