/* SPDX-License-Identifier: MIT */
/*
 * test_host_core.c -- Host parser/parameter-set/slice/AU/RPS/hvcC tests.
 * Expected values come from ITU-T H.265 semantics, the P1.3 hevc_ps_analyzer.py
 * reference output and ffmpeg trace_headers outputs for normal samples.
 */
#include "test_util.h"
#include "chevc_internal.h" /* white-box BitReader primitives under test */

typedef struct au_summary {
    uint64_t au_index;
    int32_t poc;
    uint32_t poc_lsb;
    uint32_t slices;
    uint32_t nals;
    uint32_t byte_size;
    uint8_t first_nal_type;
    uint8_t slice_type;
    uint8_t is_idr;
    uint8_t is_irap;
    uint8_t no_output;
    uint8_t has_ps;
    uint8_t has_sei;
    uint8_t has_aud;
} au_summary;

/* Generic parser driver: collect AU summaries until finish/drain. */
static int collect_stream(const uint8_t *data, size_t size, chevc_nal_format fmt, size_t chunk,
                          const chevc_limits *limits, chevc_status *out_err, au_summary *aus,
                          int max_aus, chevc_stream_info *si, chevc_sps_info *sps,
                          chevc_pps_info *pps, chevc_vps_info *vps)
{
    chevc_parser *p = NULL;
    chevc_status st;
    size_t off = 0;
    int n = 0;
    int finished = 0;

    if (out_err != NULL)
        *out_err = CHEVC_OK;
    st = chevc_parser_create(limits, &p);
    if (st != CHEVC_OK) {
        if (out_err)
            *out_err = st;
        return -1;
    }
    st = chevc_parser_set_input_format(p, fmt);
    if (st != CHEVC_OK) {
        if (out_err)
            *out_err = st;
        chevc_parser_destroy(p);
        return -1;
    }
    for (;;) {
        chevc_access_unit au;
        chevc_status ast;

        if (!finished) {
            size_t remaining = size - off;
            if (chunk > 0u && remaining > chunk)
                remaining = chunk;
            if (remaining > 0u) {
                size_t c = 0;
                st = chevc_parser_feed(p, data + off, remaining, &c);
                off += c;
                if (st != CHEVC_OK) {
                    if (out_err)
                        *out_err = st;
                    chevc_parser_destroy(p);
                    return -1;
                }
            }
        }
        ast = chevc_parser_next_au(p, &au);
        if (ast == CHEVC_OK) {
            if (n < max_aus && aus != NULL) {
                memset(&aus[n], 0, sizeof(aus[n]));
                aus[n].au_index = au.au_index;
                aus[n].poc = au.poc;
                aus[n].poc_lsb = au.poc_lsb;
                aus[n].slices = au.slice_count;
                aus[n].nals = au.nal_count;
                aus[n].byte_size = au.byte_size;
                aus[n].first_nal_type = au.slices[0].nal_unit_type;
                aus[n].slice_type = au.first_slice_type;
                aus[n].is_idr = au.is_idr;
                aus[n].is_irap = au.is_irap;
                aus[n].no_output = au.no_output_of_prior_pics_flag;
                aus[n].has_ps = au.has_parameter_sets;
                aus[n].has_sei = au.has_sei;
                aus[n].has_aud = au.has_aud;
            }
            n++;
            continue;
        }
        if (ast != CHEVC_NEED_MORE_DATA && ast != CHEVC_END_OF_STREAM) {
            if (out_err)
                *out_err = ast;
            chevc_parser_destroy(p);
            return -1;
        }
        if (!finished && off >= size) {
            st = chevc_parser_finish(p);
            if (st != CHEVC_OK) {
                if (out_err)
                    *out_err = st;
                chevc_parser_destroy(p);
                return -1;
            }
            finished = 1;
            continue;
        }
        if (finished)
            break;
        if (ast == CHEVC_NEED_MORE_DATA && off < size)
            continue;
        break;
    }
    if (si != NULL)
        (void)chevc_parser_get_stream_info(p, si);
    if (sps != NULL) {
        memset(sps, 0, sizeof(*sps));
        sps->struct_size = (uint32_t)sizeof(*sps);
        (void)chevc_parser_get_sps(p, 0, sps);
    }
    if (pps != NULL) {
        memset(pps, 0, sizeof(*pps));
        pps->struct_size = (uint32_t)sizeof(*pps);
        (void)chevc_parser_get_pps(p, 0, pps);
    }
    if (vps != NULL) {
        memset(vps, 0, sizeof(*vps));
        vps->struct_size = (uint32_t)sizeof(*vps);
        (void)chevc_parser_get_vps(p, 0, vps);
    }
    chevc_parser_destroy(p);
    return n;
}

/* ------------------------------------------------------------------------- */
/* 1. BitReader / RBSP / NAL header / names                                   */
/* ------------------------------------------------------------------------- */

static void test_bits_rbsp_names(void)
{
    chevc_bitreader br;
    uint32_t u = 0;
    int32_t s = 0;
    uint8_t src[8];
    uint8_t dst[8];
    size_t out = 0;
    chevc_nal_header h;
    const uint8_t nal_ok[2] = {0x40, 0x01};

    /* H.265 9.2.1 BitReader examples (mirrors hevc_ps_analyzer.py selftest) */
    src[0] = 0xA6; /* 1010_0110 */
    src[1] = 0x80; /* 1000_0000 */
    chevc_br_init(&br, src, 2);
    CHECK_EQ_I(chevc_br_u(&br, 1, &u), 0);
    CHECK_EQ_U(u, 1);
    CHECK_EQ_I(chevc_br_u(&br, 3, &u), 0);
    CHECK_EQ_U(u, 2);
    CHECK_EQ_I(chevc_br_flag(&br, &u), 0);
    CHECK_EQ_U(u, 0);
    CHECK_EQ_I(chevc_br_ue(&br, &u), 0);
    CHECK_EQ_U(u, 0);

    src[0] = 0x40; /* 010 -> ue 1 */
    chevc_br_init(&br, src, 1);
    CHECK_EQ_I(chevc_br_ue(&br, &u), 0);
    CHECK_EQ_U(u, 1);

    src[0] = 0x24; /* 00100 -> codeNum 3 -> se 2 */
    chevc_br_init(&br, src, 1);
    CHECK_EQ_I(chevc_br_se(&br, &s), 0);
    CHECK_EQ_I(s, 2);
    chevc_br_init(&br, src, 1);
    CHECK_EQ_I(chevc_br_ue(&br, &u), 0);
    CHECK_EQ_U(u, 3);

    /* truncation and excessive leading zeros */
    memset(src, 0, sizeof(src));
    chevc_br_init(&br, src, 1);
    CHECK_EQ_I(chevc_br_u(&br, 9, &u), -1);
    CHECK_EQ_U(chevc_br_bits_left(&br), 8);
    chevc_br_init(&br, src, 1);
    CHECK_EQ_I(chevc_br_ue(&br, &u), -1);
    chevc_br_init(&br, src, 4);
    CHECK_EQ_I(chevc_br_ue(&br, &u), -1); /* 32 leading zeros > 31 */

    /* NAL header parse (H.265 7.3.1.2) */
    CHECK_ST(chevc_nal_parse_header(nal_ok, 2, &h), CHEVC_OK);
    CHECK_EQ_U(h.forbidden_zero_bit, 0);
    CHECK_EQ_U(h.nal_unit_type, 32);
    CHECK_EQ_U(h.nuh_layer_id, 0);
    CHECK_EQ_U(h.nuh_temporal_id_plus1, 1);
    {
        const uint8_t bad_forbid[2] = {0x80, 0x01};
        const uint8_t bad_tid0[2] = {0x40, 0x00};
        const uint8_t short1[1] = {0x40};
        const uint8_t layer[2] = {0x01, 0xE1}; /* type 0, layer high bit 1, layer low 28, tid 1 */
        CHECK_ST(chevc_nal_parse_header(bad_forbid, 2, &h), CHEVC_ERR_INVALID_BITSTREAM);
        CHECK_ST(chevc_nal_parse_header(bad_tid0, 2, &h), CHEVC_ERR_INVALID_BITSTREAM);
        CHECK_ST(chevc_nal_parse_header(short1, 1, &h), CHEVC_ERR_INVALID_BITSTREAM);
        CHECK_ST(chevc_nal_parse_header(layer, 2, &h), CHEVC_OK);
        CHECK_EQ_U(h.nuh_layer_id, 60);
        CHECK_EQ_U(h.nal_unit_type, 0);
    }
    /* RBSP unescape */
    {
        const uint8_t a[4] = {0x00, 0x00, 0x03, 0x01};
        const uint8_t b[4] = {0x00, 0x00, 0x03, 0x00};
        const uint8_t c[4] = {0x00, 0x00, 0x03, 0x03};
        const uint8_t d[5] = {0x00, 0x00, 0x00, 0x03, 0x01};
        CHECK_ST(chevc_rbsp_unescape(a, 4, dst, sizeof(dst), &out), CHEVC_OK);
        CHECK_EQ_U(out, 3);
        CHECK(dst[0] == 0 && dst[1] == 0 && dst[2] == 1);
        CHECK_ST(chevc_rbsp_unescape(b, 4, dst, sizeof(dst), &out), CHEVC_OK);
        CHECK_EQ_U(out, 3);
        CHECK(dst[0] == 0 && dst[1] == 0 && dst[2] == 0);
        CHECK_ST(chevc_rbsp_unescape(c, 4, dst, sizeof(dst), &out), CHEVC_OK);
        CHECK_EQ_U(out, 3);
        CHECK(dst[0] == 0 && dst[1] == 0 && dst[2] == 3);
        CHECK_ST(chevc_rbsp_unescape(d, 5, dst, sizeof(dst), &out), CHEVC_OK);
        CHECK_EQ_U(out, 4);
        CHECK(dst[0] == 0 && dst[1] == 0 && dst[2] == 0 && dst[3] == 1);
        CHECK_ST(chevc_rbsp_unescape(a, 4, dst, 3, &out), CHEVC_ERR_BUFFER_TOO_SMALL);
        CHECK_ST(chevc_rbsp_unescape(a, 0, dst, 0, &out), CHEVC_OK);
        CHECK_EQ_U(out, 0);
        CHECK_ST(chevc_rbsp_unescape(NULL, 4, dst, sizeof(dst), &out), CHEVC_ERR_INVALID_ARGUMENT);
        CHECK_ST(chevc_rbsp_unescape(a, 4, dst, sizeof(dst), NULL), CHEVC_ERR_INVALID_ARGUMENT);
    }
    /* Names */
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_HW_UNAVAILABLE), "ERR_HW_UNAVAILABLE") == 0);
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_INVALID_BITSTREAM), "ERR_INVALID_BITSTREAM") == 0);
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_BUFFER_TOO_SMALL), "ERR_BUFFER_TOO_SMALL") == 0);
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_TIMEOUT), "ERR_TIMEOUT") == 0);
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_CANCELLED), "ERR_CANCELLED") == 0);
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_STATE), "ERR_STATE") == 0);
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_BACKEND_UNAVAILABLE), "ERR_BACKEND_UNAVAILABLE") == 0);
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_BACKEND_FAILURE), "ERR_BACKEND_FAILURE") == 0);
    CHECK(strcmp(chevc_status_name(CHEVC_ERR_ORIGIN_VIOLATION), "ERR_ORIGIN_VIOLATION") == 0);
    CHECK(strcmp(chevc_frame_origin_name(CHEVC_FRAME_ORIGIN_MOCK), "MOCK") == 0);
    CHECK(strcmp(chevc_frame_origin_name(CHEVC_FRAME_ORIGIN_D5500_HARDWARE), "D5500_HARDWARE") == 0);
    CHECK(strcmp(chevc_frame_origin_name(CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE), "SOFTWARE_REFERENCE") == 0);
    CHECK(strcmp(chevc_frame_origin_name(CHEVC_FRAME_ORIGIN_UNKNOWN), "UNKNOWN") == 0);
    CHECK(strcmp(chevc_nal_type_name(32), "VPS") == 0);
    CHECK(strcmp(chevc_nal_type_name(33), "SPS") == 0);
    CHECK(strcmp(chevc_nal_type_name(34), "PPS") == 0);
    CHECK(strcmp(chevc_nal_type_name(20), "IDR_N_LP") == 0);
    CHECK(strcmp(chevc_nal_type_name(1), "TRAIL_R") == 0);
    CHECK(strcmp(chevc_nal_type_name(39), "PREFIX_SEI") == 0);
    CHECK(strcmp(chevc_nal_type_name(60), "UNKNOWN") == 0);
    CHECK(strcmp(chevc_evidence_name(CHEVC_EVIDENCE_VERIFIED), "VERIFIED") == 0);
    CHECK(strcmp(chevc_evidence_name(CHEVC_EVIDENCE_UNCONFIRMED), "UNCONFIRMED") == 0);
    {
        chevc_limits l = chevc_limits_default();
        CHECK_EQ_U(l.struct_size, sizeof(chevc_limits));
        CHECK_EQ_U(l.max_vps_slots, 1);
        CHECK_EQ_U(l.max_sps_slots, 16);
        CHECK_EQ_U(l.max_pps_slots, 64);
        CHECK_EQ_U(l.max_st_rps_per_sps, 65);
        CHECK_EQ_U(l.max_rps_pics, 16);
        CHECK_EQ_U(l.max_dpb_pictures, 16);
        CHECK_EQ_U(l.max_surfaces, 22);
        CHECK_EQ_U(l.max_slices_per_picture, 240);
        CHECK_EQ_U(l.max_bit_depth, 10);
        CHECK_EQ_U(l.max_nal_size, 0);
    }
    /* Trace command evidence mapping (docs/02 section 8) */
    CHECK_EQ_U(chevc_trace_cmd_evidence(CHEVC_TRACE_CMD_HOST_DISPATCH), CHEVC_EVIDENCE_VERIFIED);
    CHECK_EQ_U(chevc_trace_cmd_evidence(CHEVC_TRACE_CMD_FW_COMPLETION), CHEVC_EVIDENCE_VERIFIED);
    CHECK_EQ_U(chevc_trace_cmd_evidence(CHEVC_TRACE_CMD_FW_PANIC), CHEVC_EVIDENCE_VERIFIED);
    CHECK_EQ_U(chevc_trace_cmd_evidence(CHEVC_TRACE_CMD_DECODE_MSG), CHEVC_EVIDENCE_VERIFIED);
    CHECK_EQ_U(chevc_trace_cmd_evidence(CHEVC_TRACE_CMD_REG_WRITE), CHEVC_EVIDENCE_INFERRED);
    CHECK_EQ_U(chevc_trace_cmd_evidence(CHEVC_TRACE_CMD_DPB_MARK), CHEVC_EVIDENCE_INFERRED);
    CHECK_EQ_U(chevc_trace_cmd_evidence(CHEVC_TRACE_CMD_FW_CMD_EXEC), CHEVC_EVIDENCE_UNCONFIRMED);
    CHECK_EQ_U(chevc_trace_cmd_evidence(CHEVC_TRACE_CMD_CMD_PAYLOAD_FIELD), CHEVC_EVIDENCE_UNCONFIRMED);
    CHECK_EQ_U(chevc_trace_cmd_evidence(0x1000u), CHEVC_EVIDENCE_UNKNOWN);
}

/* ------------------------------------------------------------------------- */
/* 2. hvcC parse + import                                                     */
/* ------------------------------------------------------------------------- */

static void test_hvcc_import(void)
{
    size_t hsize = 0;
    uint8_t *hvcc = tu_read_file(g_path_hvcc, &hsize);
    chevc_hvcc_info info;
    chevc_vps_info vps;
    chevc_sps_info sps;
    chevc_pps_info pps;

    CHECK(hvcc != NULL);
    if (hvcc == NULL)
        return;
    CHECK_ST(chevc_hvcc_parse(hvcc, hsize, &info), CHEVC_OK);
    CHECK_EQ_U(info.struct_size, sizeof(info));
    CHECK_EQ_U(info.configuration_version, 1);
    CHECK_EQ_U(info.profile_space, 0);
    CHECK_EQ_U(info.tier_flag, 0);
    CHECK_EQ_U(info.profile_idc, 1);
    CHECK_EQ_U(info.level_idc, 30);
    CHECK_EQ_U(info.chroma_format_idc, 1);
    CHECK_EQ_U(info.bit_depth_luma_minus8, 0);
    CHECK_EQ_U(info.bit_depth_chroma_minus8, 0);
    CHECK_EQ_U(info.length_size_minus_one, 3);
    CHECK_EQ_U(info.num_arrays, 3);
    if (info.num_arrays == 3) {
        CHECK_EQ_U(info.arrays[0].nal_unit_type, 32);
        CHECK_EQ_U(info.arrays[1].nal_unit_type, 33);
        CHECK_EQ_U(info.arrays[2].nal_unit_type, 34);
        CHECK_EQ_U(info.arrays[0].num_nalus, 1);
        CHECK_EQ_U(info.arrays[1].num_nalus, 1);
        CHECK_EQ_U(info.arrays[2].num_nalus, 1);
    }
    /* malformed hvcC rejections */
    {
        chevc_hvcc_info bad;
        uint8_t tmp[256];
        memcpy(tmp, hvcc, hsize);
        CHECK_ST(chevc_hvcc_parse(hvcc, 22, &bad), CHEVC_ERR_INVALID_BITSTREAM);
        CHECK_ST(chevc_hvcc_parse(hvcc, hsize - 1, &bad), CHEVC_ERR_INVALID_BITSTREAM);
        tmp[0] = 2;
        CHECK_ST(chevc_hvcc_parse(tmp, hsize, &bad), CHEVC_ERR_INVALID_BITSTREAM);
        memcpy(tmp, hvcc, hsize);
        tmp[22] = 33; /* > 32 arrays */
        CHECK_ST(chevc_hvcc_parse(tmp, hsize, &bad), CHEVC_ERR_LIMIT_EXCEEDED);
        memcpy(tmp, hvcc, hsize);
        tmp[21] = (uint8_t)((tmp[21] & ~0x03u) | 0x02u); /* lengthSizeMinusOne == 2 reserved */
        CHECK_ST(chevc_hvcc_parse(tmp, hsize, &bad), CHEVC_ERR_INVALID_BITSTREAM);
        CHECK_ST(chevc_hvcc_parse(NULL, hsize, &bad), CHEVC_ERR_INVALID_ARGUMENT);
    }
    /* Import into parser and decode the 4-byte length-prefixed sample */
    {
        chevc_parser *p = NULL;
        size_t dsize = 0;
        uint8_t *data = tu_read_file(g_path_len4, &dsize);
        chevc_hvcc_info oinfo;
        size_t off = 0;
        int aus = 0;
        int finished = 0;

        CHECK(data != NULL);
        CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
        CHECK_ST(chevc_parser_set_input_format(p, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4), CHEVC_OK);
        CHECK_ST(chevc_parser_import_hvcc(p, hvcc, hsize, &oinfo), CHEVC_OK);
        CHECK_EQ_U(oinfo.num_arrays, 3);
        CHECK_ST(chevc_parser_set_input_format(p, CHEVC_NAL_FORMAT_ANNEX_B), CHEVC_ERR_STATE);
        CHECK_ST(chevc_parser_get_sps(p, 0, &sps), CHEVC_OK);
        CHECK_EQ_U(sps.pic_width_in_luma_samples, 128);
        CHECK_EQ_U(sps.pic_height_in_luma_samples, 96);
        CHECK_ST(chevc_parser_get_pps(p, 0, &pps), CHEVC_OK);
        CHECK_EQ_U(pps.sps_id, 0);
        CHECK_ST(chevc_parser_get_vps(p, 0, &vps), CHEVC_OK);
        CHECK_EQ_U(vps.vps_id, 0);
        CHECK_ST(chevc_parser_get_sps(p, 1, &sps), CHEVC_ERR_NOT_FOUND);
        CHECK_ST(chevc_parser_get_pps(p, 63, &pps), CHEVC_ERR_NOT_FOUND);
        for (;;) {
            chevc_access_unit au;
            chevc_status st;
            size_t c = 0;
            if (!finished) {
                st = chevc_parser_feed(p, data + off, dsize - off, &c);
                off += c;
                CHECK_ST(st, CHEVC_OK);
                if (st != CHEVC_OK)
                    break;
            }
            st = chevc_parser_next_au(p, &au);
            if (st == CHEVC_OK) {
                aus++;
                continue;
            }
            if (st == CHEVC_NEED_MORE_DATA) {
                if (!finished && off >= dsize) {
                    CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
                    finished = 1;
                    continue;
                }
                if (off < dsize)
                    continue;
                break;
            }
            if (st == CHEVC_END_OF_STREAM)
                break;
            CHECK_ST(st, CHEVC_OK);
            break;
        }
        CHECK_EQ_U(aus, 6);
        free(data);
        chevc_parser_destroy(p);
    }
    /* minimal header-only record: 0 arrays */
    {
        uint8_t rec[23];
        chevc_hvcc_info mini;
        memset(rec, 0, sizeof(rec));
        rec[0] = 1;
        rec[1] = 0x01;
        rec[12] = 30;
        rec[21] = 0x0F;
        rec[22] = 0;
        CHECK_ST(chevc_hvcc_parse(rec, sizeof(rec), &mini), CHEVC_OK);
        CHECK_EQ_U(mini.num_arrays, 0);
    }
    free(hvcc);
}

/* ------------------------------------------------------------------------- */
/* 3. Normal samples: SPS/PPS/VPS/AU counts vs ffmpeg/analyzer references     */
/* ------------------------------------------------------------------------- */

static void test_samples_fields(void)
{
    size_t size = 0;
    uint8_t *main_data = tu_read_file(g_path_main, &size);
    au_summary aus[8];
    chevc_stream_info si;
    chevc_sps_info sps;
    chevc_pps_info pps;
    chevc_vps_info vps;
    chevc_status err;
    int n;
    size_t len4_size = 0;
    uint8_t *len4_data = tu_read_file(g_path_len4, &len4_size);
    size_t m10_size = 0;
    uint8_t *m10_data = tu_read_file(g_path_main10, &m10_size);

    CHECK(main_data != NULL && len4_data != NULL && m10_data != NULL);
    if (main_data == NULL || len4_data == NULL || m10_data == NULL)
        return;

    /* --- Main 128x96 8-bit --- */
    memset(&si, 0, sizeof(si));
    si.struct_size = sizeof(si);
    n = collect_stream(main_data, size, CHEVC_NAL_FORMAT_ANNEX_B, 0, NULL, &err, aus, 8, &si, &sps, &pps, &vps);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 6);
    CHECK_EQ_U(si.nal_count, 10);
    CHECK_EQ_U(si.au_count, 6);
    CHECK_EQ_U(si.vps_count, 1);
    CHECK_EQ_U(si.sps_count, 1);
    CHECK_EQ_U(si.pps_count, 1);
    CHECK_EQ_U(si.limit_violations, 0);
    CHECK_EQ_U(si.limits_all_pass, 1);
    CHECK_EQ_U(sps.sps_id, 0);
    CHECK_EQ_U(sps.vps_id, 0);
    CHECK_EQ_U(sps.ptl.general_profile_space, 0);
    CHECK_EQ_U(sps.ptl.general_tier_flag, 0);
    CHECK_EQ_U(sps.ptl.general_profile_idc, 1);
    CHECK_EQ_U(sps.ptl.general_level_idc, 30);
    CHECK_EQ_U(sps.ptl.general_profile_compatibility_flags, 0x60000000u);
    CHECK_EQ_U(sps.ptl.general_progressive_source_flag, 1);
    CHECK_EQ_U(sps.ptl.general_interlaced_source_flag, 0);
    CHECK_EQ_U(sps.ptl.general_non_packed_constraint_flag, 0);
    CHECK_EQ_U(sps.ptl.general_frame_only_constraint_flag, 1);
    CHECK_EQ_U(sps.ptl.general_constraint_bits[0], 0x90);
    CHECK_EQ_U(sps.ptl.general_constraint_bits[1], 0);
    CHECK_EQ_U(sps.pic_width_in_luma_samples, 128);
    CHECK_EQ_U(sps.pic_height_in_luma_samples, 96);
    CHECK_EQ_U(sps.coded_width, 128);
    CHECK_EQ_U(sps.coded_height, 96);
    CHECK_EQ_U(sps.conformance_window_flag, 0);
    CHECK_EQ_U(sps.chroma_format_idc, 1);
    CHECK_EQ_U(sps.separate_colour_plane_flag, 0);
    CHECK_EQ_U(sps.bit_depth_luma_minus8, 0);
    CHECK_EQ_U(sps.bit_depth_chroma_minus8, 0);
    CHECK_EQ_U(sps.log2_max_pic_order_cnt_lsb, 8);
    CHECK_EQ_U(sps.log2_ctb_size, 6);
    CHECK_EQ_U(sps.ctb_width, 2);
    CHECK_EQ_U(sps.ctb_height, 2);
    CHECK_EQ_U(sps.dpb_size, 5);
    CHECK_EQ_U(sps.sps_max_dec_pic_buffering_minus1, 4);
    CHECK_EQ_U(sps.sps_max_num_reorder_pics, 2);
    CHECK_EQ_U(sps.max_latency_increase_plus1, 3);
    CHECK_EQ_U(sps.num_short_term_ref_pic_sets, 0);
    CHECK_EQ_U(sps.long_term_ref_pics_present_flag, 0);
    CHECK_EQ_U(sps.sps_temporal_mvp_enabled_flag, 1);
    CHECK_EQ_U(sps.strong_intra_smoothing_enabled_flag, 1);
    CHECK_EQ_U(sps.vui_parameters_present_flag, 1);
    CHECK_EQ_U(vps.vps_id, 0);
    CHECK_EQ_U(vps.vps_max_layers_minus1, 0);
    CHECK_EQ_U(vps.vps_max_sub_layers_minus1, 0);
    CHECK_EQ_U(vps.vps_temporal_id_nesting_flag, 1);
    CHECK_EQ_U(vps.vps_num_layer_sets_minus1, 0);
    CHECK_EQ_U(vps.ptl.general_profile_idc, 1);
    CHECK_EQ_U(vps.ptl.general_level_idc, 30);
    CHECK_EQ_U(pps.pps_id, 0);
    CHECK_EQ_U(pps.sps_id, 0);
    CHECK_EQ_U(pps.dependent_slice_segments_enabled_flag, 0);
    CHECK_EQ_U(pps.output_flag_present_flag, 0);
    CHECK_EQ_U(pps.num_extra_slice_header_bits, 0);
    CHECK_EQ_U(pps.cabac_init_present_flag, 0);
    CHECK_EQ_U(pps.num_ref_idx_l0_default_active_minus1, 0);
    CHECK_EQ_U(pps.num_ref_idx_l1_default_active_minus1, 0);
    CHECK_EQ_I(pps.init_qp_minus26, 0);
    CHECK_EQ_U(pps.weighted_pred_flag, 1);
    CHECK_EQ_U(pps.weighted_bipred_flag, 0);
    CHECK_EQ_U(pps.tiles_enabled_flag, 0);
    CHECK_EQ_U(pps.entropy_coding_sync_enabled_flag, 0);
    CHECK_EQ_U(pps.loop_filter_across_slices_enabled_flag, 1);
    CHECK_EQ_U(pps.deblocking_filter_control_present_flag, 0);
    CHECK_EQ_U(pps.slice_segment_header_extension_present_flag, 0);
    {
        const int32_t exp_poc[6] = {0, 2, 1, 5, 4, 3};
        const uint32_t exp_lsb[6] = {0, 2, 1, 5, 4, 3};
        const uint8_t exp_st[6] = {2, 1, 0, 1, 0, 0};
        const uint32_t exp_bytes[6] = {3818, 619, 229, 551, 304, 185};
        const uint32_t exp_nals[6] = {5, 1, 1, 1, 1, 1};
        int i;
        for (i = 0; i < 6; i++) {
            CHECK_EQ_I(aus[i].poc, exp_poc[i]);
            CHECK_EQ_U(aus[i].poc_lsb, exp_lsb[i]);
            CHECK_EQ_U(aus[i].slice_type, exp_st[i]);
            CHECK_EQ_U(aus[i].byte_size, exp_bytes[i]);
            CHECK_EQ_U(aus[i].nals, exp_nals[i]);
            CHECK_EQ_U(aus[i].slices, 1);
            CHECK_EQ_U(aus[i].is_idr, i == 0 ? 1 : 0);
            CHECK_EQ_U(aus[i].is_irap, i == 0 ? 1 : 0);
            CHECK_EQ_U(aus[i].no_output, 0);
        }
        CHECK_EQ_U(aus[0].first_nal_type, 20);
        CHECK_EQ_U(aus[0].has_ps, 1);
        CHECK_EQ_U(aus[0].has_sei, 1);
        CHECK_EQ_U(aus[0].has_aud, 0);
        CHECK_EQ_U(aus[1].first_nal_type, 1);
        CHECK_EQ_U(aus[2].first_nal_type, 0);
        CHECK_EQ_U(aus[5].first_nal_type, 0);
    }

    /* --- Main10 160x120 10-bit (parse only; no hardware claim) --- */
    memset(&si, 0, sizeof(si));
    si.struct_size = sizeof(si);
    n = collect_stream(m10_data, m10_size, CHEVC_NAL_FORMAT_ANNEX_B, 0, NULL, &err, aus, 8, &si,
                       &sps, &pps, &vps);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 6);
    CHECK_EQ_U(si.nal_count, 10);
    CHECK_EQ_U(si.au_count, 6);
    CHECK_EQ_U(si.limits_all_pass, 1);
    CHECK_EQ_U(sps.ptl.general_profile_idc, 2);
    CHECK_EQ_U(sps.ptl.general_level_idc, 30);
    CHECK_EQ_U(sps.ptl.general_profile_compatibility_flags, 0x20000000u); /* flag[2] only */
    CHECK_EQ_U(sps.pic_width_in_luma_samples, 160);
    CHECK_EQ_U(sps.pic_height_in_luma_samples, 120);
    CHECK_EQ_U(sps.bit_depth_luma_minus8, 2);
    CHECK_EQ_U(sps.bit_depth_chroma_minus8, 2);
    CHECK_EQ_U(sps.chroma_format_idc, 1);
    CHECK_EQ_U(sps.log2_max_pic_order_cnt_lsb, 8);
    CHECK_EQ_U(sps.log2_ctb_size, 6);
    CHECK_EQ_U(sps.ctb_width, 3);
    CHECK_EQ_U(sps.ctb_height, 2);
    CHECK_EQ_U(sps.dpb_size, 5);
    CHECK_EQ_U(sps.sps_max_num_reorder_pics, 2);
    CHECK_EQ_U(sps.num_short_term_ref_pic_sets, 0);
    CHECK_EQ_U(pps.entropy_coding_sync_enabled_flag, 1);
    CHECK_EQ_U(pps.tiles_enabled_flag, 0);
    CHECK_EQ_U(pps.weighted_pred_flag, 1);
    CHECK_EQ_U(pps.weighted_bipred_flag, 0);
    {
        const int32_t exp_poc[6] = {0, 3, 2, 1, 5, 4};
        const uint8_t exp_st[6] = {2, 1, 0, 0, 1, 0};
        int i;
        for (i = 0; i < 6; i++) {
            CHECK_EQ_I(aus[i].poc, exp_poc[i]);
            CHECK_EQ_U(aus[i].slice_type, exp_st[i]);
            CHECK_EQ_U(aus[i].is_idr, i == 0 ? 1 : 0);
        }
        CHECK_EQ_U(aus[0].first_nal_type, 20);
    }

    /* --- len4 sample (re-framed main sample) --- */
    memset(&si, 0, sizeof(si));
    si.struct_size = sizeof(si);
    n = collect_stream(len4_data, len4_size, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, 0, NULL, &err, aus,
                       8, &si, &sps, &pps, &vps);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 6);
    CHECK_EQ_U(si.nal_count, 10);
    CHECK_EQ_U(sps.pic_width_in_luma_samples, 128);
    CHECK_EQ_U(sps.pic_height_in_luma_samples, 96);
    CHECK_EQ_U(sps.ptl.general_profile_idc, 1);
    CHECK_EQ_U(pps.weighted_pred_flag, 1);
    {
        const int32_t exp_poc[6] = {0, 2, 1, 5, 4, 3};
        const uint32_t exp_bytes[6] = {3818, 619, 229, 551, 304, 185};
        int i;
        for (i = 0; i < 6; i++) {
            CHECK_EQ_I(aus[i].poc, exp_poc[i]);
            CHECK_EQ_U(aus[i].byte_size, exp_bytes[i]);
        }
    }

    /* --- Byte-by-byte chunked feed gives the same analysis --- */
    memset(&si, 0, sizeof(si));
    si.struct_size = sizeof(si);
    n = collect_stream(main_data, size, CHEVC_NAL_FORMAT_ANNEX_B, 1, NULL, &err, aus, 8, &si,
                       &sps, &pps, &vps);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 6);
    CHECK_EQ_U(si.nal_count, 10);
    CHECK_EQ_I(aus[3].poc, 5);

    free(main_data);
    free(len4_data);
    free(m10_data);
}

/* ------------------------------------------------------------------------- */
/* 4. Slice header details: main/main10 vs ffmpeg trace_headers values        */
/* ------------------------------------------------------------------------- */

typedef struct exp_slice {
    uint8_t nal_type;
    int32_t poc;
    uint8_t slice_type;
    uint8_t idr;
    uint8_t irap;
    uint8_t no_out;
    uint8_t sao_l;
    uint8_t sao_c;
    int16_t qp_delta;
    uint8_t loop_filter;
    uint32_t hdr_bytes;
    uint8_t tmvp;
    uint8_t override_flag;
    uint8_t l0m1;
    uint8_t l1m1;
    uint8_t mvd_l1_zero;
    uint8_t cabac_init;
    uint8_t col_from_l0;
    uint32_t col_idx;
    uint32_t five_m1;
    int16_t luma_denom;
    int16_t chroma_denom;
    uint8_t explicit_rps;
    uint8_t rps_neg_n;
    uint8_t rps_pos_n;
    int32_t rps_neg[4];
    int32_t rps_pos[2];
    uint8_t rps_neg_u[4];
    uint8_t rps_pos_u[2];
    uint32_t nep;
} exp_slice;

static void check_one_slice(const chevc_parser *p, const chevc_access_unit *au, uint32_t sidx,
                            const exp_slice *e)
{
    const chevc_slice_info *sl = &au->slices[sidx];
    chevc_slice_header_ext ext;
    chevc_rps rps;
    chevc_pps_info pps;
    uint32_t i;
    int32_t neg_delta[4] = {0, 0, 0, 0};
    int32_t pos_delta[2] = {0, 0};
    uint8_t neg_used[4] = {0, 0, 0, 0};
    uint8_t pos_used[2] = {0, 0};

    CHECK_EQ_U(sl->nal_unit_type, e->nal_type);
    CHECK_EQ_I(au->poc, e->poc);
    CHECK_EQ_U(sl->slice_type, e->slice_type);
    CHECK_EQ_U(sl->is_idr, e->idr);
    CHECK_EQ_U(sl->is_irap, e->irap);
    CHECK_EQ_U(sl->no_output_of_prior_pics_flag, e->no_out);
    CHECK_EQ_U(au->is_idr, e->idr);
    CHECK_EQ_U(au->is_irap, e->irap);
    CHECK_EQ_U(sl->first_slice_segment_in_pic_flag, 1);
    CHECK_EQ_U(sl->dependent_slice_segment_flag, 0);
    CHECK_EQ_U(sl->pps_id, 0);
    CHECK_EQ_U(sl->explicit_slice_rps, e->explicit_rps);
    if (!e->idr)
        CHECK_EQ_U(sl->short_term_ref_pic_set_sps_flag, e->explicit_rps ? 0u : 1u);
    else
        CHECK_EQ_U(sl->short_term_ref_pic_set_sps_flag, 0u);
    CHECK_ST(chevc_parser_get_pps(p, sl->pps_id, &pps), CHEVC_OK);
    CHECK_ST(chevc_parser_resolve_rps(p, pps.sps_id, sl, &rps), CHEVC_OK);
    for (i = 0; i < rps.num_negative_pics && i < 4u; i++) {
        neg_delta[i] = rps.negative[i].delta_poc;
        neg_used[i] = rps.negative[i].used_by_curr_pic;
    }
    for (i = 0; i < rps.num_positive_pics && i < 2u; i++) {
        pos_delta[i] = rps.positive[i].delta_poc;
        pos_used[i] = rps.positive[i].used_by_curr_pic;
    }
    CHECK_EQ_U(rps.num_negative_pics, e->rps_neg_n);
    CHECK_EQ_U(rps.num_positive_pics, e->rps_pos_n);
    CHECK_EQ_U(rps.num_delta_pocs, e->rps_neg_n + e->rps_pos_n);
    for (i = 0; i < e->rps_neg_n && i < 4u; i++) {
        CHECK_EQ_I(neg_delta[i], e->rps_neg[i]);
        CHECK_EQ_U(neg_used[i], e->rps_neg_u[i]);
    }
    for (i = 0; i < e->rps_pos_n && i < 2u; i++) {
        CHECK_EQ_I(pos_delta[i], e->rps_pos[i]);
        CHECK_EQ_U(pos_used[i], e->rps_pos_u[i]);
    }
    CHECK_ST(chevc_parser_get_slice_ext(p, sidx, &ext), CHEVC_OK);
    CHECK_EQ_U(ext.slice_temporal_mvp_enabled_flag, e->idr ? 0u : e->tmvp);
    CHECK_EQ_U(ext.slice_sao_luma_flag, e->sao_l);
    CHECK_EQ_U(ext.slice_sao_chroma_flag, e->sao_c);
    CHECK_EQ_I(ext.slice_qp_delta, e->qp_delta);
    CHECK_EQ_U(ext.slice_loop_filter_across_slices_enabled_flag, e->loop_filter);
    CHECK_EQ_U(ext.slice_header_bytes, e->hdr_bytes);
    CHECK_EQ_U(ext.pic_output_flag, 1);
    CHECK_EQ_U(ext.slice_deblocking_filter_disabled_flag, 0);
    CHECK_EQ_U(ext.deblocking_filter_override_flag, 0);
    CHECK_EQ_U(ext.num_ref_idx_l0_active_minus1, e->l0m1);
    CHECK_EQ_U(ext.num_ref_idx_l1_active_minus1, e->l1m1);
    CHECK_EQ_U(ext.mvd_l1_zero_flag, e->mvd_l1_zero);
    CHECK_EQ_U(ext.cabac_init_flag, e->cabac_init);
    CHECK_EQ_U(ext.collocated_from_l0_flag, e->col_from_l0);
    CHECK_EQ_U(ext.collocated_ref_idx, e->col_idx);
    CHECK_EQ_U(ext.five_minus_max_num_merge_cand, e->five_m1);
    CHECK_EQ_I(ext.luma_log2_weight_denom, e->luma_denom);
    CHECK_EQ_I(ext.delta_chroma_log2_weight_denom, e->chroma_denom);
    CHECK_EQ_U(ext.num_entry_point_offsets, e->nep);
    (void)au;
}

static void check_slices(const char *path, chevc_nal_format fmt, const exp_slice *exp, int n_exp)
{
    size_t size = 0;
    uint8_t *data = tu_read_file(path, &size);
    chevc_parser *p = NULL;
    size_t off = 0;
    int idx = 0;
    int finished = 0;
    int checked_set_fmt = 0;

    CHECK(data != NULL);
    if (data == NULL)
        return;
    CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
    CHECK_ST(chevc_parser_set_input_format(p, fmt), CHEVC_OK);
    for (;;) {
        chevc_access_unit au;
        chevc_status st;
        size_t c = 0;
        if (!finished) {
            st = chevc_parser_feed(p, data + off, size - off, &c);
            off += c;
            CHECK_ST(st, CHEVC_OK);
            if (st != CHEVC_OK)
                break;
            if (!checked_set_fmt && c > 0u) {
                CHECK_ST(chevc_parser_set_input_format(p, fmt), CHEVC_ERR_STATE);
                checked_set_fmt = 1;
            }
        }
        st = chevc_parser_next_au(p, &au);
        if (st == CHEVC_OK) {
            if (idx < n_exp)
                check_one_slice(p, &au, 0, &exp[idx]);
            {
                chevc_slice_header_ext dummy;
                CHECK_ST(chevc_parser_get_slice_ext(p, 1, &dummy), CHEVC_ERR_NOT_FOUND);
            }
            idx++;
            continue;
        }
        if (!finished && off >= size) {
            CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
            finished = 1;
            continue;
        }
        if (st == CHEVC_NEED_MORE_DATA) {
            if (finished)
                break;
            continue;
        }
        if (st == CHEVC_END_OF_STREAM)
            break;
        CHECK_ST(st, CHEVC_OK);
        break;
    }
    CHECK_EQ_U(idx, n_exp);
    chevc_parser_destroy(p);
    free(data);
}

static void test_slice_headers(void)
{
    /* main sample: values from ffmpeg trace_headers in P1.3 evidence/raw */
    static const exp_slice exp_main[6] = {
        /* nal,poc,st,idr,irap,noout,sao_l,sao_c,qp,lf,hdr,tmvp,ovl,l0,l1,mvd,cab,col,colidx,five,ldn,cdn,expl,rnn,rpn,neg,pos,negu,posu,nep */
        {20, 0, 2, 1, 1, 0, 1, 1, 7, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, {0}, {0}, {0}, 0},
        {1, 2, 1, 0, 0, 0, 1, 1, 7, 0, 7, 1, 0, 0, 0, 0, 0, 1, 0, 2, 7, -1, 1, 1, 0, {-2, 0}, {0}, {1, 0}, {0}, 0},
        {0, 1, 0, 0, 0, 0, 1, 1, 10, 1, 6, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 1, 1, 1, {-1, 0}, {1}, {1, 0}, {1}, 0},
        {1, 5, 1, 0, 0, 0, 1, 1, 7, 0, 8, 1, 1, 1, 0, 0, 0, 1, 0, 2, 7, -1, 1, 2, 0, {-3, -5}, {0}, {1, 1}, {0}, 0},
        {1, 4, 0, 0, 0, 0, 1, 1, 8, 1, 7, 1, 1, 1, 0, 0, 0, 0, 0, 2, 0, 0, 1, 2, 1, {-2, -4}, {1}, {1, 1}, {1}, 0},
        {0, 3, 0, 0, 0, 0, 1, 1, 10, 0, 7, 1, 1, 1, 1, 0, 0, 0, 0, 2, 0, 0, 1, 2, 2, {-1, -3}, {1, 2}, {1, 1}, {1, 1}, 0},
    };
    /* main10 sample: values from ffmpeg trace_headers in P1.3 evidence/raw */
    static const exp_slice exp_main10[6] = {
        {20, 0, 2, 1, 1, 0, 1, 1, 7, 1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, {0}, {0}, {0}, 1},
        {1, 3, 1, 0, 0, 0, 1, 1, 7, 0, 9, 1, 0, 0, 0, 0, 0, 1, 0, 2, 7, -1, 1, 1, 0, {-3, 0}, {0}, {1, 0}, {0}, 1},
        {1, 2, 0, 0, 0, 0, 1, 1, 8, 0, 8, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 1, 1, 1, {-2, 0}, {1}, {1, 0}, {1}, 1},
        {0, 1, 0, 0, 0, 0, 1, 1, 10, 1, 9, 1, 1, 0, 1, 0, 0, 0, 0, 2, 0, 0, 1, 1, 2, {-1, 0}, {1, 2}, {1, 0}, {1, 1}, 1},
        {1, 5, 1, 0, 0, 0, 1, 1, 7, 0, 11, 1, 1, 2, 0, 0, 0, 1, 0, 2, 7, -1, 1, 3, 0, {-2, -3, -5}, {0, 0}, {1, 1, 1}, {0, 0}, 1},
        {0, 4, 0, 0, 0, 0, 1, 1, 10, 1, 9, 1, 1, 2, 0, 0, 0, 0, 0, 2, 0, 0, 1, 3, 1, {-1, -2, -4}, {1, 0}, {1, 1, 1}, {1, 0}, 1},
    };
    check_slices(g_path_main, CHEVC_NAL_FORMAT_ANNEX_B, exp_main, 6);
    check_slices(g_path_main10, CHEVC_NAL_FORMAT_ANNEX_B, exp_main10, 6);
}

/* ------------------------------------------------------------------------- */
/* 5. Annex B framing robustness + length prefix round-trip                   */
/* ------------------------------------------------------------------------- */

static void add_sc(tu_buf *b, int four)
{
    static const uint8_t sc3[3] = {0, 0, 1};
    static const uint8_t sc4[4] = {0, 0, 0, 1};
    if (four)
        tu_buf_put(b, sc4, 4u);
    else
        tu_buf_put(b, sc3, 3u);
}

static void test_framing_robustness(void)
{
    size_t size = 0;
    uint8_t *main_data = tu_read_file(g_path_main, &size);
    tu_nal nals[16];
    int nn;
    tu_buf b;
    au_summary aus[8];
    chevc_stream_info si;
    chevc_sps_info sps;
    chevc_status err;
    int n;
    int i;

    CHECK(main_data != NULL);
    if (main_data == NULL)
        return;
    nn = tu_split_annexb(main_data, size, nals, 16);
    CHECK_EQ_U(nn, 10);
    CHECK_EQ_U(nals[0].size, 24);
    CHECK_EQ_U(nals[4].size, 1495);
    CHECK_EQ_U(nals[9].size, 185);

    /* Re-packed 4-byte and 2-byte length-prefixed streams must give the same
     * AU structure as Annex B (independent expected values). */
    for (i = 0; i < 2; i++) {
        int ls = (i == 0) ? 4 : 2;
        chevc_nal_format fmt = (ls == 4) ? CHEVC_NAL_FORMAT_LENGTH_PREFIX_4
                                         : CHEVC_NAL_FORMAT_LENGTH_PREFIX_2;
        size_t rs = 0;
        uint8_t *repacked = tu_repack_length_prefixed(nals, nn, ls, &rs);
        memset(&si, 0, sizeof(si));
        si.struct_size = sizeof(si);
        n = collect_stream(repacked, rs, fmt, (i == 0) ? 0u : 5u, NULL, &err, aus, 8, &si,
                           &sps, NULL, NULL);
        CHECK_ST(err, CHEVC_OK);
        CHECK_EQ_U(n, 6);
        CHECK_EQ_U(si.nal_count, 10);
        CHECK_EQ_I(aus[0].poc, 0);
        CHECK_EQ_I(aus[1].poc, 2);
        CHECK_EQ_I(aus[5].poc, 3);
        CHECK_EQ_U(aus[0].byte_size, 3818);
        CHECK_EQ_U(sps.pic_width_in_luma_samples, 128);
        free(repacked);
    }

    /* Robust Annex B composition: leading garbage, mixed 3/4-byte start
     * codes, AUD before AU1, duplicated parameter sets, filler NAL, repeated
     * start codes and trailing zero bytes. */
    tu_buf_init(&b);
    {
        const uint8_t garbage[4] = {0xAA, 0x55, 0x00, 0x12};
        const uint8_t aud[3] = {0x46, 0x01, 0x10}; /* type 35 AUD */
        const uint8_t fd[3] = {0x4C, 0x01, 0xFF};  /* type 38 filler */
        tu_buf_put(&b, garbage, sizeof(garbage));
        for (i = 0; i <= 4; i++) {
            add_sc(&b, (i % 2) == 0);
            tu_buf_put(&b, nals[i].data, nals[i].size);
        }
        add_sc(&b, 0);
        tu_buf_put(&b, aud, sizeof(aud));
        add_sc(&b, 1);
        tu_buf_put(&b, nals[0].data, nals[0].size); /* duplicate VPS */
        add_sc(&b, 0);
        tu_buf_put(&b, nals[1].data, nals[1].size); /* duplicate SPS */
        add_sc(&b, 1);
        tu_buf_put(&b, nals[2].data, nals[2].size); /* duplicate PPS */
        add_sc(&b, 0);
        tu_buf_put(&b, nals[5].data, nals[5].size); /* AU1 slice */
        add_sc(&b, 1);
        tu_buf_put(&b, fd, sizeof(fd));             /* filler ignored */
        {
            static const uint8_t empty_sc[6] = {0, 0, 1, 0, 0, 1}; /* two start codes -> empty NAL */
            tu_buf_put(&b, empty_sc, sizeof(empty_sc));
        }
        for (i = 6; i < 10; i++) {
            add_sc(&b, (i % 2) == 0);
            tu_buf_put(&b, nals[i].data, nals[i].size);
        }
        {
            static const uint8_t trailing_zeros[4] = {0, 0, 0, 0};
            tu_buf_put(&b, trailing_zeros, sizeof(trailing_zeros));
        }
    }
    memset(&si, 0, sizeof(si));
    si.struct_size = sizeof(si);
    n = collect_stream(b.data, b.len, CHEVC_NAL_FORMAT_ANNEX_B, 0, NULL, &err, aus, 8, &si,
                       &sps, NULL, NULL);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 6);
    CHECK_EQ_U(si.nal_count, 15); /* 10 original + 1 AUD + 3 dup PS + 1 FD */
    CHECK_EQ_U(si.limits_all_pass, 1);
    CHECK_EQ_U(sps.pic_width_in_luma_samples, 128);
    CHECK_EQ_U(sps.pic_height_in_luma_samples, 96);
    CHECK_EQ_U(aus[0].nals, 5);
    CHECK_EQ_U(aus[0].has_ps, 1);
    CHECK_EQ_U(aus[0].has_aud, 0);
    CHECK_EQ_U(aus[1].nals, 5); /* AUD + dup VPS + dup SPS + dup PPS + slice */
    CHECK_EQ_U(aus[1].has_aud, 1);
    CHECK_EQ_U(aus[1].has_ps, 1);
    CHECK_EQ_U(aus[1].byte_size, 3 + 24 + 41 + 7 + 619);
    CHECK_EQ_U(aus[2].nals, 1); /* FD and empty NAL not attached */
    CHECK_EQ_U(aus[2].has_aud, 0);
    CHECK_EQ_I(aus[0].poc, 0);
    CHECK_EQ_I(aus[1].poc, 2);
    CHECK_EQ_I(aus[2].poc, 1);
    CHECK_EQ_I(aus[3].poc, 5);
    CHECK_EQ_I(aus[4].poc, 4);
    CHECK_EQ_I(aus[5].poc, 3);

    /* same stream fed 3 bytes at a time */
    n = collect_stream(b.data, b.len, CHEVC_NAL_FORMAT_ANNEX_B, 3, NULL, &err, aus, 8, &si,
                       &sps, NULL, NULL);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 6);
    CHECK_EQ_I(aus[5].poc, 3);
    tu_buf_free(&b);

    /* feed() backpressure check: whole-buffer feed reports consumed < size */
    {
        chevc_parser *p = NULL;
        size_t c = 0;
        int aus_cnt = 0;
        int finished = 0;
        size_t off = 0;
        CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
        CHECK_ST(chevc_parser_feed(p, main_data, size, &c), CHEVC_OK);
        CHECK(c > 0u && c < size);
        off = c;
        for (;;) {
            chevc_access_unit au;
            chevc_status st;
            if (!finished) {
                st = chevc_parser_feed(p, main_data + off, size - off, &c);
                off += c;
                CHECK(st == CHEVC_OK || st == CHEVC_ERR_STATE);
                if (st != CHEVC_OK)
                    break;
            }
            st = chevc_parser_next_au(p, &au);
            if (st == CHEVC_OK) {
                aus_cnt++;
                continue;
            }
            if (st == CHEVC_NEED_MORE_DATA) {
                if (!finished && off >= size) {
                    CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
                    finished = 1;
                }
                if (off >= size && finished && aus_cnt >= 6)
                    break;
                continue;
            }
            if (st == CHEVC_END_OF_STREAM)
                break;
            break;
        }
        CHECK_EQ_U(aus_cnt, 6);
        chevc_parser_destroy(p);
    }
    free(main_data);
}

/* ------------------------------------------------------------------------- */
/* 6. Negative / reject cases                                                 */
/* ------------------------------------------------------------------------- */

static void expect_error(const uint8_t *data, size_t size, chevc_nal_format fmt,
                         const chevc_limits *lim, chevc_status expected)
{
    chevc_status err = CHEVC_OK;
    au_summary aus[2];
    int n;
    memset(&err, 0, sizeof(err));
    err = CHEVC_OK;
    n = collect_stream(data, size, fmt, 0, lim, &err, aus, 2, NULL, NULL, NULL, NULL);
    (void)n;
    CHECK_ST(err, expected);
}

static void test_negative_rejections(void)
{
    /* length-prefixed 4-byte framing rejections */
    {
        const uint8_t zero_len[4] = {0, 0, 0, 0};
        const uint8_t huge_len[4] = {0x7F, 0xFF, 0xFF, 0xFF};
        const uint8_t trunc_len[5] = {0, 0, 0, 5, 0x40};
        const uint8_t len1[5] = {0, 0, 0, 1, 0x40};
        const uint8_t forbid[6] = {0, 0, 0, 2, 0x80, 0x01};
        const uint8_t tid0[6] = {0, 0, 0, 2, 0x40, 0x00};
        const uint8_t hdr_only_vps[6] = {0, 0, 0, 2, 0x40, 0x01};
        const uint8_t slice_no_pps[7] = {0, 0, 0, 3, 0x28, 0x01, 0xA0};
        const uint8_t forbidden0[8] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01, 0x00, 0x00};
        (void)forbidden0;
        expect_error(zero_len, sizeof(zero_len), CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(huge_len, sizeof(huge_len), CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, NULL,
                     CHEVC_ERR_LIMIT_EXCEEDED);
        expect_error(trunc_len, sizeof(trunc_len), CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(len1, sizeof(len1), CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(forbid, sizeof(forbid), CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(tid0, sizeof(tid0), CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(hdr_only_vps, sizeof(hdr_only_vps), CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(slice_no_pps, sizeof(slice_no_pps), CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
    }
    /* Annex B truncated / illegal NALs */
    {
        const uint8_t short_nal[4] = {0, 0, 1, 0x40};                 /* 1-byte NAL */
        const uint8_t vps_trunc[5] = {0, 0, 1, 0x40, 0x01};          /* header only, no RBSP */
        const uint8_t slice_bad[5] = {0, 0, 1, 0x28, 0x01};          /* no payload bits */
        const uint8_t slice_zero_ue[6] = {0, 0, 1, 0x28, 0x01, 0x00};/* ue zeros > 31 */
        const uint8_t tid0[5] = {0, 0, 1, 0x40, 0x00};
        const uint8_t layer_nonzero[7] = {0, 0, 1, 0x03, 0xE1, 0x00, 0x00};
        expect_error(short_nal, sizeof(short_nal), CHEVC_NAL_FORMAT_ANNEX_B, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(vps_trunc, sizeof(vps_trunc), CHEVC_NAL_FORMAT_ANNEX_B, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(slice_bad, sizeof(slice_bad), CHEVC_NAL_FORMAT_ANNEX_B, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(slice_zero_ue, sizeof(slice_zero_ue), CHEVC_NAL_FORMAT_ANNEX_B, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(tid0, sizeof(tid0), CHEVC_NAL_FORMAT_ANNEX_B, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
        expect_error(layer_nonzero, sizeof(layer_nonzero), CHEVC_NAL_FORMAT_ANNEX_B, NULL,
                     CHEVC_ERR_INVALID_BITSTREAM);
    }
    /* NAL size limit + SPS limit flags */
    {
        chevc_limits lim = chevc_limits_default();
        size_t size = 0;
        uint8_t *main_data = tu_read_file(g_path_main, &size);
        au_summary aus[8];
        chevc_stream_info si;
        chevc_sps_info sps;
        chevc_status err = CHEVC_OK;
        int n;

        lim.max_nal_size = 16; /* sample VPS NAL is 24 bytes */
        expect_error(main_data, size, CHEVC_NAL_FORMAT_ANNEX_B, &lim, CHEVC_ERR_LIMIT_EXCEEDED);

        lim = chevc_limits_default();
        lim.max_dpb_pictures = 4; /* sample SPS dpb_size = 5 */
        lim.max_surfaces = 8;     /* sample dpb+2 = 7 <= 8, dpb violation expected */
        memset(&si, 0, sizeof(si));
        si.struct_size = sizeof(si);
        n = collect_stream(main_data, size, CHEVC_NAL_FORMAT_ANNEX_B, 0, &lim, &err, aus, 8, &si,
                           &sps, NULL, NULL);
        CHECK_ST(err, CHEVC_OK);
        CHECK_EQ_U(n, 6);
        CHECK((si.limit_violations & CHEVC_LIMIT_DPB_SIZE) != 0u);
        CHECK_EQ_U(si.limits_all_pass, 0);
        CHECK_EQ_U(sps.pic_width_in_luma_samples, 128);
        free(main_data);
    }
    /* Parser error state: feed -> STATE, reset -> reusable */
    {
        chevc_parser *p = NULL;
        size_t c = 0;
        uint8_t bad[4] = {0, 0, 0, 0};
        size_t dsize = 0;
        uint8_t *len4 = tu_read_file(g_path_len4, &dsize);
        int aus = 0;
        size_t off = 0;
        int finished = 0;

        CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
        CHECK_ST(chevc_parser_set_input_format(p, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4), CHEVC_OK);
        CHECK_ST(chevc_parser_feed(p, bad, sizeof(bad), &c), CHEVC_ERR_INVALID_BITSTREAM);
        CHECK_ST(chevc_parser_feed(p, bad, sizeof(bad), &c), CHEVC_ERR_STATE);
        CHECK_ST(chevc_parser_reset(p), CHEVC_OK);
        CHECK_ST(chevc_parser_set_input_format(p, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4), CHEVC_OK);
        for (;;) {
            chevc_access_unit au;
            chevc_status st;
            if (!finished) {
                size_t cc = 0;
                st = chevc_parser_feed(p, len4 + off, dsize - off, &cc);
                off += cc;
                CHECK_ST(st, CHEVC_OK);
                if (st != CHEVC_OK)
                    break;
            }
            st = chevc_parser_next_au(p, &au);
            if (st == CHEVC_OK) {
                aus++;
                continue;
            }
            if (st == CHEVC_NEED_MORE_DATA) {
                if (!finished && off >= dsize) {
                    CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
                    finished = 1;
                    continue;
                }
                if (off < dsize)
                    continue;
                break;
            }
            if (st == CHEVC_END_OF_STREAM)
                break;
            CHECK_ST(st, CHEVC_OK);
            break;
        }
        CHECK_EQ_U(aus, 6);
        free(len4);
        chevc_parser_destroy(p);
    }
}

/* ------------------------------------------------------------------------- */
/* 7. Synthetic bitstreams: SPS RPS (explicit + inter predicted), tiles,      */
/*    dependent slice segment, output_flag_present, POC wrap, entry points    */
/* ------------------------------------------------------------------------- */

static void synth_sps_rbsp(tu_bw *b, int width, int height, int crop_l, int crop_r, int crop_t,
                           int crop_b)
{
    tu_bw_u(b, 0, 4); /* vps_id */
    tu_bw_u(b, 0, 3); /* max_sub_layers_minus1 */
    tu_bw_flag(b, 1); /* temporal_id_nesting */
    /* profile_tier_level(1, 0): Main profile, level 1.0, compat 0x60000000 */
    tu_bw_u(b, 0, 2);
    tu_bw_flag(b, 0);
    tu_bw_u(b, 1, 5);
    tu_bw_u(b, 0x60000000u, 32);
    tu_bw_flag(b, 1);
    tu_bw_flag(b, 0);
    tu_bw_flag(b, 0);
    tu_bw_flag(b, 1);
    tu_bw_u(b, 0, 16);
    tu_bw_u(b, 0, 16);
    tu_bw_u(b, 0, 12);
    tu_bw_u(b, 30, 8);

    tu_bw_ue(b, 0); /* sps id */
    tu_bw_ue(b, 1); /* chroma_format_idc 4:2:0 */
    tu_bw_ue(b, (uint32_t)width);
    tu_bw_ue(b, (uint32_t)height);
    if (crop_l || crop_r || crop_t || crop_b) {
        tu_bw_flag(b, 1);
        tu_bw_ue(b, (uint32_t)crop_l);
        tu_bw_ue(b, (uint32_t)crop_r);
        tu_bw_ue(b, (uint32_t)crop_t);
        tu_bw_ue(b, (uint32_t)crop_b);
    } else {
        tu_bw_flag(b, 0);
    }
    tu_bw_ue(b, 0); /* bit_depth_luma_minus8 */
    tu_bw_ue(b, 0); /* bit_depth_chroma_minus8 */
    tu_bw_ue(b, 4); /* log2_max_pic_order_cnt_lsb_minus4 -> 8 */
    tu_bw_flag(b, 1); /* sub_layer_ordering_info_present */
    tu_bw_ue(b, 3);  /* dpb_minus1 -> dpb_size 4 */
    tu_bw_ue(b, 1);  /* reorder 1 */
    tu_bw_ue(b, 0);  /* latency 0 */
    tu_bw_ue(b, 0);  /* log2_min_cb_minus3 */
    tu_bw_ue(b, 3);  /* diff max/min cb -> log2 ctb 6 */
    tu_bw_ue(b, 0);  /* log2_min_tb_minus2 */
    tu_bw_ue(b, 3);  /* diff max/min tb */
    tu_bw_ue(b, 0);  /* max_transform_hierarchy_depth_inter */
    tu_bw_ue(b, 0);  /* max_transform_hierarchy_depth_intra */
    tu_bw_flag(b, 0); /* scaling_list_enabled */
    tu_bw_flag(b, 0); /* amp_enabled */
    tu_bw_flag(b, 1); /* sample_adaptive_offset_enabled */
    tu_bw_flag(b, 0); /* pcm_enabled */
    tu_bw_ue(b, 3);   /* num_short_term_ref_pic_sets = 3 */

    /* RPS0: explicit neg 2 (-1, -2 both used), pos 1 (+1 used) */
    tu_bw_ue(b, 2);
    tu_bw_ue(b, 1);
    tu_bw_ue(b, 0); tu_bw_flag(b, 1);
    tu_bw_ue(b, 0); tu_bw_flag(b, 1);
    tu_bw_ue(b, 0); tu_bw_flag(b, 1);
    /* RPS1: explicit neg 1 (-1, unused), pos 0 */
    tu_bw_flag(b, 0); /* inter_ref_pic_set_prediction_flag */
    tu_bw_ue(b, 1);
    tu_bw_ue(b, 0);
    tu_bw_ue(b, 0); tu_bw_flag(b, 0);
    /* RPS2: inter predicted from RPS1, deltaRps = +1:
     * predicted result: neg 0, pos 1 (+1, used_by_curr_pic = 0) */
    tu_bw_flag(b, 1); /* inter_ref_pic_set_prediction_flag */
    tu_bw_flag(b, 0); /* delta_rps_sign = 0 */
    tu_bw_ue(b, 0);   /* abs_delta_rps_minus1 = 0 -> deltaRps +1 */
    tu_bw_flag(b, 1); /* j=0: used_by_curr_pic_flag[0] = 1 (implies use_delta) */
    tu_bw_flag(b, 0); /* j=1: used_by_curr_pic_flag[1] = 0 */
    tu_bw_flag(b, 1); /* j=1: use_delta_flag[1] = 1 */

    tu_bw_flag(b, 0); /* long_term_ref_pics_present_flag */
    tu_bw_flag(b, 1); /* sps_temporal_mvp_enabled_flag */
    tu_bw_flag(b, 0); /* strong_intra_smoothing_enabled_flag */
    tu_bw_flag(b, 0); /* vui_parameters_present_flag */
    tu_bw_trailing(b);
}

static void synth_pps_rbsp(tu_bw *b)
{
    tu_bw_ue(b, 0); /* pps id */
    tu_bw_ue(b, 0); /* sps id */
    tu_bw_flag(b, 1); /* dependent_slice_segments_enabled_flag */
    tu_bw_flag(b, 1); /* output_flag_present_flag */
    tu_bw_u(b, 2, 3); /* num_extra_slice_header_bits = 2 */
    tu_bw_flag(b, 0); /* sign_data_hiding */
    tu_bw_flag(b, 1); /* cabac_init_present */
    tu_bw_ue(b, 0);   /* num_ref_idx_l0_default_active_minus1 */
    tu_bw_ue(b, 0);   /* num_ref_idx_l1_default_active_minus1 */
    tu_bw_se(b, 0);   /* init_qp_minus26 */
    tu_bw_flag(b, 0); /* constrained_intra_pred */
    tu_bw_flag(b, 0); /* transform_skip_enabled */
    tu_bw_flag(b, 0); /* cu_qp_delta_enabled */
    tu_bw_se(b, 0);   /* pps_cb_qp_offset */
    tu_bw_se(b, 0);   /* pps_cr_qp_offset */
    tu_bw_flag(b, 1); /* pps_slice_chroma_qp_offsets_present */
    tu_bw_flag(b, 0); /* weighted_pred */
    tu_bw_flag(b, 0); /* weighted_bipred */
    tu_bw_flag(b, 0); /* transquant_bypass_enabled */
    tu_bw_flag(b, 1); /* tiles_enabled */
    tu_bw_flag(b, 0); /* entropy_coding_sync_enabled */
    tu_bw_ue(b, 1);   /* num_tile_columns_minus1 (2 columns) */
    tu_bw_ue(b, 0);   /* num_tile_rows_minus1 */
    tu_bw_flag(b, 1); /* uniform_spacing_flag */
    tu_bw_flag(b, 1); /* loop_filter_across_tiles_enabled_flag */
    tu_bw_flag(b, 1); /* pps_loop_filter_across_slices_enabled_flag */
    tu_bw_flag(b, 1); /* deblocking_filter_control_present_flag */
    tu_bw_flag(b, 1); /* deblocking_filter_override_enabled_flag */
    tu_bw_flag(b, 0); /* pps_deblocking_filter_disabled_flag */
    tu_bw_se(b, -2);  /* pps_beta_offset_div2 */
    tu_bw_se(b, 1);   /* pps_tc_offset_div2 */
    tu_bw_flag(b, 0); /* pps_scaling_list_data_present */
    tu_bw_flag(b, 0); /* lists_modification_present */
    tu_bw_ue(b, 0);   /* log2_parallel_merge_level_minus2 */
    tu_bw_flag(b, 0); /* slice_segment_header_extension_present */
    tu_bw_flag(b, 0); /* pps_extension_present */
    tu_bw_trailing(b);
}

typedef struct synth_slice_p {
    uint8_t nal_type;
    int first;
    int no_output; /* no_output_of_prior_pics_flag for IRAP NAL types 16..23 */
    int dependent;
    uint32_t addr_bits;
    uint32_t addr;
    uint32_t slice_type;
    int pic_output;
    uint32_t poc_lsb;
    int rps_mode; /* 1: sps flag + 2-bit idx, 2: explicit inline RPS */
    uint32_t rps_idx;
    uint32_t ex_neg, ex_pos;
    uint32_t ex_neg_m1[4], ex_neg_used[4], ex_pos_m1[4], ex_pos_used[4];
    int tmvp;
    int sao_l, sao_c;
    int override_flag;
    uint32_t l0_m1, l1_m1;
    int mvd_l1_zero;
    int cabac_init;
    int col_from_l0;
    uint32_t col_idx;
    uint32_t five_m1;
    int32_t qp_delta;
    int32_t cb, cr;
    int deblock_override;
    int deblock_disabled;
    int32_t beta, tc;
    int loop_filter;
    uint32_t nep;
    uint32_t off_len_m1;
    uint32_t offsets[4];
} synth_slice_p;

static void synth_build_slice(tu_bw *b, const synth_slice_p *p)
{
    int is_idr = (p->nal_type == 19 || p->nal_type == 20);
    int is_irap = (p->nal_type >= 16 && p->nal_type <= 23);
    uint32_t l0m1_act = 0, l1m1_act = 0;
    int col_l0 = p->col_from_l0;
    int dis_eff;
    uint32_t i;

    tu_bw_flag(b, p->first);
    if (is_irap)
        tu_bw_flag(b, p->no_output ? 1 : 0); /* no_output_of_prior_pics_flag */
    tu_bw_ue(b, 0);       /* pps id */
    if (!p->first) {
        tu_bw_flag(b, p->dependent);
        if (p->addr_bits)
            tu_bw_u(b, p->addr, (int)p->addr_bits);
    }
    if (!p->dependent) {
        tu_bw_flag(b, 1);
        tu_bw_flag(b, 0); /* 2 extra slice header bits */
        tu_bw_ue(b, p->slice_type);
        tu_bw_flag(b, p->pic_output);
        if (!is_idr) {
            tu_bw_u(b, p->poc_lsb & 0xFFu, 8);
            if (p->rps_mode == 2) {
                tu_bw_flag(b, 0); /* short_term_ref_pic_set_sps_flag */
                tu_bw_flag(b, 0); /* inter_ref_pic_set_prediction_flag (slice explicit RPS) */
                tu_bw_ue(b, p->ex_neg);
                tu_bw_ue(b, p->ex_pos);
                for (i = 0; i < p->ex_neg; i++) {
                    tu_bw_ue(b, p->ex_neg_m1[i]);
                    tu_bw_flag(b, p->ex_neg_used[i] ? 1 : 0);
                }
                for (i = 0; i < p->ex_pos; i++) {
                    tu_bw_ue(b, p->ex_pos_m1[i]);
                    tu_bw_flag(b, p->ex_pos_used[i] ? 1 : 0);
                }
            } else {
                tu_bw_flag(b, 1); /* short_term_ref_pic_set_sps_flag */
                tu_bw_u(b, p->rps_idx, 2); /* 3 SPS RPS -> 2 bits */
            }
            tu_bw_flag(b, p->tmvp);
        }
        tu_bw_flag(b, p->sao_l);
        tu_bw_flag(b, p->sao_c);
        if (p->slice_type != 2u) {
            tu_bw_flag(b, p->override_flag);
            if (p->override_flag) {
                tu_bw_ue(b, p->l0_m1);
                l0m1_act = p->l0_m1;
                if (p->slice_type == 0u) {
                    tu_bw_ue(b, p->l1_m1);
                    l1m1_act = p->l1_m1;
                }
            }
            if (p->slice_type == 0u)
                tu_bw_flag(b, p->mvd_l1_zero);
            tu_bw_flag(b, p->cabac_init);
            if (p->tmvp) {
                if (p->slice_type == 0u) {
                    tu_bw_flag(b, p->col_from_l0);
                } else {
                    col_l0 = 1;
                }
                if ((col_l0 && l0m1_act > 0u) || (!col_l0 && l1m1_act > 0u))
                    tu_bw_ue(b, p->col_idx);
            }
            tu_bw_ue(b, p->five_m1);
        }
        tu_bw_se(b, p->qp_delta);
        tu_bw_se(b, p->cb);
        tu_bw_se(b, p->cr);
        tu_bw_flag(b, p->deblock_override);
        if (p->deblock_override) {
            tu_bw_flag(b, p->deblock_disabled);
            if (!p->deblock_disabled) {
                tu_bw_se(b, p->beta);
                tu_bw_se(b, p->tc);
            }
        }
        dis_eff = p->deblock_override ? p->deblock_disabled : 0;
        if (p->sao_l || p->sao_c || !dis_eff)
            tu_bw_flag(b, p->loop_filter);
    }
    tu_bw_ue(b, p->nep);
    if (p->nep > 0u) {
        tu_bw_ue(b, p->off_len_m1);
        for (i = 0; i < p->nep; i++)
            tu_bw_u(b, p->offsets[i], (int)(p->off_len_m1 + 1u));
    }
    tu_bw_u(b, 1, 1); /* alignment_bit_equal_to_one */
    tu_bw_align_zero(b);
}

static void synth_add_slice_nal(tu_buf *out, int mode_lp, const synth_slice_p *sp)
{
    tu_bw b;
    uint8_t nal[512];
    size_t nn = 0;
    tu_bw_init(&b);
    synth_build_slice(&b, sp);
    tu_bw_nal(&b, sp->nal_type, 0, 1, nal, &nn);
    if (mode_lp == 0)
        tu_buf_add_nal_annexb(out, nal, (uint32_t)nn);
    else
        tu_buf_add_nal_lp(out, mode_lp, nal, (uint32_t)nn);
}

static void synth_add_aud(tu_buf *out, int mode_lp)
{
    tu_bw b;
    uint8_t nal[8];
    size_t nn = 0;
    tu_bw_init(&b);
    tu_bw_u(&b, 0, 3); /* pic_type */
    tu_bw_trailing(&b);
    tu_bw_nal(&b, 35, 0, 1, nal, &nn);
    if (mode_lp == 0)
        tu_buf_add_nal_annexb(out, nal, (uint32_t)nn);
    else
        tu_buf_add_nal_lp(out, mode_lp, nal, (uint32_t)nn);
}

static void build_synth_stream(tu_buf *out, int mode_lp)
{
    tu_bw b;
    uint8_t nal[512];
    size_t nn = 0;
    synth_slice_p sp;

    tu_buf_init(out);
    tu_bw_init(&b);
    synth_sps_rbsp(&b, 128, 64, 0, 0, 0, 0);
    tu_bw_nal(&b, 33, 0, 1, nal, &nn);
    if (mode_lp == 0)
        tu_buf_add_nal_annexb(out, nal, (uint32_t)nn);
    else
        tu_buf_add_nal_lp(out, mode_lp, nal, (uint32_t)nn);

    tu_bw_init(&b);
    synth_pps_rbsp(&b);
    tu_bw_nal(&b, 34, 0, 1, nal, &nn);
    if (mode_lp == 0)
        tu_buf_add_nal_annexb(out, nal, (uint32_t)nn);
    else
        tu_buf_add_nal_lp(out, mode_lp, nal, (uint32_t)nn);

    /* AU0: IDR, no AUD */
    memset(&sp, 0, sizeof(sp));
    sp.nal_type = 20;
    sp.first = 1;
    sp.slice_type = 2;
    sp.pic_output = 1;
    sp.sao_l = 1;
    sp.sao_c = 1;
    sp.qp_delta = 0;
    sp.cb = 0;
    sp.cr = 0;
    sp.deblock_override = 0;
    sp.deblock_disabled = 0;
    sp.loop_filter = 1;
    sp.nep = 1;
    sp.off_len_m1 = 2;
    sp.offsets[0] = 5;
    synth_add_slice_nal(out, mode_lp, &sp);

    /* AU1: AUD prefix, P slice poc 100 with output_flag=0, then dependent slice */
    synth_add_aud(out, mode_lp);
    memset(&sp, 0, sizeof(sp));
    sp.nal_type = 1;
    sp.first = 1;
    sp.slice_type = 1;
    sp.pic_output = 0;
    sp.poc_lsb = 100;
    sp.rps_mode = 1;
    sp.rps_idx = 0;
    sp.tmvp = 1;
    sp.sao_l = 1;
    sp.sao_c = 0;
    sp.override_flag = 0;
    sp.mvd_l1_zero = 0;
    sp.cabac_init = 1;
    sp.col_from_l0 = 1;
    sp.five_m1 = 3;
    sp.qp_delta = -3;
    sp.cb = 1;
    sp.cr = -1;
    sp.deblock_override = 1;
    sp.deblock_disabled = 0;
    sp.beta = -2;
    sp.tc = 1;
    sp.loop_filter = 0;
    sp.nep = 2;
    sp.off_len_m1 = 3;
    sp.offsets[0] = 1;
    sp.offsets[1] = 9;
    synth_add_slice_nal(out, mode_lp, &sp);

    memset(&sp, 0, sizeof(sp));
    sp.nal_type = 1;
    sp.first = 0;
    sp.dependent = 1;
    sp.addr_bits = 1; /* 128x64 with 64x64 CTB -> 2 CTBs */
    sp.addr = 1;
    sp.nep = 1;
    sp.off_len_m1 = 0;
    sp.offsets[0] = 1;
    synth_add_slice_nal(out, mode_lp, &sp);

    /* AU2: AUD, P slice poc_lsb 200 -> poc 200, SPS RPS idx 1 */
    synth_add_aud(out, mode_lp);
    memset(&sp, 0, sizeof(sp));
    sp.nal_type = 1;
    sp.first = 1;
    sp.slice_type = 1;
    sp.pic_output = 1;
    sp.poc_lsb = 200;
    sp.rps_mode = 1;
    sp.rps_idx = 1;
    sp.tmvp = 1;
    sp.sao_l = 1;
    sp.sao_c = 1;
    sp.five_m1 = 2;
    sp.qp_delta = 7;
    sp.cb = 0;
    sp.cr = 0;
    sp.deblock_override = 0;
    sp.deblock_disabled = 0;
    sp.loop_filter = 1;
    sp.nep = 0;
    synth_add_slice_nal(out, mode_lp, &sp);

    /* AU3: AUD, P slice poc_lsb 44 after 200 -> POC wrap to 300 */
    synth_add_aud(out, mode_lp);
    memset(&sp, 0, sizeof(sp));
    sp.nal_type = 1;
    sp.first = 1;
    sp.slice_type = 1;
    sp.pic_output = 1;
    sp.poc_lsb = 44;
    sp.rps_mode = 1;
    sp.rps_idx = 1;
    sp.tmvp = 1;
    sp.sao_l = 0;
    sp.sao_c = 0;
    sp.five_m1 = 1;
    sp.qp_delta = 0;
    sp.deblock_override = 0;
    sp.deblock_disabled = 0;
    sp.loop_filter = 1;
    sp.nep = 0;
    synth_add_slice_nal(out, mode_lp, &sp);

    /* AU4: AUD, B slice with explicit slice RPS (neg 1, pos 1), poc_lsb 2 -> 258 */
    synth_add_aud(out, mode_lp);
    memset(&sp, 0, sizeof(sp));
    sp.nal_type = 0;
    sp.first = 1;
    sp.slice_type = 0;
    sp.pic_output = 1;
    sp.poc_lsb = 2;
    sp.rps_mode = 2;
    sp.ex_neg = 1;
    sp.ex_pos = 1;
    sp.ex_neg_m1[0] = 0;
    sp.ex_neg_used[0] = 1;
    sp.ex_pos_m1[0] = 0;
    sp.ex_pos_used[0] = 1;
    sp.tmvp = 0;
    sp.sao_l = 0;
    sp.sao_c = 1;
    sp.override_flag = 1;
    sp.l0_m1 = 1;
    sp.l1_m1 = 0;
    sp.mvd_l1_zero = 1;
    sp.cabac_init = 0;
    sp.col_from_l0 = 0;
    sp.five_m1 = 1;
    sp.qp_delta = 5;
    sp.cb = 1;
    sp.cr = -1;
    sp.deblock_override = 1;
    sp.deblock_disabled = 1;
    sp.loop_filter = 0;
    sp.nep = 0;
    synth_add_slice_nal(out, mode_lp, &sp);
}

static void test_synthetic_rps_tiles_dependent_poc(void)
{
    tu_buf s4, s2, s1, sa;
    au_summary aus[8];
    chevc_stream_info si;
    chevc_sps_info sps;
    chevc_pps_info pps;
    chevc_rps rps;
    chevc_status err;
    chevc_parser *p = NULL;
    int n;
    size_t off = 0;
    int finished = 0;
    int idx = 0;
    const int32_t exp_poc[5] = {0, 100, 200, 300, 258};
    const uint8_t exp_st[5] = {2, 1, 1, 1, 0};
    const uint32_t exp_slices[5] = {1, 2, 1, 1, 1};
    const uint32_t exp_nals[5] = {3, 3, 2, 2, 2};

    build_synth_stream(&s4, 4);
    /* all NAL lengths must fit in 1 byte for the LP1 variant */
    {
        size_t at = 0;
        int ok = 1;
        while (at + 4u <= s4.len) {
            uint32_t l = ((uint32_t)s4.data[at] << 24) | ((uint32_t)s4.data[at + 1] << 16) |
                         ((uint32_t)s4.data[at + 2] << 8) | s4.data[at + 3];
            if (l == 0u || l > 250u)
                ok = 0;
            at += 4u + l;
        }
        CHECK(ok);
    }
    build_synth_stream(&s2, 2);
    build_synth_stream(&s1, 1);
    build_synth_stream(&sa, 0);

    memset(&si, 0, sizeof(si));
    si.struct_size = sizeof(si);
    n = collect_stream(s4.data, s4.len, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4, 0, NULL, &err, aus, 8,
                       &si, &sps, &pps, NULL);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 5);
    CHECK_EQ_U(si.limit_violations, 0);
    CHECK_EQ_U(sps.pic_width_in_luma_samples, 128);
    CHECK_EQ_U(sps.pic_height_in_luma_samples, 64);
    CHECK_EQ_U(sps.coded_width, 128);
    CHECK_EQ_U(sps.coded_height, 64);
    CHECK_EQ_U(sps.ctb_width, 2);
    CHECK_EQ_U(sps.ctb_height, 1);
    CHECK_EQ_U(sps.dpb_size, 4);
    CHECK_EQ_U(sps.sps_max_num_reorder_pics, 1);
    CHECK_EQ_U(sps.num_short_term_ref_pic_sets, 3);
    CHECK_EQ_U(sps.ptl.general_profile_idc, 1);
    CHECK_EQ_U(sps.ptl.general_level_idc, 30);
    CHECK_EQ_U(sps.ptl.general_profile_compatibility_flags, 0x60000000u);
    CHECK_EQ_U(sps.sps_temporal_mvp_enabled_flag, 1);
    CHECK_EQ_U(sps.long_term_ref_pics_present_flag, 0);
    CHECK_EQ_U(pps.dependent_slice_segments_enabled_flag, 1);
    CHECK_EQ_U(pps.output_flag_present_flag, 1);
    CHECK_EQ_U(pps.num_extra_slice_header_bits, 2);
    CHECK_EQ_U(pps.cabac_init_present_flag, 1);
    CHECK_EQ_U(pps.tiles_enabled_flag, 1);
    CHECK_EQ_U(pps.num_tile_columns_minus1, 1);
    CHECK_EQ_U(pps.num_tile_rows_minus1, 0);
    CHECK_EQ_U(pps.uniform_spacing_flag, 1);
    CHECK_EQ_U(pps.entropy_coding_sync_enabled_flag, 0);
    CHECK_EQ_U(pps.weighted_pred_flag, 0);
    CHECK_EQ_U(pps.weighted_bipred_flag, 0);
    CHECK_EQ_U(pps.deblocking_filter_control_present_flag, 1);
    CHECK_EQ_U(pps.loop_filter_across_slices_enabled_flag, 1);
    {
        int i;
        for (i = 0; i < 5; i++) {
            CHECK_EQ_I(aus[i].poc, exp_poc[i]);
            CHECK_EQ_U(aus[i].slice_type, exp_st[i]);
            CHECK_EQ_U(aus[i].slices, exp_slices[i]);
            CHECK_EQ_U(aus[i].nals, exp_nals[i]);
            CHECK_EQ_U(aus[i].has_aud, i == 0 ? 0u : 1u);
        }
        CHECK_EQ_U(aus[0].has_ps, 1);
        CHECK_EQ_U(aus[1].has_ps, 0); /* AUD prefix only */
        CHECK_EQ_U(aus[3].poc_lsb, 44);
    }

    /* LP2, LP1 and Annex B variants parse identically */
    n = collect_stream(s2.data, s2.len, CHEVC_NAL_FORMAT_LENGTH_PREFIX_2, 0, NULL, &err, aus, 8,
                       NULL, NULL, NULL, NULL);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 5);
    CHECK_EQ_I(aus[3].poc, 300);
    CHECK_EQ_I(aus[4].poc, 258);
    CHECK_EQ_U(aus[1].slices, 2);
    n = collect_stream(s1.data, s1.len, CHEVC_NAL_FORMAT_LENGTH_PREFIX_1, 0, NULL, &err, aus, 8,
                       NULL, NULL, NULL, NULL);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 5);
    CHECK_EQ_I(aus[3].poc, 300);
    CHECK_EQ_I(aus[4].poc, 258);
    n = collect_stream(sa.data, sa.len, CHEVC_NAL_FORMAT_ANNEX_B, 0, NULL, &err, aus, 8, NULL,
                       NULL, NULL, NULL);
    CHECK_ST(err, CHEVC_OK);
    CHECK_EQ_U(n, 5);
    CHECK_EQ_I(aus[4].poc, 258);
    CHECK_EQ_U(aus[1].slices, 2);

    /* Detailed SPS RPS derivation, slice headers and ext flags */
    CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
    CHECK_ST(chevc_parser_set_input_format(p, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4), CHEVC_OK);
    for (;;) {
        chevc_access_unit au;
        chevc_status st;
        size_t c = 0;
        if (!finished) {
            st = chevc_parser_feed(p, s4.data + off, s4.len - off, &c);
            off += c;
            CHECK_ST(st, CHEVC_OK);
            if (st != CHEVC_OK)
                break;
        }
        st = chevc_parser_next_au(p, &au);
        if (st == CHEVC_OK) {
            chevc_slice_header_ext ext;
            if (idx == 0) {
                CHECK_ST(chevc_parser_get_slice_ext(p, 0, &ext), CHEVC_OK);
                CHECK_EQ_U(ext.slice_sao_luma_flag, 1);
                CHECK_EQ_U(ext.slice_sao_chroma_flag, 1);
                CHECK_EQ_I(ext.slice_qp_delta, 0);
                CHECK_EQ_U(ext.slice_loop_filter_across_slices_enabled_flag, 1);
                CHECK_EQ_U(ext.num_entry_point_offsets, 1);
                CHECK_EQ_U(ext.deblocking_filter_override_flag, 0);
                CHECK_EQ_U(ext.slice_deblocking_filter_disabled_flag, 0);
                CHECK_EQ_U(ext.pic_output_flag, 1);
                CHECK_EQ_U(ext.five_minus_max_num_merge_cand, 0);
                CHECK_EQ_U(ext.slice_header_bytes > 0, 1);
            } else if (idx == 1) {
                CHECK_EQ_U(au.slice_count, 2);
                CHECK_EQ_U(au.slices[0].short_term_ref_pic_set_sps_flag, 1);
                CHECK_EQ_U(au.slices[0].short_term_ref_pic_set_idx, 0);
                CHECK_EQ_U(au.slices[0].explicit_slice_rps, 0);
                {
                    chevc_pps_info pp;
                    CHECK_ST(chevc_parser_get_pps(p, 0, &pp), CHEVC_OK);
                    CHECK_ST(chevc_parser_resolve_rps(p, pp.sps_id, &au.slices[0], &rps), CHEVC_OK);
                }
                CHECK_EQ_U(rps.num_negative_pics, 2);
                CHECK_EQ_U(rps.num_positive_pics, 1);
                CHECK_EQ_I(rps.negative[0].delta_poc, -1);
                CHECK_EQ_I(rps.negative[1].delta_poc, -2);
                CHECK_EQ_U(rps.negative[0].used_by_curr_pic, 1);
                CHECK_EQ_U(rps.negative[1].used_by_curr_pic, 1);
                CHECK_EQ_I(rps.positive[0].delta_poc, 1);
                CHECK_EQ_U(rps.positive[0].used_by_curr_pic, 1);
                CHECK_ST(chevc_parser_get_slice_ext(p, 0, &ext), CHEVC_OK);
                CHECK_EQ_U(ext.pic_output_flag, 0);
                CHECK_EQ_U(ext.slice_temporal_mvp_enabled_flag, 1);
                CHECK_EQ_U(ext.slice_sao_luma_flag, 1);
                CHECK_EQ_U(ext.slice_sao_chroma_flag, 0);
                CHECK_EQ_U(ext.num_ref_idx_active_override_flag, 0);
                CHECK_EQ_U(ext.num_ref_idx_l0_active_minus1, 0);
                CHECK_EQ_U(ext.num_ref_idx_l1_active_minus1, 0);
                CHECK_EQ_U(ext.cabac_init_flag, 1);
                CHECK_EQ_U(ext.collocated_from_l0_flag, 1);
                CHECK_EQ_U(ext.collocated_ref_idx, 0);
                CHECK_EQ_U(ext.five_minus_max_num_merge_cand, 3);
                CHECK_EQ_I(ext.slice_qp_delta, -3);
                CHECK_EQ_I(ext.slice_cb_qp_offset, 1);
                CHECK_EQ_I(ext.slice_cr_qp_offset, -1);
                CHECK_EQ_U(ext.deblocking_filter_override_flag, 1);
                CHECK_EQ_U(ext.slice_deblocking_filter_disabled_flag, 0);
                CHECK_EQ_I(ext.slice_beta_offset_div2, -2);
                CHECK_EQ_I(ext.slice_tc_offset_div2, 1);
                CHECK_EQ_U(ext.slice_loop_filter_across_slices_enabled_flag, 0);
                CHECK_EQ_U(ext.num_entry_point_offsets, 2);
                /* dependent slice segment */
                CHECK_EQ_U(au.slices[1].first_slice_segment_in_pic_flag, 0);
                CHECK_EQ_U(au.slices[1].dependent_slice_segment_flag, 1);
                CHECK_EQ_I(au.slices[1].slice_segment_address, 1);
                CHECK_EQ_U(au.slices[1].slice_type, 1); /* inherited from first slice */
                CHECK_EQ_I(au.slices[1].poc, 100);
                CHECK_ST(chevc_parser_get_slice_ext(p, 1, &ext), CHEVC_OK);
                CHECK_EQ_U(ext.num_entry_point_offsets, 1);
                CHECK_EQ_U(ext.slice_header_bytes > 0, 1);
            } else if (idx == 2) {
                chevc_pps_info pp;
                CHECK_ST(chevc_parser_get_pps(p, 0, &pp), CHEVC_OK);
                CHECK_ST(chevc_parser_resolve_rps(p, pp.sps_id, &au.slices[0], &rps), CHEVC_OK);
                CHECK_EQ_U(au.slices[0].short_term_ref_pic_set_idx, 1);
                CHECK_EQ_U(rps.num_negative_pics, 1);
                CHECK_EQ_U(rps.num_positive_pics, 0);
                CHECK_EQ_I(rps.negative[0].delta_poc, -1);
                CHECK_EQ_U(rps.negative[0].used_by_curr_pic, 0);
                CHECK_ST(chevc_parser_get_slice_ext(p, 0, &ext), CHEVC_OK);
                CHECK_EQ_U(ext.num_entry_point_offsets, 0);
            } else if (idx == 4) {
                chevc_pps_info pp;
                CHECK_ST(chevc_parser_get_pps(p, 0, &pp), CHEVC_OK);
                CHECK_EQ_U(au.slices[0].explicit_slice_rps, 1);
                CHECK_ST(chevc_parser_resolve_rps(p, pp.sps_id, &au.slices[0], &rps), CHEVC_OK);
                CHECK_EQ_U(rps.num_negative_pics, 1);
                CHECK_EQ_U(rps.num_positive_pics, 1);
                CHECK_EQ_I(rps.negative[0].delta_poc, -1);
                CHECK_EQ_U(rps.negative[0].used_by_curr_pic, 1);
                CHECK_EQ_I(rps.positive[0].delta_poc, 1);
                CHECK_EQ_U(rps.positive[0].used_by_curr_pic, 1);
                CHECK_ST(chevc_parser_get_slice_ext(p, 0, &ext), CHEVC_OK);
                CHECK_EQ_U(ext.slice_temporal_mvp_enabled_flag, 0);
                CHECK_EQ_U(ext.slice_sao_luma_flag, 0);
                CHECK_EQ_U(ext.slice_sao_chroma_flag, 1);
                CHECK_EQ_U(ext.num_ref_idx_active_override_flag, 1);
                CHECK_EQ_U(ext.num_ref_idx_l0_active_minus1, 1);
                CHECK_EQ_U(ext.num_ref_idx_l1_active_minus1, 0);
                CHECK_EQ_U(ext.mvd_l1_zero_flag, 1);
                CHECK_EQ_U(ext.five_minus_max_num_merge_cand, 1);
                CHECK_EQ_I(ext.slice_qp_delta, 5);
                CHECK_EQ_I(ext.slice_cb_qp_offset, 1);
                CHECK_EQ_I(ext.slice_cr_qp_offset, -1);
                CHECK_EQ_U(ext.deblocking_filter_override_flag, 1);
                CHECK_EQ_U(ext.slice_deblocking_filter_disabled_flag, 1);
                CHECK_EQ_I(ext.slice_beta_offset_div2, 0);
                CHECK_EQ_I(ext.slice_tc_offset_div2, 0);
                CHECK_EQ_U(ext.slice_loop_filter_across_slices_enabled_flag, 0);
            }
            idx++;
            continue;
        }
        if (!finished && off >= s4.len) {
            CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
            finished = 1;
            continue;
        }
        if (st == CHEVC_NEED_MORE_DATA) {
            if (finished)
                break;
            continue;
        }
        if (st == CHEVC_END_OF_STREAM)
            break;
        CHECK_ST(st, CHEVC_OK);
        break;
    }
    CHECK_EQ_U(idx, 5);

    /* SPS stored RPS list: idx 0 explicit, idx 1 explicit, idx 2 inter-predicted */
    CHECK_ST(chevc_parser_get_rps(p, 0, 0, &rps), CHEVC_OK);
    CHECK_EQ_U(rps.num_negative_pics, 2);
    CHECK_EQ_U(rps.num_positive_pics, 1);
    CHECK_EQ_U(rps.num_delta_pocs, 3);
    CHECK_EQ_U(rps.inter_ref_pic_set_prediction_flag, 0);
    CHECK_EQ_I(rps.negative[0].delta_poc, -1);
    CHECK_EQ_I(rps.negative[1].delta_poc, -2);
    CHECK_EQ_I(rps.positive[0].delta_poc, 1);
    CHECK_ST(chevc_parser_get_rps(p, 0, 1, &rps), CHEVC_OK);
    CHECK_EQ_U(rps.num_negative_pics, 1);
    CHECK_EQ_U(rps.num_positive_pics, 0);
    CHECK_EQ_I(rps.negative[0].delta_poc, -1);
    CHECK_EQ_U(rps.negative[0].used_by_curr_pic, 0);
    CHECK_ST(chevc_parser_get_rps(p, 0, 2, &rps), CHEVC_OK);
    CHECK_EQ_U(rps.inter_ref_pic_set_prediction_flag, 1);
    CHECK_EQ_U(rps.num_negative_pics, 0);
    CHECK_EQ_U(rps.num_positive_pics, 1);
    CHECK_EQ_U(rps.num_delta_pocs, 1);
    CHECK_EQ_I(rps.positive[0].delta_poc, 1);
    CHECK_EQ_U(rps.positive[0].used_by_curr_pic, 0);
    CHECK_ST(chevc_parser_get_rps(p, 0, 3, &rps), CHEVC_ERR_NOT_FOUND);
    chevc_parser_destroy(p);

    /* Conformance window cropped-deduction SPS (4:2:0 crop offsets 4,4,2,2) */
    {
        tu_bw b;
        uint8_t nal[512];
        size_t nn = 0;
        tu_buf only;
        chevc_parser *cp = NULL;
        chevc_sps_info csps;
        chevc_stream_info csi;
        size_t c = 0;

        tu_bw_init(&b);
        synth_sps_rbsp(&b, 128, 96, 4, 4, 2, 2);
        tu_bw_nal(&b, 33, 0, 1, nal, &nn);
        tu_buf_init(&only);
        tu_buf_add_nal_lp4(&only, nal, (uint32_t)nn);
        CHECK_ST(chevc_parser_create(NULL, &cp), CHEVC_OK);
        CHECK_ST(chevc_parser_set_input_format(cp, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4), CHEVC_OK);
        CHECK_ST(chevc_parser_feed(cp, only.data, only.len, &c), CHEVC_OK);
        CHECK_ST(chevc_parser_finish(cp), CHEVC_OK);
        CHECK_ST(chevc_parser_get_sps(cp, 0, &csps), CHEVC_OK);
        CHECK_EQ_U(csps.conformance_window_flag, 1);
        CHECK_EQ_U(csps.pic_width_in_luma_samples, 128);
        CHECK_EQ_U(csps.pic_height_in_luma_samples, 96);
        CHECK_EQ_U(csps.coded_width, 112); /* 128 - 2*(4+4) */
        CHECK_EQ_U(csps.coded_height, 88); /* 96 - 2*(2+2) */
        /* HOST-2: explicit crop offsets and chroma subsampling metadata. */
        CHECK_EQ_U(csps.conf_win_left_offset, 4);
        CHECK_EQ_U(csps.conf_win_right_offset, 4);
        CHECK_EQ_U(csps.conf_win_top_offset, 2);
        CHECK_EQ_U(csps.conf_win_bottom_offset, 2);
        CHECK_EQ_U(csps.sub_width_c, 2);
        CHECK_EQ_U(csps.sub_height_c, 2);
        CHECK_ST(chevc_parser_get_stream_info(cp, &csi), CHEVC_OK);
        CHECK_EQ_U(csi.sps_count, 1);
        CHECK_EQ_U(csi.nal_count, 1);
        chevc_parser_destroy(cp);
        tu_buf_free(&only);
    }

    tu_buf_free(&s4);
    tu_buf_free(&s2);
    tu_buf_free(&s1);
    tu_buf_free(&sa);
}


/* Synthetic legal NAL length wrapping across 1/2/4-byte length prefixes:
 * a 255-byte NAL fits the 1-byte format exactly; a 300-byte NAL exercises
 * multi-byte length encoding in the 2/4-byte formats.  The prefix SEI NAL is
 * attached to the AU prefix without payload parsing. */
static void test_synthetic_nal_length_wrapping(void)
{
    uint8_t sps_nal[512], pps_nal[512], idr_nal[512];
    size_t ns = 0, np = 0, ni = 0;
    tu_bw b;
    synth_slice_p sp;
    uint8_t sei255[255];
    uint8_t sei300[300];
    int ls;

    tu_bw_init(&b);
    synth_sps_rbsp(&b, 128, 64, 0, 0, 0, 0);
    tu_bw_nal(&b, 33, 0, 1, sps_nal, &ns);
    tu_bw_init(&b);
    synth_pps_rbsp(&b);
    tu_bw_nal(&b, 34, 0, 1, pps_nal, &np);
    memset(&sp, 0, sizeof(sp));
    sp.nal_type = 20;
    sp.first = 1;
    sp.slice_type = 2;
    sp.pic_output = 1;
    sp.sao_l = 1;
    sp.sao_c = 1;
    sp.loop_filter = 1;
    sp.nep = 0;
    tu_bw_init(&b);
    synth_build_slice(&b, &sp);
    tu_bw_nal(&b, 20, 0, 1, idr_nal, &ni);

    memset(sei255, 0x55, sizeof(sei255));
    sei255[0] = 0x4E; /* nal_unit_type 39 (PREFIX_SEI) << 1 */
    sei255[1] = 0x01;
    memset(sei300, 0x55, sizeof(sei300));
    sei300[0] = 0x4E;
    sei300[1] = 0x01;
    CHECK(ns > 2 && ns <= 255 && np > 2 && np <= 255 && ni > 2 && ni <= 255);

    for (ls = 1; ls <= 4; ls = (ls == 1) ? 2 : (ls == 2) ? 4 : 5) {
        tu_buf s;
        chevc_parser *p = NULL;
        chevc_nal_format fmt = (ls == 1) ? CHEVC_NAL_FORMAT_LENGTH_PREFIX_1
                              : (ls == 2) ? CHEVC_NAL_FORMAT_LENGTH_PREFIX_2
                                          : CHEVC_NAL_FORMAT_LENGTH_PREFIX_4;
        const uint8_t *sei = (ls == 1) ? sei255 : sei300;
        uint32_t sei_len = (ls == 1) ? 255u : 300u;
        size_t off = 0;
        int finished = 0;
        int count = 0;

        tu_buf_init(&s);
        tu_buf_add_nal_lp(&s, ls, sps_nal, (uint32_t)ns);
        tu_buf_add_nal_lp(&s, ls, pps_nal, (uint32_t)np);
        tu_buf_add_nal_lp(&s, ls, sei, sei_len);
        tu_buf_add_nal_lp(&s, ls, idr_nal, (uint32_t)ni);
        CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
        CHECK_ST(chevc_parser_set_input_format(p, fmt), CHEVC_OK);
        for (;;) {
            chevc_access_unit au;
            chevc_status ast;
            if (!finished) {
                size_t c = 0;
                chevc_status st = chevc_parser_feed(p, s.data + off, s.len - off, &c);
                off += c;
                CHECK_ST(st, CHEVC_OK);
                if (st != CHEVC_OK)
                    break;
            }
            ast = chevc_parser_next_au(p, &au);
            if (ast == CHEVC_OK) {
                CHECK_EQ_U(au.nal_count, 4);
                CHECK_EQ_U(au.has_sei, 1);
                CHECK_EQ_U(au.has_parameter_sets, 1);
                CHECK_EQ_U(au.nals[0].size, ns);
                CHECK_EQ_U(au.nals[1].size, np);
                CHECK_EQ_U(au.nals[2].size, sei_len);
                CHECK_EQ_U(au.nals[2].nal_unit_type, 39);
                CHECK_EQ_U(au.nals[3].size, ni);
                CHECK_EQ_U(au.byte_size, ns + np + sei_len + ni);
                CHECK_EQ_U(au.au_index, 0);
                count++;
                continue;
            }
            if (!finished && off >= s.len) {
                CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
                finished = 1;
                continue;
            }
            if (ast == CHEVC_NEED_MORE_DATA) {
                if (finished)
                    break;
                continue;
            }
            if (ast == CHEVC_END_OF_STREAM)
                break;
            CHECK_ST(ast, CHEVC_OK);
            break;
        }
        CHECK_EQ_U(count, 1);
        chevc_parser_destroy(p);
        tu_buf_free(&s);
    }
}

/* IRAP/non-IRAP VCL predicates (H.265 Table 7-1 / P1.1 Host bit predicates) and
 * POC wrap-around for log2_max_pic_order_cnt_lsb = 8. */
static void test_irap_flags_and_poc_wrap(void)
{
    uint8_t sps_nal[512], pps_nal[512];
    size_t ns = 0, np = 0;
    tu_bw b;
    synth_slice_p sp;

    tu_bw_init(&b);
    synth_sps_rbsp(&b, 128, 64, 0, 0, 0, 0);
    tu_bw_nal(&b, 33, 0, 1, sps_nal, &ns);
    tu_bw_init(&b);
    synth_pps_rbsp(&b);
    tu_bw_nal(&b, 34, 0, 1, pps_nal, &np);

    /* --- POC wrap-around: 100, 200, 44 -> 300, 150 -> 406, 20 -> 532 --- */
    {
        tu_buf s;
        chevc_parser *p = NULL;
        size_t off = 0;
        int finished = 0;
        int idx = 0;
        const uint32_t lsbs[5] = {100, 200, 44, 150, 20};
        const int32_t exp_poc[6] = {0, 100, 200, 300, 406, 532};
        int i;

        tu_buf_init(&s);
        tu_buf_add_nal_lp4(&s, sps_nal, (uint32_t)ns);
        tu_buf_add_nal_lp4(&s, pps_nal, (uint32_t)np);
        memset(&sp, 0, sizeof(sp));
        sp.nal_type = 20;
        sp.first = 1;
        sp.slice_type = 2;
        sp.pic_output = 1;
        sp.sao_l = 1;
        sp.sao_c = 1;
        sp.loop_filter = 1;
        synth_add_slice_nal(&s, 4, &sp);
        for (i = 0; i < 5; i++) {
            memset(&sp, 0, sizeof(sp));
            sp.nal_type = 1;
            sp.first = 1;
            sp.slice_type = 1;
            sp.pic_output = 1;
            sp.poc_lsb = lsbs[i];
            sp.rps_mode = 1;
            sp.rps_idx = 1;
            sp.tmvp = 1;
            sp.sao_l = 1;
            sp.sao_c = 1;
            sp.five_m1 = 1;
            sp.qp_delta = 0;
            sp.loop_filter = 1;
            sp.nep = 0;
            synth_add_slice_nal(&s, 4, &sp);
        }
        CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
        CHECK_ST(chevc_parser_set_input_format(p, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4), CHEVC_OK);
        for (;;) {
            chevc_access_unit au;
            chevc_status ast;
            if (!finished) {
                size_t c = 0;
                chevc_status st = chevc_parser_feed(p, s.data + off, s.len - off, &c);
                off += c;
                CHECK_ST(st, CHEVC_OK);
                if (st != CHEVC_OK)
                    break;
            }
            ast = chevc_parser_next_au(p, &au);
            if (ast == CHEVC_OK) {
                if (idx < 6)
                    CHECK_EQ_I(au.poc, exp_poc[idx]);
                CHECK_EQ_U(au.poc_lsb, idx == 0 ? 0u : lsbs[idx - 1]);
                if (idx >= 1) {
                    CHECK_EQ_U(au.slices[0].short_term_ref_pic_set_sps_flag, 1);
                    CHECK_EQ_U(au.slices[0].short_term_ref_pic_set_idx, 1);
                }
                idx++;
                continue;
            }
            if (!finished && off >= s.len) {
                CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
                finished = 1;
                continue;
            }
            if (ast == CHEVC_NEED_MORE_DATA) {
                if (finished)
                    break;
                continue;
            }
            if (ast == CHEVC_END_OF_STREAM)
                break;
            CHECK_ST(ast, CHEVC_OK);
            break;
        }
        CHECK_EQ_U(idx, 6);
        chevc_parser_destroy(p);
        tu_buf_free(&s);
    }

    /* --- VCL NAL-type predicates and no_output_of_prior_pics_flag --- */
    {
        struct flag_case {
            uint8_t type;
            uint32_t lsb;
            int no_out;
            int exp_poc;
            uint8_t slice_type;
        };
        const struct flag_case cases[12] = {
            {20, 0, 0, 0, 2}, /* IDR_N_LP */
            {19, 0, 0, 0, 2}, /* IDR_W_RADL */
            {21, 5, 1, 5, 2}, /* CRA_NUT */
            {16, 0, 1, 0, 2}, /* BLA_W_LP */
            {17, 1, 0, 1, 2}, /* BLA_W_RADL */
            {18, 2, 0, 2, 2}, /* BLA_N_LP */
            {6, 3, 0, 3, 1},  /* RADL_N */
            {7, 4, 0, 4, 1},  /* RADL_R */
            {8, 5, 0, 5, 1},  /* RASL_N */
            {9, 6, 0, 6, 1},  /* RASL_R */
            {0, 7, 0, 7, 1},  /* TRAIL_N */
            {1, 8, 0, 8, 1},  /* TRAIL_R */
        };
        tu_buf s;
        chevc_parser *p = NULL;
        size_t off = 0;
        int finished = 0;
        int idx = 0;
        int i;

        tu_buf_init(&s);
        tu_buf_add_nal_lp4(&s, sps_nal, (uint32_t)ns);
        tu_buf_add_nal_lp4(&s, pps_nal, (uint32_t)np);
        for (i = 0; i < 12; i++) {
            memset(&sp, 0, sizeof(sp));
            sp.nal_type = cases[i].type;
            sp.first = 1;
            sp.no_output = cases[i].no_out;
            sp.slice_type = cases[i].slice_type;
            sp.pic_output = 1;
            sp.poc_lsb = cases[i].lsb;
            sp.rps_mode = 1;
            sp.rps_idx = 1;
            sp.tmvp = 1;
            sp.sao_l = 1;
            sp.sao_c = 1;
            sp.loop_filter = 1;
            sp.nep = 0;
            synth_add_slice_nal(&s, 4, &sp);
        }
        CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
        CHECK_ST(chevc_parser_set_input_format(p, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4), CHEVC_OK);
        for (;;) {
            chevc_access_unit au;
            chevc_status ast;
            if (!finished) {
                size_t c = 0;
                chevc_status st = chevc_parser_feed(p, s.data + off, s.len - off, &c);
                off += c;
                CHECK_ST(st, CHEVC_OK);
                if (st != CHEVC_OK)
                    break;
            }
            ast = chevc_parser_next_au(p, &au);
            if (ast == CHEVC_OK && idx < 12) {
                const struct flag_case *fc = &cases[idx];
                const chevc_slice_info *sl = &au.slices[0];
                int exp_idr = (fc->type == 19 || fc->type == 20);
                int exp_irap = (fc->type >= 16 && fc->type <= 23);
                int exp_bla = (fc->type >= 16 && fc->type <= 18);
                int exp_cra = (fc->type == 21);
                int exp_rasl = (fc->type == 8 || fc->type == 9);
                int exp_radl = (fc->type == 6 || fc->type == 7);
                CHECK_EQ_U(sl->nal_unit_type, fc->type);
                CHECK_EQ_I(au.poc, fc->exp_poc);
                CHECK_EQ_U(au.is_idr, exp_idr);
                CHECK_EQ_U(au.is_irap, exp_irap);
                CHECK_EQ_U(sl->is_idr, exp_idr);
                CHECK_EQ_U(sl->is_irap, exp_irap);
                CHECK_EQ_U(sl->is_bla, exp_bla);
                CHECK_EQ_U(sl->is_cra, exp_cra);
                CHECK_EQ_U(sl->is_rasl, exp_rasl);
                CHECK_EQ_U(sl->is_radl, exp_radl);
                CHECK_EQ_U(sl->no_output_of_prior_pics_flag, fc->no_out);
                CHECK_EQ_U(au.no_output_of_prior_pics_flag, fc->no_out);
                CHECK_EQ_U(sl->slice_type, fc->slice_type);
                idx++;
                continue;
            }
            if (!finished && off >= s.len) {
                CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
                finished = 1;
                continue;
            }
            if (ast == CHEVC_NEED_MORE_DATA) {
                if (finished)
                    break;
                continue;
            }
            if (ast == CHEVC_END_OF_STREAM)
                break;
            CHECK_ST(ast, CHEVC_OK);
            break;
        }
        CHECK_EQ_U(idx, 12);
        chevc_parser_destroy(p);
        tu_buf_free(&s);
    }
}

/* hvcC record built independently from the 1080p30 sample's VPS/SPS/PPS/SEI
 * (4 arrays incl. non-PS SEI), imported and then used to parse the 4-byte
 * length-prefixed re-framing of the 1080p30 stream. */
static void test_hvcc_1080p_lenprefix(void)
{
    size_t hsize = 0;
    uint8_t *hvcc = tu_read_file(g_path_hvcc_vt30, &hsize);
    size_t dsize = 0;
    uint8_t *data = tu_read_file(g_path_vt30_len4, &dsize);
    chevc_hvcc_info info;
    chevc_sps_info sps;
    chevc_pps_info pps;
    chevc_rps rps;
    chevc_parser *p = NULL;
    size_t off = 0;
    int finished = 0;
    int idx = 0;
    int32_t last_poc = -1;

    CHECK(hvcc != NULL && data != NULL);
    if (hvcc == NULL || data == NULL)
        return;
    CHECK_ST(chevc_hvcc_parse(hvcc, hsize, &info), CHEVC_OK);
    CHECK_EQ_U(info.configuration_version, 1);
    CHECK_EQ_U(info.profile_space, 0);
    CHECK_EQ_U(info.tier_flag, 0);
    CHECK_EQ_U(info.profile_idc, 1);
    CHECK_EQ_U(info.profile_compatibility_flags, 0x60000000u);
    CHECK_EQ_U(info.constraint_indicator_flags[0], 0xB0);
    CHECK_EQ_U(info.constraint_indicator_flags[1], 0);
    CHECK_EQ_U(info.level_idc, 120);
    CHECK_EQ_U(info.chroma_format_idc, 1);
    CHECK_EQ_U(info.bit_depth_luma_minus8, 0);
    CHECK_EQ_U(info.bit_depth_chroma_minus8, 0);
    CHECK_EQ_U(info.length_size_minus_one, 3);
    CHECK_EQ_U(info.num_arrays, 4); /* VPS, SPS, PPS + PREFIX_SEI (ignored) */
    if (info.num_arrays == 4) {
        CHECK_EQ_U(info.arrays[0].nal_unit_type, 32);
        CHECK_EQ_U(info.arrays[1].nal_unit_type, 33);
        CHECK_EQ_U(info.arrays[2].nal_unit_type, 34);
        CHECK_EQ_U(info.arrays[3].nal_unit_type, 39);
        CHECK_EQ_U(info.arrays[3].num_nalus, 1);
    }

    CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
    CHECK_ST(chevc_parser_set_input_format(p, CHEVC_NAL_FORMAT_LENGTH_PREFIX_4), CHEVC_OK);
    CHECK_ST(chevc_parser_import_hvcc(p, hvcc, hsize, NULL), CHEVC_OK);
    CHECK_ST(chevc_parser_get_sps(p, 0, &sps), CHEVC_OK);
    CHECK_EQ_U(sps.ptl.general_profile_idc, 1);
    CHECK_EQ_U(sps.ptl.general_level_idc, 120);
    CHECK_EQ_U(sps.ptl.general_profile_compatibility_flags, 0x60000000u);
    CHECK_EQ_U(sps.ptl.general_constraint_bits[0], 0xB0);
    CHECK_EQ_U(sps.pic_width_in_luma_samples, 1920);
    CHECK_EQ_U(sps.pic_height_in_luma_samples, 1088);
    CHECK_EQ_U(sps.coded_width, 1920);
    CHECK_EQ_U(sps.coded_height, 1080);
    CHECK_EQ_U(sps.conformance_window_flag, 1);
    CHECK_EQ_U(sps.conf_win_left_offset, 0);
    CHECK_EQ_U(sps.conf_win_right_offset, 0);
    CHECK_EQ_U(sps.conf_win_top_offset, 0);
    CHECK_EQ_U(sps.conf_win_bottom_offset, 4); /* visible height = 1088 - 2*4 = 1080 */
    CHECK_EQ_U(sps.sub_width_c, 2);
    CHECK_EQ_U(sps.sub_height_c, 2);
    CHECK_EQ_U(sps.chroma_format_idc, 1);
    CHECK_EQ_U(sps.bit_depth_luma_minus8, 0);
    CHECK_EQ_U(sps.bit_depth_chroma_minus8, 0);
    CHECK_EQ_U(sps.log2_ctb_size, 5);
    CHECK_EQ_U(sps.ctb_width, 60);
    CHECK_EQ_U(sps.ctb_height, 34);
    CHECK_EQ_U(sps.log2_max_pic_order_cnt_lsb, 11);
    CHECK_EQ_U(sps.dpb_size, 5);
    CHECK_EQ_U(sps.sps_max_num_reorder_pics, 0);
    CHECK_EQ_U(sps.num_short_term_ref_pic_sets, 4);
    CHECK_EQ_U(sps.vui_parameters_present_flag, 0);
    CHECK_ST(chevc_parser_get_pps(p, 0, &pps), CHEVC_OK);
    CHECK_EQ_U(pps.entropy_coding_sync_enabled_flag, 1);
    CHECK_EQ_U(pps.tiles_enabled_flag, 0);
    CHECK_EQ_U(pps.deblocking_filter_control_present_flag, 1);
    CHECK_EQ_U(pps.loop_filter_across_slices_enabled_flag, 0);
    CHECK_EQ_U(pps.weighted_pred_flag, 0);
    CHECK_EQ_U(pps.weighted_bipred_flag, 0);
    {
        const int exp_neg[4] = {4, 1, 2, 3};
        uint32_t i;
        int j;
        for (i = 0; i < 4u; i++) {
            CHECK_ST(chevc_parser_get_rps(p, 0, i, &rps), CHEVC_OK);
            CHECK_EQ_U(rps.num_negative_pics, exp_neg[i]);
            CHECK_EQ_U(rps.num_positive_pics, 0);
            CHECK_EQ_U(rps.num_delta_pocs, exp_neg[i]);
            for (j = 0; j < exp_neg[i]; j++) {
                CHECK_EQ_I(rps.negative[j].delta_poc, -(j + 1));
                CHECK_EQ_U(rps.negative[j].used_by_curr_pic, 1);
            }
        }
        CHECK_ST(chevc_parser_get_rps(p, 0, 4, &rps), CHEVC_ERR_NOT_FOUND);
    }
    for (;;) {
        chevc_access_unit au;
        chevc_status ast;
        if (!finished) {
            size_t rem = dsize - off;
            if (rem > 997u)
                rem = 997u;
            if (rem > 0u) {
                size_t c = 0;
                chevc_status st = chevc_parser_feed(p, data + off, rem, &c);
                off += c;
                CHECK_ST(st, CHEVC_OK);
                if (st != CHEVC_OK)
                    break;
            }
        }
        ast = chevc_parser_next_au(p, &au);
        if (ast == CHEVC_OK) {
            const chevc_slice_info *sl = &au.slices[0];
            CHECK_EQ_I(au.poc, idx);
            CHECK_EQ_U(sl->slice_type, idx == 0 ? 2u : 1u);
            CHECK_EQ_U(sl->nal_unit_type, idx == 0 ? 20u : 1u);
            CHECK_EQ_U(au.is_idr, idx == 0 ? 1u : 0u);
            CHECK_EQ_U(au.is_irap, idx == 0 ? 1u : 0u);
            if (idx == 0) {
                CHECK_EQ_U(au.nal_count, 5); /* VPS, SPS, PPS, SEI, IDR */
                CHECK_EQ_U(au.has_parameter_sets, 1);
                CHECK_EQ_U(au.has_sei, 1);
            } else {
                CHECK_EQ_U(au.nal_count, 1);
                CHECK_EQ_U(sl->short_term_ref_pic_set_sps_flag, 1);
                if (idx == 1)
                    CHECK_EQ_U(sl->short_term_ref_pic_set_idx, 1);
                else if (idx == 2)
                    CHECK_EQ_U(sl->short_term_ref_pic_set_idx, 2);
                else if (idx == 3)
                    CHECK_EQ_U(sl->short_term_ref_pic_set_idx, 3);
                else
                    CHECK_EQ_U(sl->short_term_ref_pic_set_idx, 0);
            }
            if (idx == 4) {
                CHECK_ST(chevc_parser_resolve_rps(p, 0, sl, &rps), CHEVC_OK);
                CHECK_EQ_U(rps.num_negative_pics, 4);
                CHECK_EQ_U(rps.num_positive_pics, 0);
                CHECK_EQ_U(rps.num_delta_pocs, 4);
                CHECK_EQ_I(rps.negative[0].delta_poc, -1);
                CHECK_EQ_I(rps.negative[3].delta_poc, -4);
            }
            last_poc = au.poc;
            idx++;
            continue;
        }
        if (!finished && off >= dsize) {
            CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
            finished = 1;
            continue;
        }
        if (ast == CHEVC_NEED_MORE_DATA) {
            if (finished)
                break;
            continue;
        }
        if (ast == CHEVC_END_OF_STREAM)
            break;
        CHECK_ST(ast, CHEVC_OK);
        break;
    }
    CHECK_EQ_U(idx, 30);
    CHECK_EQ_I(last_poc, 29);
    {
        chevc_stream_info si;
        CHECK_ST(chevc_parser_get_stream_info(p, &si), CHEVC_OK);
        CHECK_EQ_U(si.nal_count, 34);
        CHECK_EQ_U(si.au_count, 30);
        CHECK_EQ_U(si.vps_count, 1);
        CHECK_EQ_U(si.sps_count, 1);
        CHECK_EQ_U(si.pps_count, 1);
        CHECK_EQ_U(si.limit_violations, 0);
        CHECK_EQ_U(si.limits_all_pass, 1);
    }
    chevc_parser_destroy(p);
    free(hvcc);
    free(data);
}

/*
 * HOST-3 regression: concatenated normal streams (main 128x96 8-bit +
 * main10 160x120 10-bit) share sps_id/pps_id 0 with no EOS/finish/recover in
 * between.  The parser must keep an immutable SPS/PPS/RPS snapshot per AU:
 * when main AU #6 is returned, SPS slot 0 has already been overwritten by the
 * main10 prefix, yet the AU snapshot must still report 128x96/8-bit.
 */
static void test_au_snapshot_continuous_sps(void)
{
    size_t s_main = 0, s_m10 = 0;
    uint8_t *main_data = tu_read_file(g_path_main, &s_main);
    uint8_t *m10_data = tu_read_file(g_path_main10, &s_m10);
    uint8_t *cat = NULL;
    size_t cat_size = 0;
    chevc_parser *p = NULL;
    chevc_sps_info sps;
    chevc_pps_info pps;
    chevc_rps rps;
    chevc_status st;
    size_t off = 0;
    int finished = 0;
    int idx = 0;

    CHECK(main_data != NULL && m10_data != NULL);
    if (main_data == NULL || m10_data == NULL) {
        free(main_data);
        free(m10_data);
        return;
    }
    cat_size = s_main + s_m10;
    cat = (uint8_t *)malloc(cat_size);
    CHECK(cat != NULL);
    if (cat == NULL) {
        free(main_data);
        free(m10_data);
        return;
    }
    memcpy(cat, main_data, s_main);
    memcpy(cat + s_main, m10_data, s_m10);
    free(main_data);
    free(m10_data);

    CHECK_ST(chevc_parser_create(NULL, &p), CHEVC_OK);
    CHECK_ST(chevc_parser_get_au_params(p, &sps, NULL, NULL), CHEVC_ERR_NOT_FOUND);
    for (;;) {
        chevc_access_unit au;
        chevc_status ast;
        size_t c = 0;

        if (!finished) {
            st = chevc_parser_feed(p, cat + off, cat_size - off, &c);
            off += c;
            CHECK_ST(st, CHEVC_OK);
            if (st != CHEVC_OK)
                break;
        }
        ast = chevc_parser_next_au(p, &au);
        if (ast == CHEVC_OK) {
            memset(&sps, 0, sizeof(sps));
            memset(&pps, 0, sizeof(pps));
            memset(&rps, 0, sizeof(rps));
            CHECK_ST(chevc_parser_get_au_params(p, &sps, &pps, &rps), CHEVC_OK);
            CHECK_EQ_U(sps.struct_size, sizeof(sps));
            CHECK_EQ_U(pps.struct_size, sizeof(pps));
            CHECK_EQ_U(pps.pps_id, 0);
            if (idx < 6) {
                CHECK_EQ_U(sps.sps_id, 0);
                CHECK_EQ_U(sps.pic_width_in_luma_samples, 128);
                CHECK_EQ_U(sps.pic_height_in_luma_samples, 96);
                CHECK_EQ_U(sps.coded_width, 128);
                CHECK_EQ_U(sps.coded_height, 96);
                CHECK_EQ_U(sps.bit_depth_luma_minus8, 0);
                CHECK_EQ_U(sps.bit_depth_chroma_minus8, 0);
                if (idx == 0) {
                    CHECK_EQ_U(rps.num_negative_pics, 0);
                    CHECK_EQ_U(rps.num_positive_pics, 0);
                } else if (idx == 5) {
                    CHECK_EQ_U(rps.num_negative_pics, 2);
                    CHECK_EQ_U(rps.num_positive_pics, 2);
                }
            } else {
                CHECK_EQ_U(sps.sps_id, 0);
                CHECK_EQ_U(sps.pic_width_in_luma_samples, 160);
                CHECK_EQ_U(sps.pic_height_in_luma_samples, 120);
                CHECK_EQ_U(sps.coded_width, 160);
                CHECK_EQ_U(sps.coded_height, 120);
                CHECK_EQ_U(sps.bit_depth_luma_minus8, 2);
                CHECK_EQ_U(sps.bit_depth_chroma_minus8, 2);
            }
            if (idx == 5) {
                /* Latest slot already holds main10 SPS (160x120/10-bit). */
                chevc_sps_info latest;
                memset(&latest, 0, sizeof(latest));
                CHECK_ST(chevc_parser_get_sps(p, 0, &latest), CHEVC_OK);
                CHECK_EQ_U(latest.pic_width_in_luma_samples, 160);
                CHECK_EQ_U(latest.pic_height_in_luma_samples, 120);
                CHECK_EQ_U(latest.bit_depth_luma_minus8, 2);
            }
            idx++;
            continue;
        }
        if (ast == CHEVC_NEED_MORE_DATA) {
            if (!finished && off >= cat_size) {
                CHECK_ST(chevc_parser_finish(p), CHEVC_OK);
                finished = 1;
                continue;
            }
            continue;
        }
        if (ast == CHEVC_END_OF_STREAM)
            break;
        CHECK_ST(ast, CHEVC_OK);
        break;
    }
    CHECK_EQ_U(idx, 12);
    chevc_parser_destroy(p);
    free(cat);
}

void register_core_tests(void)
{
    register_test("bits_rbsp_names", test_bits_rbsp_names);
    register_test("hvcc_parse_import", test_hvcc_import);
    register_test("samples_fields", test_samples_fields);
    register_test("slice_headers_main_main10", test_slice_headers);
    register_test("framing_robustness", test_framing_robustness);
    register_test("negative_rejections", test_negative_rejections);
    register_test("synthetic_rps_tiles_dependent_poc", test_synthetic_rps_tiles_dependent_poc);
    register_test("synthetic_nal_length_wrapping", test_synthetic_nal_length_wrapping);
    register_test("irap_flags_and_poc_wrap", test_irap_flags_and_poc_wrap);
    register_test("hvcc_1080p_lenprefix", test_hvcc_1080p_lenprefix);
    register_test("au_snapshot_continuous_sps", test_au_snapshot_continuous_sps);
}
