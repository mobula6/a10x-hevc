/* SPDX-License-Identifier: MIT */
/*
 * chevc_bits.c -- small shared primitives: name tables, defaults, trace
 * evidence mapping, BitReader, RBSP unescape, NAL header parsing.
 */
#include <stdlib.h>
#include <string.h>

#include "chevc_internal.h"

/* ------------------------------------------------------------------------- */
/* Name tables                                                               */
/* ------------------------------------------------------------------------- */

const char *chevc_status_name(chevc_status status)
{
    switch (status) {
    case CHEVC_OK: return "OK";
    case CHEVC_NEED_MORE_DATA: return "NEED_MORE_DATA";
    case CHEVC_AGAIN: return "AGAIN";
    case CHEVC_END_OF_STREAM: return "END_OF_STREAM";
    case CHEVC_ERR_INVALID_ARGUMENT: return "ERR_INVALID_ARGUMENT";
    case CHEVC_ERR_INVALID_BITSTREAM: return "ERR_INVALID_BITSTREAM";
    case CHEVC_ERR_UNSUPPORTED: return "ERR_UNSUPPORTED";
    case CHEVC_ERR_NOT_IMPLEMENTED: return "ERR_NOT_IMPLEMENTED";
    case CHEVC_ERR_BUFFER_TOO_SMALL: return "ERR_BUFFER_TOO_SMALL";
    case CHEVC_ERR_LIMIT_EXCEEDED: return "ERR_LIMIT_EXCEEDED";
    case CHEVC_ERR_BACKEND_UNAVAILABLE: return "ERR_BACKEND_UNAVAILABLE";
    case CHEVC_ERR_BACKEND_FAILURE: return "ERR_BACKEND_FAILURE";
    case CHEVC_ERR_HW_UNAVAILABLE: return "ERR_HW_UNAVAILABLE";
    case CHEVC_ERR_FIRMWARE: return "ERR_FIRMWARE";
    case CHEVC_ERR_STATE: return "ERR_STATE";
    case CHEVC_ERR_TIMEOUT: return "ERR_TIMEOUT";
    case CHEVC_ERR_CANCELLED: return "ERR_CANCELLED";
    case CHEVC_ERR_QUEUE_FULL: return "ERR_QUEUE_FULL";
    case CHEVC_ERR_NO_MEMORY: return "ERR_NO_MEMORY";
    case CHEVC_ERR_PROTOCOL: return "ERR_PROTOCOL";
    case CHEVC_ERR_ORIGIN_VIOLATION: return "ERR_ORIGIN_VIOLATION";
    case CHEVC_ERR_NOT_FOUND: return "ERR_NOT_FOUND";
    default: return "UNKNOWN_STATUS";
    }
}

const char *chevc_frame_origin_name(chevc_frame_origin origin)
{
    switch (origin) {
    case CHEVC_FRAME_ORIGIN_UNKNOWN: return "UNKNOWN";
    case CHEVC_FRAME_ORIGIN_MOCK: return "MOCK";
    case CHEVC_FRAME_ORIGIN_SOFTWARE_REFERENCE: return "SOFTWARE_REFERENCE";
    case CHEVC_FRAME_ORIGIN_D5500_HARDWARE: return "D5500_HARDWARE";
    default: return "UNKNOWN";
    }
}

const char *chevc_evidence_name(chevc_evidence evidence)
{
    switch (evidence) {
    case CHEVC_EVIDENCE_UNKNOWN: return "UNKNOWN";
    case CHEVC_EVIDENCE_VERIFIED: return "VERIFIED";
    case CHEVC_EVIDENCE_EXTERNAL: return "EXTERNAL";
    case CHEVC_EVIDENCE_INFERRED: return "INFERRED";
    case CHEVC_EVIDENCE_HYPOTHESIS: return "HYPOTHESIS";
    case CHEVC_EVIDENCE_UNCONFIRMED: return "UNCONFIRMED";
    case CHEVC_EVIDENCE_BLOCKED: return "BLOCKED";
    case CHEVC_EVIDENCE_NOT_RUN: return "NOT_RUN";
    default: return "UNKNOWN";
    }
}

const char *chevc_nal_type_name(uint8_t nal_unit_type)
{
    switch (nal_unit_type) {
    case 0: return "TRAIL_N";
    case 1: return "TRAIL_R";
    case 2: return "TSA_N";
    case 3: return "TSA_R";
    case 4: return "STSA_N";
    case 5: return "STSA_R";
    case 6: return "RADL_N";
    case 7: return "RADL_R";
    case 8: return "RASL_N";
    case 9: return "RASL_R";
    case 16: return "BLA_W_LP";
    case 17: return "BLA_W_RADL";
    case 18: return "BLA_N_LP";
    case 19: return "IDR_W_RADL";
    case 20: return "IDR_N_LP";
    case 21: return "CRA_NUT";
    case 32: return "VPS";
    case 33: return "SPS";
    case 34: return "PPS";
    case 35: return "AUD";
    case 36: return "EOS";
    case 37: return "EOB";
    case 38: return "FD";
    case 39: return "PREFIX_SEI";
    case 40: return "SUFFIX_SEI";
    default: return "UNKNOWN";
    }
}

/*
 * Evidence grade of D5500/DEVA trace command codes.  Mirrors
 * docs/hevc-host.md section 8 and the comments in cinehevc.h.
 */
chevc_evidence chevc_trace_cmd_evidence(uint32_t cmd_code)
{
    switch (cmd_code) {
    case CHEVC_TRACE_CMD_HOST_FEED:
    case CHEVC_TRACE_CMD_HOST_AU_EMIT:
    case CHEVC_TRACE_CMD_HOST_ENQUEUE:
    case CHEVC_TRACE_CMD_HOST_DISPATCH:
    case CHEVC_TRACE_CMD_HOST_COMPLETION:
    case CHEVC_TRACE_CMD_HOST_FRAME_OUT:
    case CHEVC_TRACE_CMD_HOST_FRAME_RELEASE:
    case CHEVC_TRACE_CMD_HOST_CANCEL:
    case CHEVC_TRACE_CMD_HOST_TIMEOUT:
    case CHEVC_TRACE_CMD_HOST_RESET:
    case CHEVC_TRACE_CMD_HOST_RECOVER:
    case CHEVC_TRACE_CMD_HOST_ERROR:
        return CHEVC_EVIDENCE_VERIFIED;
    case CHEVC_TRACE_CMD_FW_INIT_MSG:
    case CHEVC_TRACE_CMD_FW_READY_POLL:
    case CHEVC_TRACE_CMD_FIFO_PUSH:
    case CHEVC_TRACE_CMD_CONTAINER_HDR:
    case CHEVC_TRACE_CMD_SLICE_SUBCMD:
    case CHEVC_TRACE_CMD_DECODE_MSG:
    case CHEVC_TRACE_CMD_FW_COMPLETION:
    case CHEVC_TRACE_CMD_FW_CONTIGUITY:
    case CHEVC_TRACE_CMD_FW_PANIC:
    case CHEVC_TRACE_CMD_FW_ERROR_ID:
    case CHEVC_TRACE_CMD_FW_UNKNOWN_ID:
        return CHEVC_EVIDENCE_VERIFIED;
    case CHEVC_TRACE_CMD_REG_WRITE:
    case CHEVC_TRACE_CMD_DPB_MARK:
        return CHEVC_EVIDENCE_INFERRED;
    case CHEVC_TRACE_CMD_FW_CMD_EXEC:
    case CHEVC_TRACE_CMD_CMD_PAYLOAD_FIELD:
        return CHEVC_EVIDENCE_UNCONFIRMED;
    default:
        return CHEVC_EVIDENCE_UNKNOWN;
    }
}

chevc_limits chevc_limits_default(void)
{
    chevc_limits l;
    memset(&l, 0, sizeof(l));
    l.struct_size = (uint32_t)sizeof(l);
    l.max_vps_slots = CHEVC_MAX_VPS_SLOTS;
    l.max_sps_slots = CHEVC_MAX_SPS_SLOTS;
    l.max_pps_slots = CHEVC_MAX_PPS_SLOTS;
    l.max_st_rps_per_sps = CHEVC_MAX_ST_RPS;
    l.max_rps_pics = CHEVC_MAX_RPS_PICS;
    l.max_dpb_pictures = CHEVC_MAX_DPB_PICTURES;
    l.max_surfaces = CHEVC_MAX_SURFACES;
    l.max_slices_per_picture = CHEVC_MAX_SLICES_PER_PICTURE;
    l.max_nal_size = 0;         /* unlimited */
    l.max_picture_width = 0;    /* unlimited */
    l.max_picture_height = 0;   /* unlimited */
    l.max_bit_depth = 10;
    return l;
}

/* ------------------------------------------------------------------------- */
/* BitReader                                                                 */
/* ------------------------------------------------------------------------- */

void chevc_br_init(chevc_bitreader *br, const uint8_t *data, size_t size)
{
    br->data = data;
    br->size_bytes = size;
    br->bitpos = 0;
    if (data == NULL)
        br->nbits = 0;
    else if (size > (SIZE_MAX >> 3))
        br->nbits = SIZE_MAX;
    else
        br->nbits = size * 8u;
}

size_t chevc_br_bits_left(const chevc_bitreader *br)
{
    if (br == NULL || br->bitpos > br->nbits)
        return 0;
    return br->nbits - br->bitpos;
}

size_t chevc_br_bytes_consumed(const chevc_bitreader *br)
{
    return (br->bitpos + 7u) / 8u;
}

int chevc_br_u(chevc_bitreader *br, uint32_t n, uint32_t *out)
{
    uint32_t v = 0;
    uint32_t i;

    if (br == NULL || out == NULL || n > 32u)
        return -1;
    if (n == 0) {
        *out = 0;
        return 0;
    }
    if (br->data == NULL || br->bitpos > br->nbits || (size_t)n > br->nbits - br->bitpos)
        return -1;
    for (i = 0; i < n; i++) {
        size_t bp = br->bitpos;
        uint8_t byte = br->data[bp >> 3];
        uint32_t bit = (uint32_t)((byte >> (7u - (bp & 7u))) & 1u);
        v = (v << 1) | bit;
        br->bitpos = bp + 1u;
    }
    *out = v;
    return 0;
}

int chevc_br_flag(chevc_bitreader *br, uint32_t *out)
{
    return chevc_br_u(br, 1, out);
}

int chevc_br_skip(chevc_bitreader *br, uint32_t n)
{
    if (br == NULL || br->bitpos > br->nbits || (size_t)n > br->nbits - br->bitpos)
        return -1;
    br->bitpos += n;
    return 0;
}

int chevc_br_ue(chevc_bitreader *br, uint32_t *out)
{
    uint32_t zeros = 0;
    uint32_t bit = 0;
    uint64_t suffix = 0;
    uint64_t val;
    uint32_t i;

    if (br == NULL || out == NULL)
        return -1;
    for (;;) {
        if (chevc_br_u(br, 1, &bit) != 0)
            return -1;
        if (bit == 1)
            break;
        zeros++;
        if (zeros > 31u)
            return -1;
    }
    if (zeros == 0) {
        *out = 0;
        return 0;
    }
    for (i = 0; i < zeros; i++) {
        if (chevc_br_u(br, 1, &bit) != 0)
            return -1;
        suffix = (suffix << 1) | (uint64_t)bit;
    }
    val = (((uint64_t)1 << zeros) - 1u) + suffix;
    if (val > UINT32_MAX)
        return -1;
    *out = (uint32_t)val;
    return 0;
}

int chevc_br_se(chevc_bitreader *br, int32_t *out)
{
    uint32_t v = 0;
    int64_t s;

    if (br == NULL || out == NULL)
        return -1;
    if (chevc_br_ue(br, &v) != 0)
        return -1;
    if ((v & 1u) != 0)
        s = (int64_t)(v / 2u) + 1;
    else
        s = -(int64_t)(v / 2u);
    if (s < INT32_MIN || s > INT32_MAX)
        return -1;
    *out = (int32_t)s;
    return 0;
}

uint32_t chevc_ceil_log2(uint32_t v)
{
    uint32_t x;
    uint32_t r = 0;

    if (v <= 1u)
        return 0;
    x = v - 1u;
    while (x != 0) {
        r++;
        x >>= 1;
    }
    return r;
}

/* ------------------------------------------------------------------------- */
/* RBSP unescape and NAL header                                              */
/* ------------------------------------------------------------------------- */

chevc_status chevc_rbsp_unescape(const uint8_t *src, size_t src_size,
                                 uint8_t *dst, size_t dst_capacity, size_t *out_size)
{
    size_t i;
    size_t o = 0;
    uint32_t zeros = 0;

    if (out_size == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_size = 0;
    if (src == NULL && src_size != 0)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (dst_capacity < src_size)
        return CHEVC_ERR_BUFFER_TOO_SMALL;
    if (dst == NULL && src_size != 0)
        return CHEVC_ERR_INVALID_ARGUMENT;

    for (i = 0; i < src_size; i++) {
        uint8_t b = src[i];
        if (zeros >= 2u && b == 0x03u) {
            zeros = 0;
            continue; /* skip emulation_prevention_three_byte */
        }
        dst[o++] = b;
        zeros = (b == 0u) ? zeros + 1u : 0u;
    }
    *out_size = o;
    return CHEVC_OK;
}

chevc_status chevc_rbsp_unescape_alloc(const uint8_t *src, size_t src_size,
                                       uint8_t **out_buf, size_t *out_size)
{
    uint8_t *buf;
    size_t cap;
    size_t produced = 0;
    chevc_status st;

    if (out_buf == NULL || out_size == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_buf = NULL;
    *out_size = 0;
    if (src == NULL && src_size != 0)
        return CHEVC_ERR_INVALID_ARGUMENT;
    cap = (src_size == 0) ? 1u : src_size;
    buf = (uint8_t *)malloc(cap);
    if (buf == NULL)
        return CHEVC_ERR_NO_MEMORY;
    st = chevc_rbsp_unescape(src, src_size, buf, cap, &produced);
    if (st != CHEVC_OK) {
        free(buf);
        return st;
    }
    *out_buf = buf;
    *out_size = produced;
    return CHEVC_OK;
}

chevc_status chevc_nal_parse_header(const uint8_t *nal, size_t size, chevc_nal_header *out_header)
{
    uint8_t b0;
    uint8_t b1;
    chevc_nal_header h;

    if (nal == NULL || out_header == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (size < 2u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    b0 = nal[0];
    b1 = nal[1];
    h.forbidden_zero_bit = (uint8_t)((b0 >> 7) & 0x01u);
    h.nal_unit_type = (uint8_t)((b0 >> 1) & 0x3Fu);
    h.nuh_layer_id = (uint8_t)(((b0 & 0x01u) << 5) | ((b1 >> 3) & 0x1Fu));
    h.nuh_temporal_id_plus1 = (uint8_t)(b1 & 0x07u);
    if (h.forbidden_zero_bit != 0u || h.nuh_temporal_id_plus1 == 0u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    *out_header = h;
    return CHEVC_OK;
}
