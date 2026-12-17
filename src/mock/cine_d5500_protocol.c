/* SPDX-License-Identifier: MIT */
/*
 * cine_d5500_protocol.c -- clean-room implementation of the P1.3-confirmed
 *                          D5500/DEVA Host<->MTX command message wire model.
 *
 * Offline simulation / trace model ONLY.  No firmware, no hardware, no device
 * access, no copied GPL code and no firmware bytes.  See
 * include/cined5500/cine_d5500_protocol.h for the provenance rules and
 * docs/protocol-model.md for the field-by-field mapping.
 */

#include "../../include/cined5500/cine_d5500_protocol.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Provenance names                                                          */
/* ------------------------------------------------------------------------- */

const char *cined5500_provenance_name(uint8_t provenance)
{
    switch (provenance) {
    case CINED5500_PROV_VERIFIED:    return "P1.3-VERIFIED";
    case CINED5500_PROV_INFERRED:    return "P1.3-INFERRED";
    case CINED5500_PROV_EXTERNAL:    return "EXTERNAL-PUBLIC";
    case CINED5500_PROV_UNCONFIRMED: return "UNCONFIRMED";
    case CINED5500_PROV_UNKNOWN:
    default:                         return "UNKNOWN";
    }
}

const char *cined5500_provenance_label(uint8_t provenance)
{
    switch (provenance) {
    case CINED5500_PROV_VERIFIED:    return "P1.3 证据确认";
    case CINED5500_PROV_INFERRED:    return "推断";
    case CINED5500_PROV_EXTERNAL:    return "外部公开参考";
    case CINED5500_PROV_UNCONFIRMED: return "未确认";
    case CINED5500_PROV_UNKNOWN:
    default:                         return "未知";
    }
}

/* ------------------------------------------------------------------------- */
/* Field specs (subcmd+NN / payload+MM / msg+KK)                             */
/* ------------------------------------------------------------------------- */

static const cined5500_field_spec k_field_specs[CINED5500_FIELD_COUNT] = {
    {
        "f10", 0x10u, 0x04u, 0x04, 2u,
        CINED5500_PROV_VERIFIED, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, 0u,
        "u16 -> w1[15:0] flag16: kind3 = f10 (no OR); kind4 = f10 | (last?0x4004:0); "
        "other = f10 | (last?0x4004:0x2000); masked to 0xFFFF",
        "firmware meaning of f10 and of the flag16 bits is UNCONFIRMED"
    },
    {
        "f14", 0x14u, 0x08u, 0x10, 4u,
        CINED5500_PROV_VERIFIED, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, 0u,
        "u32 -> w4 flag32: kind3 = (f14 & ~0x6000) | 0x4000; kind4/other = raw f14",
        "firmware meaning of f14 and of the w4 flag bits is UNCONFIRMED"
    },
    {
        "f18", 0x18u, 0x0Cu, 0x06, 2u,
        CINED5500_PROV_VERIFIED, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, 0u,
        "u16 in w1[31:16] = (f18 >> shift) & 0xFFFF; shift 2 for 0x87/0x81, shift 3 for 0x88",
        "firmware meaning/unit of f18 and the high-bit truncation semantics are UNCONFIRMED"
    },
    {
        "f1c", 0x1Cu, 0x10u, 0x08, 4u,
        CINED5500_PROV_VERIFIED, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, 0u,
        "u32 -> w2 raw (f1c)",
        "firmware meaning of f1c is UNCONFIRMED; 'trans id' is a model label only"
    },
    {
        "f30", 0x30u, 0x24u, 0x14, 4u,
        CINED5500_PROV_VERIFIED, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, 0u,
        "u32 -> w5 raw (f30); transmitted in BOTH 6- and 7-word forms",
        "firmware meaning of f30 is UNCONFIRMED"
    },
    {
        "f34", 0x34u, 0x28u, 0x18, 4u,
        CINED5500_PROV_VERIFIED, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, 0u,
        "u32 -> w6 raw (f34) ONLY in the 7-word form ([core+0x25] != 0); omitted in the "
        "6-word form (wire covers msg+0x00..0x17 only)",
        "firmware meaning of f34 is UNCONFIRMED; the runtime value of [core+0x25] is UNCONFIRMED"
    },
    {
        "type", 0x58u, 0x4Cu, -1, 0u,
        CINED5500_PROV_VERIFIED, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, 0u,
        "kind selector (not transmitted as a field): 3 -> msg type 0x87, 4 -> 0x88, other -> 0x81",
        "local role/meaning of each kind and message type is UNCONFIRMED (not proven); "
        "Orchard names 0x81=DECODE/0x87=DEBLOCK/0x88=RENDER_TARGET are EXTERNAL-PUBLIC only"
    },
    {
        "f80", 0x80u, 0x74u, -1, 0u,
        CINED5500_PROV_VERIFIED, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, 0u,
        "read only in the 0x81 branch; f80==1 +0xf store at 0x6793b28 is overwritten by "
        "0x6793b2c caller_byte -> NO wire effect",
        "firmware meaning of f80 is UNCONFIRMED"
    }
};

const cined5500_field_spec *cined5500_field_spec_get(cined5500_field_id id)
{
    if ((uint32_t)id >= CINED5500_FIELD_COUNT) {
        return NULL;
    }
    return &k_field_specs[(uint32_t)id];
}

uint32_t cined5500_field_spec_count(void)
{
    return CINED5500_FIELD_COUNT;
}

/* ------------------------------------------------------------------------- */
/* Word specs (w0..w6)                                                       */
/* ------------------------------------------------------------------------- */

static const cined5500_word_spec k_word_specs[CINED5500_CMD_MAX_WORDS] = {
    {
        0u, 0x00u, 1u, 1u, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, {0u, 0u},
        "w0",
        "byte0=nwords (6|7); byte1=msg_type (0x81|0x87|0x88); u16 @+0x02 = id16 = "
        "(((fence & 0xFFF) << 4) | ((2*i) & 0xE)) + channel (mod 2^16)",
        "numeric type selection is VERIFIED; the semantic role of types/kinds is UNCONFIRMED"
    },
    {
        1u, 0x04u, 1u, 1u, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, {0u, 0u},
        "w1",
        "u16 @+0x04 = flag16 (kind-dependent OR of f10); u16 @+0x06 = (f18 >> shift) & 0xFFFF "
        "(shift 2 for 0x87/0x81, 3 for 0x88)",
        "meaning of flag16 bits and of f18 is UNCONFIRMED"
    },
    {
        2u, 0x08u, 1u, 1u, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, {0u, 0u},
        "w2",
        "f1c raw u32",
        "firmware meaning of f1c is UNCONFIRMED; 'trans id' is a model label only"
    },
    {
        3u, 0x0Cu, 1u, 1u, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, {0u, 0u},
        "w3",
        "((x0 >> 8) & 0xFFFFFF00) | (caller_byte & 0xFF); x0 = opaque helper 0x67d0b70 return",
        "helper 0x67d0b70 body is outside the P1.1 dump; semantics of x0 and caller_byte are UNCONFIRMED"
    },
    {
        4u, 0x10u, 1u, 1u, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, {0u, 0u},
        "w4",
        "kind3: (f14 & ~0x6000) | 0x4000; kind4/other: raw f14",
        "firmware meaning of f14 and of the w4 flag bits is UNCONFIRMED"
    },
    {
        5u, 0x14u, 1u, 1u, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, {0u, 0u},
        "w5",
        "f30 raw u32; transmitted in BOTH 6- and 7-word forms",
        "firmware meaning of f30 is UNCONFIRMED"
    },
    {
        6u, 0x18u, 0u, 1u, CINED5500_PROV_VERIFIED, CINED5500_PROV_UNCONFIRMED, {0u, 0u},
        "w6",
        "f34 raw u32; present ONLY when [core+0x25] != 0 (7-word form)",
        "firmware meaning of f34 and the runtime value of [core+0x25] are UNCONFIRMED"
    }
};

const cined5500_word_spec *cined5500_word_spec_get(uint32_t word_index)
{
    if (word_index >= CINED5500_CMD_MAX_WORDS) {
        return NULL;
    }
    return &k_word_specs[word_index];
}

uint32_t cined5500_word_spec_count(void)
{
    return CINED5500_CMD_MAX_WORDS;
}

/* ------------------------------------------------------------------------- */
/* Init helpers                                                              */
/* ------------------------------------------------------------------------- */

void cined5500_subcmd_fields_init(cined5500_subcmd_fields *fields)
{
    if (fields == NULL) {
        return;
    }
    memset(fields, 0, sizeof(*fields));
    fields->struct_size = (uint32_t)sizeof(*fields);
}

void cined5500_cmd_encode_params_init(cined5500_cmd_encode_params *params)
{
    if (params == NULL) {
        return;
    }
    memset(params, 0, sizeof(*params));
    params->struct_size = (uint32_t)sizeof(*params);
    params->word_form = (uint8_t)CINED5500_WORDS_6;
}

/* ------------------------------------------------------------------------- */
/* Kind/type helpers                                                         */
/* ------------------------------------------------------------------------- */

uint32_t cined5500_cmd_msg_type_for_kind(uint32_t kind_selector)
{
    if (kind_selector == CINED5500_KIND_SELECTOR_3) {
        return CINED5500_MSG_TYPE_87;
    }
    if (kind_selector == CINED5500_KIND_SELECTOR_4) {
        return CINED5500_MSG_TYPE_88;
    }
    return CINED5500_MSG_TYPE_81;
}

uint32_t cined5500_cmd_shift_for_type(uint32_t msg_type)
{
    if (msg_type == CINED5500_MSG_TYPE_88) {
        return 3u;
    }
    if (msg_type == CINED5500_MSG_TYPE_87 || msg_type == CINED5500_MSG_TYPE_81) {
        return 2u;
    }
    return 0u;
}

size_t cined5500_cmd_wire_size(uint32_t nwords)
{
    if (nwords == CINED5500_WORDS_6) {
        return 24u;
    }
    if (nwords == CINED5500_WORDS_7) {
        return 28u;
    }
    return 0u;
}

/* ------------------------------------------------------------------------- */
/* Command message encoding                                                  */
/* ------------------------------------------------------------------------- */

chevc_status cined5500_cmd_encode(const cined5500_subcmd_fields *subcmd,
                                  const cined5500_cmd_encode_params *params,
                                  cined5500_cmd_message *out_msg)
{
    uint32_t nwords;
    uint32_t msg_type;
    uint32_t shift;
    uint32_t f10;
    uint32_t f14;
    uint32_t f18;
    uint32_t flag16_full;
    uint32_t flag32;
    uint32_t id_hi;
    uint32_t id16;
    uint32_t ctx_word;
    uint32_t word0;
    uint32_t word1;
    uint32_t w1_hi16;
    uint32_t write_back_applied = 0u;

    if (subcmd == NULL || params == NULL || out_msg == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (subcmd->struct_size != (uint32_t)sizeof(*subcmd)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (params->struct_size != (uint32_t)sizeof(*params)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (params->reserved != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (params->word_form != (uint8_t)CINED5500_WORDS_6 &&
        params->word_form != (uint8_t)CINED5500_WORDS_7) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (params->is_last > 1u || params->apply_write_back > 1u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }

    nwords = (uint32_t)params->word_form;
    f10 = subcmd->f10;
    f14 = subcmd->f14;
    f18 = subcmd->f18;

    msg_type = cined5500_cmd_msg_type_for_kind(subcmd->kind_selector);
    shift = cined5500_cmd_shift_for_type(msg_type);

    if (msg_type == CINED5500_MSG_TYPE_88) {
        flag16_full = f10 | ((params->is_last != 0u) ? 0x4004u : 0u);
        flag32 = f14;
    } else if (msg_type == CINED5500_MSG_TYPE_87) {
        flag16_full = f10;
        flag32 = (f14 & CINED5500_KIND3_W4_MASK) | CINED5500_KIND3_W4_OR;
    } else {
        flag16_full = f10 | ((params->is_last != 0u) ? 0x4004u : 0x2000u);
        flag32 = f14;
    }

    if (msg_type == CINED5500_MSG_TYPE_81 && params->apply_write_back != 0u) {
        write_back_applied = 1u;
    }

    id_hi = ((params->fence_id & 0xFFFu) << 4) | ((params->subcmd_index * 2u) & 0xEu);
    id16 = (id_hi + params->channel) & 0xFFFFu;
    ctx_word = (uint32_t)((params->ctx_value >> 8) & UINT64_C(0xFFFFFF00)) |
               (uint32_t)(params->caller_byte & 0xFFu);
    w1_hi16 = (f18 >> shift) & 0xFFFFu;

    word0 = (id16 << 16) | ((msg_type & 0xFFu) << 8) | (nwords & 0xFFu);
    word1 = (w1_hi16 << 16) | (flag16_full & 0xFFFFu);

    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->struct_size = (uint32_t)sizeof(*out_msg);
    out_msg->nwords = nwords;
    out_msg->msg_type = msg_type;
    out_msg->flags = ((params->is_last != 0u) ? CINED5500_CMD_FLAG_IS_LAST : 0u) |
                     (write_back_applied ? CINED5500_CMD_FLAG_WRITE_BACK_APPLIED : 0u) |
                     ((nwords == CINED5500_WORDS_7) ? CINED5500_CMD_FLAG_HAS_F34_WORD : 0u);
    out_msg->id16 = (uint16_t)id16;
    out_msg->flag16 = (uint16_t)(flag16_full & 0xFFFFu);
    out_msg->w1_hi16 = (uint16_t)w1_hi16;
    out_msg->words[0] = word0;
    out_msg->words[1] = word1;
    out_msg->words[2] = subcmd->f1c;
    out_msg->words[3] = ctx_word;
    out_msg->words[4] = flag32;
    out_msg->words[5] = subcmd->f30;
    out_msg->words[6] = (nwords == CINED5500_WORDS_7) ? subcmd->f34 : 0u;
    out_msg->f10_before = f10;
    out_msg->f10_after_write_back = write_back_applied ? flag16_full : f10;
    out_msg->ctx_word = ctx_word;
    out_msg->flag32 = flag32;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Serialization                                                             */
/* ------------------------------------------------------------------------- */

chevc_status cined5500_cmd_serialize_le(const cined5500_cmd_message *msg,
                                        uint8_t *out_buf, size_t out_capacity, size_t *out_size)
{
    size_t need;
    uint32_t i;
    uint32_t w;

    if (msg == NULL || out_buf == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (msg->struct_size != (uint32_t)sizeof(*msg)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    need = cined5500_cmd_wire_size(msg->nwords);
    if (need == 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (msg->nwords == CINED5500_WORDS_6 &&
        (msg->words[0] & 0xFu) != CINED5500_WORDS_6) {
        return CHEVC_ERR_PROTOCOL;
    }
    if (msg->nwords == CINED5500_WORDS_7 &&
        (msg->words[0] & 0xFu) != CINED5500_WORDS_7) {
        return CHEVC_ERR_PROTOCOL;
    }
    if (out_capacity < need) {
        return CHEVC_ERR_BUFFER_TOO_SMALL;
    }
    for (i = 0u; i < msg->nwords; i++) {
        w = msg->words[i];
        out_buf[i * 4u + 0u] = (uint8_t)(w & 0xFFu);
        out_buf[i * 4u + 1u] = (uint8_t)((w >> 8) & 0xFFu);
        out_buf[i * 4u + 2u] = (uint8_t)((w >> 16) & 0xFFu);
        out_buf[i * 4u + 3u] = (uint8_t)((w >> 24) & 0xFFu);
    }
    if (out_size != NULL) {
        *out_size = need;
    }
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Formatting                                                                */
/* ------------------------------------------------------------------------- */

static size_t put_hex_word(char *dst, uint32_t value)
{
    static const char digits[] = "0123456789abcdef";
    dst[0] = '0';
    dst[1] = 'x';
    dst[2] = digits[(value >> 28) & 0xFu];
    dst[3] = digits[(value >> 24) & 0xFu];
    dst[4] = digits[(value >> 20) & 0xFu];
    dst[5] = digits[(value >> 16) & 0xFu];
    dst[6] = digits[(value >> 12) & 0xFu];
    dst[7] = digits[(value >> 8) & 0xFu];
    dst[8] = digits[(value >> 4) & 0xFu];
    dst[9] = digits[value & 0xFu];
    return 10u;
}

chevc_status cined5500_cmd_format_hex(const cined5500_cmd_message *msg,
                                      char *out_buf, size_t out_capacity, size_t *out_len)
{
    size_t need;
    size_t pos = 0u;
    uint32_t i;

    if (msg == NULL || out_buf == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (msg->struct_size != (uint32_t)sizeof(*msg)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (cined5500_cmd_wire_size(msg->nwords) == 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    /* 10 hex chars per word + single spaces + NUL. */
    need = (size_t)msg->nwords * 11u;
    if (out_capacity < need) {
        return CHEVC_ERR_BUFFER_TOO_SMALL;
    }
    for (i = 0u; i < msg->nwords; i++) {
        if (i != 0u) {
            out_buf[pos++] = ' ';
        }
        pos += put_hex_word(out_buf + pos, msg->words[i]);
    }
    out_buf[pos] = '\0';
    if (out_len != NULL) {
        *out_len = pos;
    }
    return CHEVC_OK;
}

typedef struct text_builder {
    char *buf;
    size_t cap;
    size_t len;
    int truncated;
} text_builder;

static void tb_append(text_builder *tb, const char *s)
{
    size_t n;
    if (tb->truncated) {
        return;
    }
    n = strlen(s);
    if (tb->len + n + 1u > tb->cap) {
        tb->truncated = 1;
        return;
    }
    memcpy(tb->buf + tb->len, s, n);
    tb->len += n;
    tb->buf[tb->len] = '\0';
}

static void tb_append_word(text_builder *tb, const char *label, uint32_t value)
{
    /* "label0xdeadbeef" is built from bounded pieces; avoid printf formats. */
    char hex[11];
    (void)put_hex_word(hex, value);
    hex[10] = '\0';
    tb_append(tb, label);
    tb_append(tb, hex);
}

chevc_status cined5500_cmd_format_text(const cined5500_cmd_message *msg,
                                       char *out_buf, size_t out_capacity, size_t *out_len)
{
    text_builder tb;
    uint32_t i;
    const char *kind_note;
    const char *form_note;

    if (msg == NULL || out_buf == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (msg->struct_size != (uint32_t)sizeof(*msg)) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (cined5500_cmd_wire_size(msg->nwords) == 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    tb.buf = out_buf;
    tb.cap = out_capacity;
    tb.len = 0u;
    tb.truncated = 0;
    if (out_capacity == 0u) {
        return CHEVC_ERR_BUFFER_TOO_SMALL;
    }
    out_buf[0] = '\0';

    kind_note = (msg->msg_type == CINED5500_MSG_TYPE_87) ? "kind selector 3" :
                (msg->msg_type == CINED5500_MSG_TYPE_88) ? "kind selector 4" :
                (msg->msg_type == CINED5500_MSG_TYPE_81) ? "kind selector other than 3/4" :
                "invalid type";
    form_note = (msg->nwords == CINED5500_WORDS_7) ?
                "7-word form ([core+0x25]!=0 branch; runtime value UNCONFIRMED; w6=f34)" :
                "6-word form ([core+0x25]==0 branch; runtime value UNCONFIRMED; f34 NOT sent)";

    tb_append(&tb, "[SIMULATED WIRE MODEL -- NOT firmware execution, NOT hardware output] D5500 Host->MTX command message\n");
    tb_append(&tb, "  type=");
    tb_append_word(&tb, "", msg->msg_type);
    tb_append(&tb, " (");
    tb_append(&tb, kind_note);
    tb_append(&tb, "; semantic role UNCONFIRMED) nwords=");
    tb_append_word(&tb, "", msg->nwords);
    tb_append(&tb, " (");
    tb_append(&tb, form_note);
    tb_append(&tb, ")\n  ");
    tb_append_word(&tb, "id16=", (uint32_t)msg->id16);
    tb_append(&tb, " (id16 arithmetic layout: ");
    tb_append(&tb, cined5500_provenance_name(CINED5500_PROV_VERIFIED));
    tb_append(&tb, "; pipe/channel meaning: ");
    tb_append(&tb, cined5500_provenance_name(CINED5500_PROV_UNCONFIRMED));
    tb_append(&tb, ")\n  ");
    tb_append_word(&tb, "flag16=", (uint32_t)msg->flag16);
    tb_append(&tb, " ");
    tb_append_word(&tb, "w1_hi16=", (uint32_t)msg->w1_hi16);
    tb_append(&tb, " ");
    tb_append_word(&tb, "flag32=", msg->flag32);
    tb_append(&tb, " ");
    tb_append_word(&tb, "ctx_word=", msg->ctx_word);
    tb_append(&tb, " last=");
    tb_append(&tb, (msg->flags & CINED5500_CMD_FLAG_IS_LAST) ? "1" : "0");
    tb_append(&tb, " write_back=");
    tb_append(&tb, (msg->flags & CINED5500_CMD_FLAG_WRITE_BACK_APPLIED) ? "1" : "0");
    tb_append(&tb, " ");
    tb_append_word(&tb, "f10_before=", msg->f10_before);
    tb_append(&tb, " ");
    tb_append_word(&tb, "f10_after_write_back=", msg->f10_after_write_back);
    tb_append(&tb, "\n");

    for (i = 0u; i < msg->nwords; i++) {
        const cined5500_word_spec *ws = cined5500_word_spec_get(i);
        char offbuf[32];
        (void)snprintf(offbuf, sizeof(offbuf), "  w%u msg+0x%02x = ",
                       (unsigned)i, (unsigned)(i * 4u));
        tb_append(&tb, offbuf);
        tb_append_word(&tb, "", msg->words[i]);
        tb_append(&tb, " [layout: ");
        tb_append(&tb, ws != NULL ? cined5500_provenance_name(ws->layout_provenance) : "UNKNOWN");
        tb_append(&tb, "] [firmware semantics: ");
        tb_append(&tb, ws != NULL ? cined5500_provenance_name(ws->semantics_provenance) : "UNKNOWN");
        tb_append(&tb, "] ");
        tb_append(&tb, ws != NULL ? ws->layout_formula : "");
        tb_append(&tb, "\n");
    }
    if (msg->nwords == CINED5500_WORDS_6) {
        tb_append(&tb, "  w6 msg+0x18 = omitted in 6-word form (f34 not loaded/transmitted) [layout: P1.3-VERIFIED branch]\n");
    }
    tb_append(&tb, "  note: f10/f14/f18/f1c/f30/f34/f80 firmware meaning = ");
    tb_append(&tb, cined5500_provenance_label(CINED5500_PROV_UNCONFIRMED));
    tb_append(&tb, " (UNCONFIRMED); confirmed bytes do not prove firmware acceptance or hardware decode.\n");

    if (tb.truncated) {
        out_buf[0] = '\0';
        return CHEVC_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len != NULL) {
        *out_len = tb.len;
    }
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Init message                                                              */
/* ------------------------------------------------------------------------- */

chevc_status cined5500_init_message_encode(uint32_t fw_addr_word, uint32_t mmu_size_or_reg,
                                           uint32_t core_70, cined5500_init_message *out_msg)
{
    if (out_msg == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->struct_size = (uint32_t)sizeof(*out_msg);
    out_msg->nwords = CINED5500_INIT_WORDS;
    out_msg->words[0] = CINED5500_INIT_WORD0;
    out_msg->words[1] = fw_addr_word;
    out_msg->words[2] = ((mmu_size_or_reg >> 12) & 0xFFFFu) | ((core_70 & 0xFFu) << 16);
    out_msg->words[3] = CINED5500_INIT_DEFAULT_WORD3;
    out_msg->words[4] = CINED5500_INIT_DEFAULT_WORD4;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Firmware descriptor (40 bytes, "<QQIIQII")                                */
/* ------------------------------------------------------------------------- */

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p)
{
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

chevc_status cined5500_fw_descriptor_parse_le(const uint8_t *data, size_t size,
                                              cined5500_fw_descriptor *out_desc)
{
    if (data == NULL || out_desc == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (size != CINED5500_FW_DESCRIPTOR_BYTES) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    memset(out_desc, 0, sizeof(*out_desc));
    out_desc->struct_size = (uint32_t)sizeof(*out_desc);
    out_desc->version_ptr = read_le64(data + 0x00);
    out_desc->date_ptr = read_le64(data + 0x08);
    out_desc->min_mtx_mem = read_le32(data + 0x10);
    out_desc->fw_size = read_le32(data + 0x14);
    out_desc->fw_ptr = read_le64(data + 0x18);
    out_desc->flags = read_le32(data + 0x20);
    out_desc->fw_id = read_le32(data + 0x24);
    out_desc->consumed_flags_ok =
        (((out_desc->flags & CINED5500_FW_DESCRIPTOR_FLAG_REQ) == CINED5500_FW_DESCRIPTOR_FLAG_REQ) &&
         ((out_desc->flags & 0x80000001u) == 0u)) ? 1u : 0u;
    return CHEVC_OK;
}

/* ------------------------------------------------------------------------- */
/* Firmware->Host message classification                                     */
/* ------------------------------------------------------------------------- */

const char *cined5500_fw_msg_class_name(uint32_t msg_class)
{
    switch (msg_class) {
    case CINED5500_FW_CLASS_TOO_SHORT:          return "too_short";
    case CINED5500_FW_CLASS_COMPLETION:         return "completion";
    case CINED5500_FW_CLASS_CONTIGUITY_WARNING: return "contiguity_warning";
    case CINED5500_FW_CLASS_PANIC:              return "panic";
    case CINED5500_FW_CLASS_RECOGNIZED_ERROR:   return "recognized_error";
    case CINED5500_FW_CLASS_UNKNOWN:
    default:                                    return "unknown";
    }
}

chevc_status cined5500_fw_msg_classify(const uint32_t *words, size_t nwords,
                                       cined5500_fw_msg_classification *out_cls)
{
    uint32_t msg_id;
    uint32_t flags;
    uint32_t word3;

    if (out_cls == NULL) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    if (words == NULL && nwords != 0u) {
        return CHEVC_ERR_INVALID_ARGUMENT;
    }
    memset(out_cls, 0, sizeof(*out_cls));
    out_cls->struct_size = (uint32_t)sizeof(*out_cls);
    out_cls->completion_detail = CINED5500_COMPLETION_DETAIL_NOT_APPLICABLE;
    out_cls->evidence = CINED5500_PROV_VERIFIED;

    if (nwords < 3u) {
        out_cls->msg_class = CINED5500_FW_CLASS_TOO_SHORT;
        out_cls->msg_id = 0xFFFFFFFFu;
        out_cls->result_code = CINED5500_FW_RESULT_UNKNOWN;
        return CHEVC_OK;
    }
    msg_id = (words[0] >> 8) & 0xFFu;
    if (msg_id >= CINED5500_FW_ERROR_RANGE_LO && msg_id <= CINED5500_FW_ERROR_RANGE_HI) {
        uint32_t bit = UINT32_C(1) << (msg_id - CINED5500_FW_ERROR_RANGE_LO);
        out_cls->msg_id = msg_id;
        if ((bit & CINED5500_FW_ERROR_MASK) != 0u) {
            out_cls->msg_class = CINED5500_FW_CLASS_RECOGNIZED_ERROR;
            out_cls->result_code = CINED5500_FW_RESULT_COMPLETED;
        } else if (msg_id == 0xC6u) {
            out_cls->msg_class = CINED5500_FW_CLASS_CONTIGUITY_WARNING;
            out_cls->result_code = CINED5500_FW_RESULT_UNKNOWN;
        } else if (msg_id == 0xC7u) {
            out_cls->msg_class = CINED5500_FW_CLASS_PANIC;
            out_cls->result_code = CINED5500_FW_RESULT_PANIC;
        } else {
            out_cls->msg_class = CINED5500_FW_CLASS_UNKNOWN;
            out_cls->result_code = CINED5500_FW_RESULT_UNKNOWN;
        }
        return CHEVC_OK;
    }
    if (msg_id == 0xC0u) {
        flags = words[2];
        word3 = (nwords > 3u) ? words[3] : 0u;
        out_cls->msg_class = CINED5500_FW_CLASS_COMPLETION;
        out_cls->msg_id = msg_id;
        out_cls->result_code = CINED5500_FW_RESULT_COMPLETED;
        out_cls->flags_word = flags;
        if ((flags & 0x18000000u) == 0u) {
            out_cls->completion_detail = CINED5500_COMPLETION_DETAIL_NORMAL;
        } else if ((flags & 0x10000000u) != 0u && word3 == 0u) {
            out_cls->completion_detail = CINED5500_COMPLETION_DETAIL_AFTER_CORE_RESET;
        } else {
            out_cls->completion_detail = CINED5500_COMPLETION_DETAIL_FAULT_WITH_EP_PP;
        }
        if ((flags & 0x80000000u) != 0u) {
            out_cls->completion_detail = CINED5500_COMPLETION_DETAIL_REATTEMPT_SINGLEPIPE;
        }
        return CHEVC_OK;
    }
    out_cls->msg_class = CINED5500_FW_CLASS_UNKNOWN;
    out_cls->msg_id = msg_id;
    out_cls->result_code = CINED5500_FW_RESULT_UNKNOWN;
    return CHEVC_OK;
}
