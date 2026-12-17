/* SPDX-License-Identifier: MIT */
/*
 * test_protocol.c -- unit tests for the clean-room D5500 protocol model
 * (include/cined5500/cine_d5500_protocol.h, src/mock/cine_d5500_protocol.c).
 *
 * Expected values are P1.3 report/model golden facts
 * (03a-协议模型f34修订与反证测试报告.md / protocol_f34_golden.json /
 *  simulate_session 0x600df001..0x600df003 trace); they are NOT produced by
 * the code under test.  docs/protocol-model.md cross-references each one.
 *
 * Offline only: no device, no network, no audio, no firmware.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../include/cined5500/cine_d5500_protocol.h"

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

static void fill_fields(cined5500_subcmd_fields *sc, uint32_t kind, uint32_t f10, uint32_t f14,
                        uint32_t f18, uint32_t f1c, uint32_t f30, uint32_t f34, uint32_t f80)
{
    cined5500_subcmd_fields_init(sc);
    sc->kind_selector = kind;
    sc->f10 = f10;
    sc->f14 = f14;
    sc->f18 = f18;
    sc->f1c = f1c;
    sc->f30 = f30;
    sc->f34 = f34;
    sc->f80 = f80;
}

static void fill_params(cined5500_cmd_encode_params *ep, uint32_t idx, uint32_t fence,
                        uint32_t channel, uint64_t ctx, uint8_t caller, uint8_t word_form,
                        uint8_t is_last, uint8_t write_back)
{
    cined5500_cmd_encode_params_init(ep);
    ep->subcmd_index = idx;
    ep->fence_id = fence;
    ep->channel = channel;
    ep->ctx_value = ctx;
    ep->caller_byte = caller;
    ep->word_form = word_form;
    ep->is_last = is_last;
    ep->apply_write_back = write_back;
}

static void check_words(const cined5500_cmd_message *msg, const uint32_t *expected, uint32_t n)
{
    uint32_t i;
    CHECK_U32(msg->nwords, n);
    for (i = 0u; i < n; i++) {
        CHECK_U32(msg->words[i], expected[i]);
    }
}

static void test_provenance_and_specs(void)
{
    uint32_t i;
    const cined5500_field_spec *fs;

    CHECK(strcmp(cined5500_provenance_name(CINED5500_PROV_VERIFIED), "P1.3-VERIFIED") == 0);
    CHECK(strcmp(cined5500_provenance_name(CINED5500_PROV_INFERRED), "P1.3-INFERRED") == 0);
    CHECK(strcmp(cined5500_provenance_name(CINED5500_PROV_UNCONFIRMED), "UNCONFIRMED") == 0);
    CHECK(strcmp(cined5500_provenance_name(CINED5500_PROV_EXTERNAL), "EXTERNAL-PUBLIC") == 0);
    CHECK(cined5500_provenance_label(CINED5500_PROV_VERIFIED) != NULL);
    CHECK(cined5500_provenance_label(CINED5500_PROV_UNCONFIRMED) != NULL);

    CHECK_U32(cined5500_field_spec_count(), 8u);
    CHECK_U32(cined5500_word_spec_count(), 7u);

    /* P1.3 field map: subcmd+NN == payload+MM, msg+KK -> w_i */
    {
        static const struct {
            const char *name;
            uint32_t subcmd;
            uint32_t payload;
            int32_t msg;
            uint32_t size;
        } exp[8] = {
            {"f10", 0x10u, 0x04u, 0x04, 2u},
            {"f14", 0x14u, 0x08u, 0x10, 4u},
            {"f18", 0x18u, 0x0Cu, 0x06, 2u},
            {"f1c", 0x1Cu, 0x10u, 0x08, 4u},
            {"f30", 0x30u, 0x24u, 0x14, 4u},
            {"f34", 0x34u, 0x28u, 0x18, 4u},
            {"type", 0x58u, 0x4Cu, -1, 0u},
            {"f80", 0x80u, 0x74u, -1, 0u}
        };
        for (i = 0u; i < 8u; i++) {
            fs = cined5500_field_spec_get((cined5500_field_id)i);
            CHECK(fs != NULL);
            if (fs == NULL) {
                continue;
            }
            CHECK(strcmp(fs->name, exp[i].name) == 0);
            CHECK_U32(fs->subcmd_offset, exp[i].subcmd);
            CHECK_U32(fs->payload_offset, exp[i].payload);
            CHECK(fs->payload_offset == fs->subcmd_offset - 0x0Cu);
            CHECK(fs->msg_byte_offset == exp[i].msg);
            CHECK_U32(fs->wire_size, exp[i].size);
            /* offset / transform confirmed; firmware semantics UNCONFIRMED */
            CHECK_U32(fs->offset_provenance, CINED5500_PROV_VERIFIED);
            CHECK_U32(fs->transform_provenance, CINED5500_PROV_VERIFIED);
            CHECK_U32(fs->semantics_provenance, CINED5500_PROV_UNCONFIRMED);
            CHECK(fs->semantics_note != NULL && strstr(fs->semantics_note, "UNCONFIRMED") != NULL);
        }
        CHECK(cined5500_field_spec_get(CINED5500_FIELD_COUNT) == NULL);
    }

    /* 7-word form: f34 == w6 at msg+0x18; 6-word form omits it. */
    fs = cined5500_field_spec_get(CINED5500_FIELD_F34);
    CHECK(fs != NULL && fs->msg_byte_offset == 0x18 && fs->wire_size == 4u);
    CHECK(fs != NULL && strstr(fs->wire_transform, "7-word") != NULL);
    CHECK(fs != NULL && strstr(fs->semantics_note, "core+0x25") != NULL);

    for (i = 0u; i < 7u; i++) {
        const cined5500_word_spec *ws = cined5500_word_spec_get(i);
        CHECK(ws != NULL);
        if (ws == NULL) {
            continue;
        }
        CHECK_U32(ws->word_index, i);
        CHECK_U32(ws->byte_offset, i * 4u);
        CHECK_U32(ws->present_in_6word, (i < 6u) ? 1u : 0u);
        CHECK_U32(ws->present_in_7word, 1u);
        CHECK_U32(ws->layout_provenance, CINED5500_PROV_VERIFIED);
        CHECK_U32(ws->semantics_provenance, CINED5500_PROV_UNCONFIRMED);
    }
    CHECK(cined5500_word_spec_get(7u) == NULL);
    {
        const cined5500_word_spec *w6 = cined5500_word_spec_get(6u);
        CHECK(w6 != NULL && strstr(w6->layout_formula, "f34") != NULL);
        CHECK(w6 != NULL && strstr(w6->layout_formula, "core+0x25") != NULL);
    }

    /* kind/type/shift/wire-size helpers */
    CHECK_U32(cined5500_cmd_msg_type_for_kind(3u), 0x87u);
    CHECK_U32(cined5500_cmd_msg_type_for_kind(4u), 0x88u);
    CHECK_U32(cined5500_cmd_msg_type_for_kind(1u), 0x81u);
    CHECK_U32(cined5500_cmd_msg_type_for_kind(0u), 0x81u);
    CHECK_U32(cined5500_cmd_msg_type_for_kind(0x58u), 0x81u);
    CHECK_U32(cined5500_cmd_shift_for_type(0x81u), 2u);
    CHECK_U32(cined5500_cmd_shift_for_type(0x87u), 2u);
    CHECK_U32(cined5500_cmd_shift_for_type(0x88u), 3u);
    CHECK_U32(cined5500_cmd_shift_for_type(0x80u), 0u);
    CHECK(cined5500_cmd_wire_size(6u) == 24u);
    CHECK(cined5500_cmd_wire_size(7u) == 28u);
    CHECK(cined5500_cmd_wire_size(5u) == 0u);
}

static void test_golden_gate_vectors(void)
{
    cined5500_subcmd_fields sc;
    cined5500_cmd_encode_params ep;
    cined5500_cmd_message msg;
    cined5500_cmd_message msg6;
    chevc_status st;
    static const uint32_t exp7[7] = {
        0x12328707u, 0x00400001u, 0xcafebabeu, 0x0123450au, 0x00005234u, 0x55667788u, 0x99aabbccu
    };
    static const uint32_t exp6[6] = {
        0x12328706u, 0x00400001u, 0xcafebabeu, 0x0123450au, 0x00005234u, 0x55667788u
    };
    static const uint8_t exp7_le[28] = {
        0x07u, 0x87u, 0x32u, 0x12u, /* w0 = 0x12328707 */
        0x01u, 0x00u, 0x40u, 0x00u, /* w1 = 0x00400001 */
        0xbeu, 0xbau, 0xfeu, 0xcau, /* w2 = 0xcafebabe */
        0x0au, 0x45u, 0x23u, 0x01u, /* w3 = 0x0123450a */
        0x34u, 0x52u, 0x00u, 0x00u, /* w4 = 0x00005234 */
        0x88u, 0x77u, 0x66u, 0x55u, /* w5 = 0x55667788 */
        0xccu, 0xbbu, 0xaau, 0x99u  /* w6 = 0x99aabbcc (f34, 7-word only) */
    };
    static const uint8_t exp6_le[24] = {
        0x06u, 0x87u, 0x32u, 0x12u, /* w0 = 0x12328706 */
        0x01u, 0x00u, 0x40u, 0x00u, /* w1 = 0x00400001 */
        0xbeu, 0xbau, 0xfeu, 0xcau, /* w2 = 0xcafebabe */
        0x0au, 0x45u, 0x23u, 0x01u, /* w3 = 0x0123450a */
        0x34u, 0x52u, 0x00u, 0x00u, /* w4 = 0x00005234 */
        0x88u, 0x77u, 0x66u, 0x55u  /* w5 = 0x55667788 */
    };
    uint8_t wire[28];
    size_t wire_len = 0u;
    char hex[80];
    size_t hex_len = 0u;
    char text[2048];
    size_t text_len = 0u;
    uint32_t i;

    /* P1.3 gate_sc: kind 3, f10=1, f14=0x1234, f18=0x100, f1c=0xcafebabe,
     * f30=0x55667788, f34=0x99aabbcc, f80=0; index 1, fence 0x123, channel 0,
     * x0=0x1_2345_6789, caller=0x0a, last=False. */
    fill_fields(&sc, 3u, 0x0001u, 0x1234u, 0x100u, 0xcafebabeu, 0x55667788u, 0x99aabbccu, 0u);
    fill_params(&ep, 1u, 0x123u, 0u, UINT64_C(0x123456789), 0x0Au, CINED5500_WORDS_7, 0u, 1u);
    memset(&msg, 0xAA, sizeof(msg));
    st = cined5500_cmd_encode(&sc, &ep, &msg);
    CHECK(st == CHEVC_OK);
    CHECK_U32(msg.struct_size, sizeof(cined5500_cmd_message));
    CHECK_U32(msg.msg_type, 0x87u);
    CHECK_U32(msg.id16, 0x1232u);
    CHECK_U32(msg.flag16, 0x0001u);
    CHECK_U32(msg.w1_hi16, 0x0040u);
    CHECK_U32(msg.ctx_word, 0x0123450au);
    CHECK_U32(msg.flag32, 0x00005234u);
    CHECK_U32(msg.f10_before, 0x0001u);
    CHECK_U32(msg.f10_after_write_back, 0x0001u);
    CHECK_U32(msg.flags, CINED5500_CMD_FLAG_HAS_F34_WORD);
    check_words(&msg, exp7, 7u);

    st = cined5500_cmd_serialize_le(&msg, wire, sizeof(wire), &wire_len);
    CHECK(st == CHEVC_OK);
    CHECK(wire_len == 28u);
    CHECK(memcmp(wire, exp7_le, 28u) == 0);

    st = cined5500_cmd_format_hex(&msg, hex, sizeof(hex), &hex_len);
    CHECK(st == CHEVC_OK);
    CHECK(hex_len == 76u);
    CHECK(strcmp(hex, "0x12328707 0x00400001 0xcafebabe 0x0123450a 0x00005234 0x55667788 0x99aabbcc") == 0);

    st = cined5500_cmd_format_text(&msg, text, sizeof(text), &text_len);
    CHECK(st == CHEVC_OK);
    CHECK(text_len > 0u && strstr(text, "SIMULATED") != NULL);
    CHECK(strstr(text, "NOT firmware execution") != NULL);
    CHECK(strstr(text, "P1.3-VERIFIED") != NULL);
    CHECK(strstr(text, "UNCONFIRMED") != NULL);
    CHECK(strstr(text, "w6 msg+0x18") != NULL);
    CHECK(strstr(text, "f34") != NULL);

    /* same input, 6-word form: len 6, f34 NOT transmitted */
    fill_params(&ep, 1u, 0x123u, 0u, UINT64_C(0x123456789), 0x0Au, CINED5500_WORDS_6, 0u, 1u);
    st = cined5500_cmd_encode(&sc, &ep, &msg6);
    CHECK(st == CHEVC_OK);
    CHECK_U32(msg6.msg_type, 0x87u);
    CHECK_U32(msg6.flags, 0u);
    check_words(&msg6, exp6, 6u);
    CHECK(msg6.words[6] == 0u);
    st = cined5500_cmd_serialize_le(&msg6, wire, sizeof(wire), &wire_len);
    CHECK(st == CHEVC_OK);
    CHECK(wire_len == 24u);
    CHECK(memcmp(wire, exp6_le, 24u) == 0);
    st = cined5500_cmd_format_hex(&msg6, hex, sizeof(hex), &hex_len);
    CHECK(st == CHEVC_OK);
    CHECK(hex_len == 65u);
    CHECK(strcmp(hex, "0x12328706 0x00400001 0xcafebabe 0x0123450a 0x00005234 0x55667788") == 0);
    st = cined5500_cmd_format_text(&msg6, text, sizeof(text), &text_len);
    CHECK(st == CHEVC_OK);
    CHECK(strstr(text, "omitted in 6-word form") != NULL);

    /* buffer-size boundaries: 7-word hex needs 77 B (76 chars + NUL), 6-word 66 B */
    CHECK(cined5500_cmd_format_hex(&msg, hex, 76u, &hex_len) == CHEVC_ERR_BUFFER_TOO_SMALL);
    CHECK(cined5500_cmd_format_hex(&msg, hex, 77u, &hex_len) == CHEVC_OK);
    CHECK(cined5500_cmd_format_hex(&msg6, hex, 65u, &hex_len) == CHEVC_ERR_BUFFER_TOO_SMALL);
    CHECK(cined5500_cmd_format_hex(&msg6, hex, 66u, &hex_len) == CHEVC_OK);
    CHECK(cined5500_cmd_serialize_le(&msg, wire, 27u, &wire_len) == CHEVC_ERR_BUFFER_TOO_SMALL);
    CHECK(cined5500_cmd_serialize_le(&msg, wire, 28u, &wire_len) == CHEVC_OK);
    CHECK(cined5500_cmd_serialize_le(&msg6, wire, 23u, &wire_len) == CHEVC_ERR_BUFFER_TOO_SMALL);
    CHECK(cined5500_cmd_serialize_le(&msg6, wire, 24u, &wire_len) == CHEVC_OK);
    CHECK(cined5500_cmd_format_text(&msg, text, 32u, &text_len) == CHEVC_ERR_BUFFER_TOO_SMALL);

    /* internal consistency guard */
    msg6.words[0] = 0x12328707u; /* claims 7 words in word0 */
    CHECK(cined5500_cmd_serialize_le(&msg6, wire, sizeof(wire), &wire_len) == CHEVC_ERR_PROTOCOL);

    /* all words must match format_hex */
    for (i = 0u; i < 7u; i++) {
        CHECK_U32(msg.words[i], exp7[i]);
    }
}

static void test_p13_simulate_example_0x600df003(void)
{
    /* P1.3 simulate_session() synthetic sub-commands (d5500_protocol_model.py:829-831):
     *   p1 kind 3 f10=0x10 f14=0x200 f18=0x400 f1c=0x11 f30=0x20 f34=0x600df001
     *   p2 kind 4 f10=0x01 f14=0x300 f18=0x800 f1c=0x12 f30=0x21 f34=0x600df002
     *   p3 kind 1 f10=0x02 f14=0x400 f18=0x200 f1c=0x13 f30=0x22 f34=0x600df003 (last)
     * fence 0x123, channel 0, phys 0x12345600, caller 0x0a, core_b25=True.
     * Expected words below are derived from the P1.3 confirmed rules; the final
     * word of p3 is the fixed P1.3 example w6 = 0x600df003. */
    cined5500_subcmd_fields sc;
    cined5500_cmd_encode_params ep;
    cined5500_cmd_message msg;
    char hex[80];
    size_t hex_len = 0u;
    static const uint32_t exp1[7] = {
        0x12308707u, 0x01000010u, 0x00000011u, 0x0012340au, 0x00004200u, 0x00000020u, 0x600df001u
    };
    static const uint32_t exp2[7] = {
        0x12328807u, 0x01000001u, 0x00000012u, 0x0012340au, 0x00000300u, 0x00000021u, 0x600df002u
    };
    static const uint32_t exp3[7] = {
        0x12348107u, 0x00804006u, 0x00000013u, 0x0012340au, 0x00000400u, 0x00000022u, 0x600df003u
    };
    static const uint32_t exp3_6w[6] = {
        0x12348106u, 0x00804006u, 0x00000013u, 0x0012340au, 0x00000400u, 0x00000022u
    };

    fill_fields(&sc, 3u, 0x10u, 0x200u, 0x400u, 0x11u, 0x20u, 0x600df001u, 0u);
    fill_params(&ep, 0u, 0x123u, 0u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_7, 0u, 1u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, exp1, 7u);
    CHECK_U32(msg.msg_type, 0x87u);
    CHECK_U32(msg.f10_after_write_back, 0x10u);

    fill_fields(&sc, 4u, 0x01u, 0x300u, 0x800u, 0x12u, 0x21u, 0x600df002u, 0u);
    fill_params(&ep, 1u, 0x123u, 0u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_7, 0u, 1u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, exp2, 7u);
    CHECK_U32(msg.msg_type, 0x88u);
    CHECK_U32(msg.f10_after_write_back, 0x01u); /* kind 4: no write-back */

    fill_fields(&sc, 1u, 0x02u, 0x400u, 0x200u, 0x13u, 0x22u, 0x600df003u, 0u);
    fill_params(&ep, 2u, 0x123u, 0u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_7, 1u, 1u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, exp3, 7u);
    CHECK_U32(msg.msg_type, 0x81u);
    CHECK_U32(msg.words[6], 0x600df003u);
    CHECK_U32(msg.f10_before, 0x02u);
    CHECK_U32(msg.f10_after_write_back, 0x4006u); /* 0x0002 | 0x4004 write-back */
    CHECK_U32(msg.flags, CINED5500_CMD_FLAG_IS_LAST | CINED5500_CMD_FLAG_WRITE_BACK_APPLIED |
                         CINED5500_CMD_FLAG_HAS_F34_WORD);
    CHECK(cined5500_cmd_format_hex(&msg, hex, sizeof(hex), &hex_len) == CHEVC_OK);
    CHECK(strcmp(hex, "0x12348107 0x00804006 0x00000013 0x0012340a 0x00000400 0x00000022 0x600df003") == 0);

    /* 6-word variant of the 0x600df003 sub-command: no f34 on the wire */
    fill_params(&ep, 2u, 0x123u, 0u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_6, 1u, 1u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, exp3_6w, 6u);
    CHECK_U32(msg.f10_after_write_back, 0x4006u);
    CHECK(cined5500_cmd_format_hex(&msg, hex, sizeof(hex), &hex_len) == CHEVC_OK);
    CHECK(strcmp(hex, "0x12348106 0x00804006 0x00000013 0x0012340a 0x00000400 0x00000022") == 0);
}

static void test_f34_golden_matrix(void)
{
    /* P1.3 f34-golden matrix base:
     * f10=0x0007 f14=0x7234 f18=0x1234 f1c=0x11223344 f30=0xa5a50001
     * f34=0xbeef0002 f80=0; index 1, fence 0xabc, channel 1, x0=0x12345600,
     * caller 0x0a, write_back=False.  Spot checks from protocol_f34_golden.json. */
    cined5500_subcmd_fields sc;
    cined5500_cmd_encode_params ep;
    cined5500_cmd_message msg;
    static const uint32_t kind3_6w[6] = {
        0xabc38706u, 0x048d0007u, 0x11223344u, 0x0012340au, 0x00005234u, 0xa5a50001u
    };
    static const uint32_t kind3_7w[7] = {
        0xabc38707u, 0x048d0007u, 0x11223344u, 0x0012340au, 0x00005234u, 0xa5a50001u, 0xbeef0002u
    };
    static const uint32_t kind4_7w[7] = {
        0xabc38807u, 0x02460007u, 0x11223344u, 0x0012340au, 0x00007234u, 0xa5a50001u, 0xbeef0002u
    };
    static const uint32_t kind4_last_7w[7] = {
        0xabc38807u, 0x02464007u, 0x11223344u, 0x0012340au, 0x00007234u, 0xa5a50001u, 0xbeef0002u
    };
    static const uint32_t kind1_last_7w[7] = {
        0xabc38107u, 0x048d4007u, 0x11223344u, 0x0012340au, 0x00007234u, 0xa5a50001u, 0xbeef0002u
    };
    static const uint32_t kind1_6w[6] = {
        0xabc38106u, 0x048d2007u, 0x11223344u, 0x0012340au, 0x00007234u, 0xa5a50001u
    };

    fill_fields(&sc, 3u, 0x0007u, 0x7234u, 0x1234u, 0x11223344u, 0xa5a50001u, 0xbeef0002u, 0u);
    fill_params(&ep, 1u, 0xabcu, 1u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_6, 0u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, kind3_6w, 6u);
    CHECK_U32(msg.msg_type, 0x87u);
    /* kind 3: flag16 = f10 (no OR) even when last; w4 mask/OR */
    fill_params(&ep, 1u, 0xabcu, 1u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_7, 1u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, kind3_7w, 7u);
    CHECK_U32(msg.flag16, 0x0007u);

    fill_fields(&sc, 4u, 0x0007u, 0x7234u, 0x1234u, 0x11223344u, 0xa5a50001u, 0xbeef0002u, 0u);
    fill_params(&ep, 1u, 0xabcu, 1u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_7, 0u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, kind4_7w, 7u);
    CHECK_U32(msg.msg_type, 0x88u);
    CHECK_U32(msg.flag16, 0x0007u); /* non-last kind4: f10 | 0 */
    CHECK_U32(msg.w1_hi16, 0x0246u); /* 0x1234 >> 3 */
    CHECK_U32(msg.flag32, 0x00007234u); /* raw f14, no OR */
    fill_params(&ep, 1u, 0xabcu, 1u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_7, 1u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, kind4_last_7w, 7u);
    CHECK_U32(msg.flag16, 0x4007u); /* last: f10 | 0x4004 (0x4004 | 7 = 0x4007) */
    CHECK_U32(msg.f10_after_write_back, 0x0007u); /* kind4: no write-back */

    fill_fields(&sc, 1u, 0x0007u, 0x7234u, 0x1234u, 0x11223344u, 0xa5a50001u, 0xbeef0002u, 0u);
    fill_params(&ep, 1u, 0xabcu, 1u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_6, 0u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, kind1_6w, 6u);
    CHECK_U32(msg.msg_type, 0x81u);
    CHECK_U32(msg.flag16, 0x2007u); /* non-last kind 0x81: f10 | 0x2000 */
    fill_params(&ep, 1u, 0xabcu, 1u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_7, 1u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    check_words(&msg, kind1_last_7w, 7u);
    CHECK_U32(msg.flag16, 0x4007u);
    CHECK_U32(msg.f10_after_write_back, 0x0007u); /* write_back=0: pure */
}

static void test_edge_rules(void)
{
    cined5500_subcmd_fields sc;
    cined5500_cmd_encode_params ep;
    cined5500_cmd_message msg;
    cined5500_cmd_message msg2;
    char hex1[80];
    char hex2[80];
    size_t len1 = 0u;
    size_t len2 = 0u;

    /* f34 = 0 in 7-word form still emits 7 words, w6 == 0 */
    fill_fields(&sc, 4u, 0x01u, 0x02u, 0x10u, 0x03u, 0xa1b2c3d4u, 0u, 0u);
    fill_params(&ep, 0u, 0x55u, 0u, 0u, 0u, CINED5500_WORDS_7, 1u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK_U32(msg.nwords, 7u);
    CHECK_U32(msg.words[5], 0xa1b2c3d4u);
    CHECK_U32(msg.words[6], 0u);
    CHECK_U32(msg.flags, CINED5500_CMD_FLAG_IS_LAST | CINED5500_CMD_FLAG_HAS_F34_WORD);

    /* f34 = 0xFFFFFFFF / 0x80000000 / 1 boundaries */
    {
        static const uint32_t vals[3] = {1u, 0x80000000u, 0xFFFFFFFFu};
        uint32_t i;
        for (i = 0u; i < 3u; i++) {
            fill_fields(&sc, 4u, 0u, 0u, 0u, 0u, 0x0badf00du, vals[i], 0u);
            fill_params(&ep, 2u, 0x55u, 0u, 0u, 0u, CINED5500_WORDS_7, 0u, 0u);
            CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
            CHECK_U32(msg.words[5], 0x0badf00du);
            CHECK_U32(msg.words[6], vals[i]);
            fill_params(&ep, 2u, 0x55u, 0u, 0u, 0u, CINED5500_WORDS_6, 0u, 0u);
            CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
            CHECK_U32(msg.words[5], 0x0badf00du);
            CHECK_U32(msg.nwords, 6u);
        }
    }

    /* f80 has NO wire effect (dead +0xf store overwritten at 0x6793b2c) */
    fill_fields(&sc, 1u, 0x0002u, 0x0400u, 0x200u, 0x13u, 0x22u, 0x600df003u, 0u);
    fill_params(&ep, 2u, 0x123u, 0u, UINT64_C(0x12345600), 0x0Au, CINED5500_WORDS_7, 0u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK(cined5500_cmd_format_hex(&msg, hex1, sizeof(hex1), &len1) == CHEVC_OK);
    sc.f80 = 1u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg2) == CHEVC_OK);
    CHECK(cined5500_cmd_format_hex(&msg2, hex2, sizeof(hex2), &len2) == CHEVC_OK);
    CHECK(len1 == len2 && strcmp(hex1, hex2) == 0);
    CHECK_U32(msg.words[3], 0x0012340au); /* low byte = caller_byte, no +0xf */

    /* w3 context word: ((x0 >> 8) & 0xFFFFFF00) | (caller_byte & 0xFF) */
    {
        static const struct {
            uint64_t x0;
            uint8_t caller;
            uint32_t expected;
        } cases[5] = {
            {UINT64_C(0x123456789), 0x0Au, 0x0123450Au},
            {UINT64_C(0x12345600), 0x0Au, 0x0012340Au},
            {UINT64_C(0xFFFFFFFFFFFFFFFF), 0xFFu, 0xFFFFFFFFu},
            {0u, 0xABu, 0x000000ABu},
            {UINT64_C(0x0000000000000100), 0x00u, 0u}
        };
        uint32_t i;
        uint32_t kind;
        for (i = 0u; i < 5u; i++) {
            for (kind = 0u; kind < 3u; kind++) {
                uint32_t sel = (kind == 0u) ? 3u : (kind == 1u) ? 4u : 1u;
                fill_fields(&sc, sel, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
                fill_params(&ep, 0u, 0u, 0u, cases[i].x0, cases[i].caller, CINED5500_WORDS_6,
                            0u, 0u);
                CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
                CHECK_U32(msg.words[3], cases[i].expected);
                CHECK_U32(msg.ctx_word, cases[i].expected);
            }
        }
    }

    /* id16: (((fence & 0xFFF) << 4) | ((2*i) & 0xE)) + channel, mod 2^16 */
    fill_fields(&sc, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
    fill_params(&ep, 7u, 0x1234u, 1u, 0u, 0u, CINED5500_WORDS_6, 0u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    /* (0x234 << 4) | (14 & 0xE) = 0x234E; + 1 = 0x234F */
    CHECK_U32(msg.id16, 0x234Fu);
    CHECK_U32(msg.words[0], 0x234F8106u);
    /* channel addition wraps modulo 2^16 (e.g. channel 0x10001 behaves like 1) */
    fill_params(&ep, 0u, 0u, 0x10001u, 0u, 0u, CINED5500_WORDS_6, 0u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK_U32(msg.id16, 1u);

    /* kind 3 w4 transform boundary */
    fill_fields(&sc, 3u, 0u, 0xFFFFFFFFu, 0u, 0u, 0u, 0u, 0u);
    fill_params(&ep, 0u, 0u, 0u, 0u, 0u, CINED5500_WORDS_6, 0u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK_U32(msg.words[4], 0xFFFFDFFFu); /* (f14 & ~0x6000) | 0x4000 */
    sc.f14 = 0x6000u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK_U32(msg.words[4], 0x00004000u);

    /* kind 4 / 0x81 keep w4 raw for boundary values */
    {
        static const uint32_t vals[4] = {0u, 0x4004u, 0x2000u, 0xFFFFFFFFu};
        uint32_t i;
        for (i = 0u; i < 4u; i++) {
            fill_fields(&sc, 4u, 0u, vals[i], 0u, 0u, 0u, 0u, 0u);
            fill_params(&ep, 0u, 0u, 0u, 0u, 0u, CINED5500_WORDS_6, 1u, 0u);
            CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
            CHECK_U32(msg.words[4], vals[i]);
            fill_fields(&sc, 1u, 0u, vals[i], 0u, 0u, 0u, 0u, 0u);
            CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
            CHECK_U32(msg.words[4], vals[i]);
        }
    }

    /* 0x81 write-back semantics */
    fill_fields(&sc, 1u, 0x0002u, 0u, 0u, 0u, 0u, 0u, 0u);
    fill_params(&ep, 0u, 0u, 0u, 0u, 0u, CINED5500_WORDS_6, 1u, 1u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK_U32(msg.f10_after_write_back, 0x4006u);
    CHECK_U32(msg.flags & CINED5500_CMD_FLAG_WRITE_BACK_APPLIED,
              CINED5500_CMD_FLAG_WRITE_BACK_APPLIED);
    fill_params(&ep, 0u, 0u, 0u, 0u, 0u, CINED5500_WORDS_6, 1u, 0u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK_U32(msg.f10_after_write_back, 0x0002u);
    CHECK_U32(msg.flags & CINED5500_CMD_FLAG_WRITE_BACK_APPLIED, 0u);
    /* non-last 0x81 write-back value is f10|0x2000 */
    fill_params(&ep, 0u, 0u, 0u, 0u, 0u, CINED5500_WORDS_6, 0u, 1u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK_U32(msg.f10_after_write_back, 0x2002u);
    /* f10 with high bits beyond 16: flag16 truncated, write-back keeps 32-bit value */
    fill_fields(&sc, 1u, 0x12340002u, 0u, 0u, 0u, 0u, 0u, 0u);
    fill_params(&ep, 0u, 0u, 0u, 0u, 0u, CINED5500_WORDS_6, 1u, 1u);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK_U32(msg.flag16, 0x4006u);
    CHECK_U32(msg.f10_after_write_back, 0x12344006u);
    CHECK_U32(msg.words[1] & 0xFFFFu, 0x4006u);
}

static void test_invalid_arguments(void)
{
    cined5500_subcmd_fields sc;
    cined5500_cmd_encode_params ep;
    cined5500_cmd_message msg;
    char hex[80];
    size_t len = 0u;

    fill_fields(&sc, 3u, 1u, 2u, 3u, 4u, 5u, 6u, 0u);
    fill_params(&ep, 0u, 0u, 0u, 0u, 0u, CINED5500_WORDS_6, 0u, 0u);

    CHECK(cined5500_cmd_encode(NULL, &ep, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_cmd_encode(&sc, NULL, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_cmd_encode(&sc, &ep, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    sc.struct_size = 0u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    sc.struct_size = (uint32_t)sizeof(sc);
    ep.struct_size = 123u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    ep.struct_size = (uint32_t)sizeof(ep);
    ep.reserved = 1u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    ep.reserved = 0u;
    ep.word_form = 5u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    ep.word_form = 8u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    ep.word_form = CINED5500_WORDS_6;
    ep.is_last = 2u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    ep.is_last = 0u;
    ep.apply_write_back = 2u;
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_ERR_INVALID_ARGUMENT);
    ep.apply_write_back = 0u;

    cined5500_cmd_encode_params_init(&ep);
    CHECK(ep.struct_size == sizeof(ep));
    CHECK(ep.word_form == CINED5500_WORDS_6);
    CHECK(cined5500_cmd_encode(&sc, &ep, &msg) == CHEVC_OK);
    CHECK(cined5500_cmd_format_hex(NULL, hex, sizeof(hex), &len) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_cmd_format_hex(&msg, NULL, sizeof(hex), &len) == CHEVC_ERR_INVALID_ARGUMENT);
    msg.nwords = 5u;
    CHECK(cined5500_cmd_format_hex(&msg, hex, sizeof(hex), &len) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_cmd_format_text(&msg, hex, sizeof(hex), &len) == CHEVC_ERR_INVALID_ARGUMENT);
    msg.nwords = 6u;
    CHECK(cined5500_cmd_format_text(&msg, hex, 0u, &len) == CHEVC_ERR_BUFFER_TOO_SMALL);
    cined5500_subcmd_fields_init(NULL);
    cined5500_cmd_encode_params_init(NULL);
}

static void test_init_message_and_descriptor(void)
{
    cined5500_init_message im;
    cined5500_fw_descriptor desc;
    uint8_t raw[40];
    uint8_t bad[39];
    size_t i;

    CHECK(cined5500_init_message_encode(0xDEADBEE0u, 0x00030000u, 0x00000007u, &im) == CHEVC_OK);
    CHECK_U32(im.struct_size, sizeof(im));
    CHECK_U32(im.nwords, 5u);
    CHECK_U32(im.words[0], 0x00008005u);
    CHECK_U32(im.words[1], 0xDEADBEE0u);
    CHECK_U32(im.words[2], 0x00070030u);
    CHECK_U32(im.words[3], 0xFFFF0000u);
    CHECK_U32(im.words[4], 0u);
    CHECK(cined5500_init_message_encode(0x12345678u, 0x00ABC000u, 0x000001FFu, &im) == CHEVC_OK);
    CHECK_U32(im.words[2], 0x00FF0ABCu);
    CHECK(cined5500_init_message_encode(0u, 0u, 0u, NULL) == CHEVC_ERR_INVALID_ARGUMENT);

    /* 40-byte descriptor "<QQIIQII": version_ptr, date_ptr, min_mtx_mem,
     * fw_size, fw_ptr, flags, fw_id.  Synthetic numbers, not real firmware. */
    memset(raw, 0, sizeof(raw));
    for (i = 0u; i < 8u; i++) {
        raw[0x00 + i] = (uint8_t)(0x1122334455667788ULL >> (8u * i));
        raw[0x08 + i] = (uint8_t)(0x99AABBCCDDEEFF00ULL >> (8u * i));
        raw[0x18 + i] = (uint8_t)(0x0000000000002000ULL >> (8u * i));
    }
    raw[0x10] = 0xA0u; raw[0x11] = 0xA1u; raw[0x12] = 0x00u; raw[0x13] = 0x00u; /* min_mtx_mem 0xa1a0 */
    raw[0x14] = 0x98u; raw[0x15] = 0x7Eu; raw[0x16] = 0x01u; raw[0x17] = 0x00u; /* fw_size 0x17e98 */
    raw[0x20] = 0x00u; raw[0x21] = 0x00u; raw[0x22] = 0x00u; raw[0x23] = 0x04u; /* flags 0x04000000 */
    raw[0x24] = 0x32u; raw[0x25] = 0xD1u; raw[0x26] = 0x92u; raw[0x27] = 0x9Cu; /* fw_id 0x9c92d132 */

    CHECK(cined5500_fw_descriptor_parse_le(raw, sizeof(raw), &desc) == CHEVC_OK);
    CHECK(desc.version_ptr == UINT64_C(0x1122334455667788));
    CHECK(desc.date_ptr == UINT64_C(0x99AABBCCDDEEFF00));
    CHECK_U32(desc.min_mtx_mem, 0xA1A0u);
    CHECK_U32(desc.fw_size, 0x17E98u);
    CHECK(desc.fw_ptr == UINT64_C(0x2000));
    CHECK_U32(desc.flags, 0x04000000u);
    CHECK_U32(desc.fw_id, 0x9C92D132u);
    CHECK_U32(desc.consumed_flags_ok, 1u);

    raw[0x20] = 0x01u; /* low bit set -> GetFirmwareDescriptor predicate fails */
    CHECK(cined5500_fw_descriptor_parse_le(raw, sizeof(raw), &desc) == CHEVC_OK);
    CHECK_U32(desc.consumed_flags_ok, 0u);
    raw[0x20] = 0x00u; raw[0x23] = 0x00u; /* 0x04000000 missing */
    CHECK(cined5500_fw_descriptor_parse_le(raw, sizeof(raw), &desc) == CHEVC_OK);
    CHECK_U32(desc.consumed_flags_ok, 0u);

    memcpy(bad, raw, sizeof(bad));
    CHECK(cined5500_fw_descriptor_parse_le(bad, sizeof(bad), &desc) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_fw_descriptor_parse_le(NULL, 40u, &desc) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_fw_descriptor_parse_le(raw, 40u, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
}

static void test_fw_classification(void)
{
    cined5500_fw_msg_classification cls;
    uint32_t comp[5];
    uint32_t panic_msg[6];
    uint32_t w[3];
    uint32_t ids[8] = {0xD1u, 0xD2u, 0xD3u, 0xD4u, 0xE1u, 0xE2u, 0xE3u, 0xE4u};
    uint32_t i;

    /* 0xC0 completion flags=0 -> normal completion, result 0x100 */
    comp[0] = (0xC0u << 8) | 5u; comp[1] = 0u; comp[2] = 0u; comp[3] = 0u; comp[4] = 0u;
    CHECK(cined5500_fw_msg_classify(comp, 5u, &cls) == CHEVC_OK);
    CHECK_U32(cls.msg_class, CINED5500_FW_CLASS_COMPLETION);
    CHECK_U32(cls.msg_id, 0xC0u);
    CHECK_U32(cls.result_code, 0x100u);
    CHECK_U32(cls.completion_detail, CINED5500_COMPLETION_DETAIL_NORMAL);
    CHECK_U32(cls.evidence, CINED5500_PROV_VERIFIED);

    comp[2] = 0x08000000u; /* error detected ENT mask bit -> fault label */
    CHECK(cined5500_fw_msg_classify(comp, 5u, &cls) == CHEVC_OK);
    CHECK_U32(cls.completion_detail, CINED5500_COMPLETION_DETAIL_FAULT_WITH_EP_PP);

    comp[2] = 0x10000000u; comp[3] = 0u; /* bit28 + word3==0 -> after core reset */
    CHECK(cined5500_fw_msg_classify(comp, 5u, &cls) == CHEVC_OK);
    CHECK_U32(cls.completion_detail, CINED5500_COMPLETION_DETAIL_AFTER_CORE_RESET);
    comp[3] = 1u; /* word3 != 0 -> fault label */
    CHECK(cined5500_fw_msg_classify(comp, 5u, &cls) == CHEVC_OK);
    CHECK_U32(cls.completion_detail, CINED5500_COMPLETION_DETAIL_FAULT_WITH_EP_PP);

    comp[2] = 0x80000000u; comp[3] = 0u; /* bit31 reattempt overrides detail */
    CHECK(cined5500_fw_msg_classify(comp, 5u, &cls) == CHEVC_OK);
    CHECK_U32(cls.completion_detail, CINED5500_COMPLETION_DETAIL_REATTEMPT_SINGLEPIPE);
    CHECK_U32(cls.flags_word, 0x80000000u);

    /* 0xC7 panic -> result 0x8010 */
    panic_msg[0] = (0xC7u << 8) | 6u; panic_msg[1] = 0u; panic_msg[2] = 0u;
    panic_msg[3] = 0xDEADu; panic_msg[4] = 0x1234u; panic_msg[5] = 0u;
    CHECK(cined5500_fw_msg_classify(panic_msg, 6u, &cls) == CHEVC_OK);
    CHECK_U32(cls.msg_class, CINED5500_FW_CLASS_PANIC);
    CHECK_U32(cls.result_code, 0x8010u);
    CHECK_U32(cls.completion_detail, CINED5500_COMPLETION_DETAIL_NOT_APPLICABLE);

    /* 0xD1..0xD4 / 0xE1..0xE4 recognized errors via mask 0x78007800 */
    for (i = 0u; i < 8u; i++) {
        w[0] = (ids[i] << 8) | 3u; w[1] = 0u; w[2] = 0u;
        CHECK(cined5500_fw_msg_classify(w, 3u, &cls) == CHEVC_OK);
        CHECK_U32(cls.msg_class, CINED5500_FW_CLASS_RECOGNIZED_ERROR);
        CHECK_U32(cls.result_code, 0x100u);
        CHECK_U32(cls.msg_id, ids[i]);
    }
    /* 0xC6 contiguity warning -> result 0x10 */
    w[0] = (0xC6u << 8) | 3u;
    CHECK(cined5500_fw_msg_classify(w, 3u, &cls) == CHEVC_OK);
    CHECK_U32(cls.msg_class, CINED5500_FW_CLASS_CONTIGUITY_WARNING);
    CHECK_U32(cls.result_code, 0x10u);
    /* 0xE0 (Linux signature id) is UNKNOWN on Apple -> result 0x10 */
    w[0] = (0xE0u << 8) | 3u;
    CHECK(cined5500_fw_msg_classify(w, 3u, &cls) == CHEVC_OK);
    CHECK_U32(cls.msg_class, CINED5500_FW_CLASS_UNKNOWN);
    CHECK_U32(cls.result_code, 0x10u);
    w[0] = (0x99u << 8) | 3u;
    CHECK(cined5500_fw_msg_classify(w, 3u, &cls) == CHEVC_OK);
    CHECK_U32(cls.msg_class, CINED5500_FW_CLASS_UNKNOWN);
    /* too short (<3 words) */
    CHECK(cined5500_fw_msg_classify(w, 2u, &cls) == CHEVC_OK);
    CHECK_U32(cls.msg_class, CINED5500_FW_CLASS_TOO_SHORT);
    CHECK_U32(cls.result_code, 0x10u);
    CHECK(cined5500_fw_msg_classify(NULL, 3u, &cls) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(cined5500_fw_msg_classify(w, 3u, NULL) == CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(strcmp(cined5500_fw_msg_class_name(CINED5500_FW_CLASS_PANIC), "panic") == 0);
    CHECK(strcmp(cined5500_fw_msg_class_name(CINED5500_FW_CLASS_COMPLETION), "completion") == 0);
}

int main(void)
{
    test_provenance_and_specs();
    test_golden_gate_vectors();
    test_p13_simulate_example_0x600df003();
    test_f34_golden_matrix();
    test_edge_rules();
    test_invalid_arguments();
    test_init_message_and_descriptor();
    test_fw_classification();

    printf("tests/mock protocol tests: %d checks, %d failures -> %s\n",
           g_checks, g_failures, (g_failures == 0) ? "PASS" : "FAIL");
    return (g_failures == 0) ? 0 : 1;
}
