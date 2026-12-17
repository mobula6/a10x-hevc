/* SPDX-License-Identifier: MIT */
/*
 * protocol_vector_cli.c -- test-only stdin/stdout bridge between the C protocol
 * model (src/mock/cine_d5500_protocol.c) and the Python golden-vector checker
 * (tools/d5500_protocol_offline.py).
 *
 * This program is OFFLINE test tooling: it prints simulated wire-model bytes.
 * It never touches firmware, hardware, devices, the network or audio.
 *
 * Usage:
 *   protocol_vector_cli --vectors     < vectors.txt
 *   protocol_vector_cli --classify    < classify.txt
 *   protocol_vector_cli --init        < init.txt
 *   protocol_vector_cli --provenance
 *
 * --vectors line:  id kind f10 f14 f18 f1c f30 f34 f80 subcmd_index fence channel x0_64 caller_byte word_form is_last write_back
 *                  (16 numeric fields, hexadecimal, optional 0x prefix)
 *   output:        id OK <nwords> <msg_type> <hex_words...> <le_bytes_hex> 0x<f10_after_write_back> 0x<cmd_flags>
 *   or:            id ERR <status_int>
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../include/cined5500/cine_d5500_protocol.h"

static int next_token(char **cursor, char *out, size_t cap)
{
    char *p = *cursor;
    size_t n = 0u;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (*p == '\0') {
        *cursor = p;
        return 0;
    }
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        if (n + 1u >= cap) {
            return -1;
        }
        out[n++] = *p++;
    }
    out[n] = '\0';
    *cursor = p;
    return 1;
}

static int parse_hex(const char *s, uint64_t *out)
{
    char *end = NULL;
    unsigned long long v;
    if (s == NULL || *s == '\0') {
        return 0;
    }
    v = strtoull(s, &end, 16);
    if (end == s || *end != '\0') {
        return 0;
    }
    *out = (uint64_t)v;
    return 1;
}

static int run_vectors(void)
{
    char line[1024];
    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        char tok[64];
        char id[64];
        uint64_t v[16];
        char *cur = line;
        int i;
        cined5500_subcmd_fields sc;
        cined5500_cmd_encode_params ep;
        cined5500_cmd_message msg;
        uint8_t wire[CINED5500_CMD_MAX_WIRE_BYTES];
        size_t wire_len = 0u;
        size_t hex_len = 0u;
        char hex[128];
        chevc_status st;
        uint32_t k;

        if (next_token(&cur, id, sizeof(id)) != 1) {
            continue;
        }
        if (id[0] == '#') {
            continue;
        }
        for (i = 0; i < 16; i++) {
            if (next_token(&cur, tok, sizeof(tok)) != 1 || !parse_hex(tok, &v[i])) {
                printf("%s ERR parse_token_%d\n", id, i);
                goto next_line;
            }
        }
        cined5500_subcmd_fields_init(&sc);
        sc.kind_selector = (uint32_t)v[0];
        sc.f10 = (uint32_t)v[1];
        sc.f14 = (uint32_t)v[2];
        sc.f18 = (uint32_t)v[3];
        sc.f1c = (uint32_t)v[4];
        sc.f30 = (uint32_t)v[5];
        sc.f34 = (uint32_t)v[6];
        sc.f80 = (uint32_t)v[7];
        cined5500_cmd_encode_params_init(&ep);
        ep.subcmd_index = (uint32_t)v[8];
        ep.fence_id = (uint32_t)v[9];
        ep.channel = (uint32_t)v[10];
        ep.ctx_value = v[11];
        ep.caller_byte = (uint8_t)(v[12] & 0xFFu);
        ep.word_form = (uint8_t)(v[13] & 0xFFu);
        ep.is_last = (uint8_t)(v[14] & 0xFFu);
        ep.apply_write_back = (uint8_t)(v[15] & 0xFFu);

        st = cined5500_cmd_encode(&sc, &ep, &msg);
        if (st != CHEVC_OK) {
            printf("%s ERR %d\n", id, (int)st);
            goto next_line;
        }
        st = cined5500_cmd_serialize_le(&msg, wire, sizeof(wire), &wire_len);
        if (st != CHEVC_OK) {
            printf("%s ERR serialize_%d\n", id, (int)st);
            goto next_line;
        }
        st = cined5500_cmd_format_hex(&msg, hex, sizeof(hex), &hex_len);
        if (st != CHEVC_OK) {
            printf("%s ERR format_%d\n", id, (int)st);
            goto next_line;
        }
        printf("%s OK %" PRIu32 " 0x%02" PRIx32 " %s ", id, msg.nwords, msg.msg_type, hex);
        for (k = 0u; k < wire_len; k++) {
            printf("%02x", (unsigned)wire[k]);
        }
        printf(" 0x%" PRIx32 " 0x%" PRIx32 "\n", msg.f10_after_write_back, msg.flags);
    next_line:
        (void)0;
    }
    return 0;
}

static int run_classify(void)
{
    char line[1024];
    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        char tok[64];
        char id[64];
        uint32_t words[16];
        size_t nwords = 0u;
        char *cur = line;
        uint64_t n;
        size_t i;
        cined5500_fw_msg_classification cls;
        chevc_status st;

        if (next_token(&cur, id, sizeof(id)) != 1) {
            continue;
        }
        if (id[0] == '#') {
            continue;
        }
        if (next_token(&cur, tok, sizeof(tok)) != 1 || !parse_hex(tok, &n) || n > 16u) {
            printf("%s ERR parse_nwords\n", id);
            continue;
        }
        nwords = (size_t)n;
        for (i = 0u; i < nwords; i++) {
            uint64_t w;
            if (next_token(&cur, tok, sizeof(tok)) != 1 || !parse_hex(tok, &w)) {
                printf("%s ERR parse_word_%zu\n", id, i);
                nwords = 0u;
                break;
            }
            words[i] = (uint32_t)w;
        }
        if (nwords == 0u && n != 0u) {
            continue;
        }
        st = cined5500_fw_msg_classify(words, nwords, &cls);
        if (st != CHEVC_OK) {
            printf("%s ERR %d\n", id, (int)st);
            continue;
        }
        printf("%s OK %s 0x%08" PRIx32 " 0x%" PRIx32 " 0x%" PRIx32 " %" PRIu32 "\n",
               id, cined5500_fw_msg_class_name(cls.msg_class), cls.msg_id, cls.result_code,
               cls.completion_detail, cls.flags_word);
    }
    return 0;
}

static int run_init(void)
{
    char line[1024];
    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        char tok[64];
        char id[64];
        uint64_t v[3];
        char *cur = line;
        int i;
        cined5500_init_message im;
        chevc_status st;
        if (next_token(&cur, id, sizeof(id)) != 1 || id[0] == '#') {
            continue;
        }
        for (i = 0; i < 3; i++) {
            if (next_token(&cur, tok, sizeof(tok)) != 1 || !parse_hex(tok, &v[i])) {
                printf("%s ERR parse\n", id);
                id[0] = '\0';
                break;
            }
        }
        if (id[0] == '\0') {
            continue;
        }
        st = cined5500_init_message_encode((uint32_t)v[0], (uint32_t)v[1], (uint32_t)v[2], &im);
        if (st != CHEVC_OK) {
            printf("%s ERR %d\n", id, (int)st);
            continue;
        }
        printf("%s OK 0x%08" PRIx32 " 0x%08" PRIx32 " 0x%08" PRIx32 " 0x%08" PRIx32 " 0x%08" PRIx32 "\n",
               id, im.words[0], im.words[1], im.words[2], im.words[3], im.words[4]);
    }
    return 0;
}

static int run_provenance(void)
{
    uint32_t i;
    printf("schema cined5500-provenance-v1\n");
    printf("provenance 0=%s 1=%s 2=%s 3=%s 4=%s\n",
           cined5500_provenance_name(0u), cined5500_provenance_name(1u),
           cined5500_provenance_name(2u), cined5500_provenance_name(3u),
           cined5500_provenance_name(4u));
    for (i = 0u; i < cined5500_field_spec_count(); i++) {
        const cined5500_field_spec *fs = cined5500_field_spec_get((cined5500_field_id)i);
        if (fs == NULL) {
            continue;
        }
        printf("field %s subcmd=0x%02" PRIx32 " payload=0x%02" PRIx32 " msg=%" PRId32
               " wire_size=%" PRIu32 " offset_prov=%u transform_prov=%u semantics_prov=%u\n",
               fs->name, fs->subcmd_offset, fs->payload_offset, fs->msg_byte_offset,
               fs->wire_size, (unsigned)fs->offset_provenance, (unsigned)fs->transform_provenance,
               (unsigned)fs->semantics_provenance);
    }
    for (i = 0u; i < cined5500_word_spec_count(); i++) {
        const cined5500_word_spec *ws = cined5500_word_spec_get(i);
        if (ws == NULL) {
            continue;
        }
        printf("word %s index=%u offset=0x%02x in6=%u in7=%u layout_prov=%u semantics_prov=%u\n",
               ws->name, (unsigned)ws->word_index, (unsigned)ws->byte_offset,
               (unsigned)ws->present_in_6word, (unsigned)ws->present_in_7word,
               (unsigned)ws->layout_provenance, (unsigned)ws->semantics_provenance);
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "--vectors";
    if (strcmp(mode, "--vectors") == 0) {
        return run_vectors();
    }
    if (strcmp(mode, "--classify") == 0) {
        return run_classify();
    }
    if (strcmp(mode, "--init") == 0) {
        return run_init();
    }
    if (strcmp(mode, "--provenance") == 0) {
        return run_provenance();
    }
    fprintf(stderr, "usage: %s [--vectors|--classify|--init|--provenance]\n", argv[0]);
    return 2;
}
