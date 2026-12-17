/* SPDX-License-Identifier: MIT */
/*
 * test_main.c -- test registry/runner and independent helper utilities for
 * tests/host.
 */
#include "test_util.h"

int g_checks = 0;
int g_test_failed = 0;
const char *g_path_main = NULL;
const char *g_path_len4 = NULL;
const char *g_path_main10 = NULL;
const char *g_path_hvcc = NULL;
const char *g_path_vt30 = NULL;
const char *g_path_vt60 = NULL;
const char *g_path_hvcc_vt30 = NULL;
const char *g_path_vt30_len4 = NULL;

typedef struct test_entry {
    const char *name;
    test_fn fn;
} test_entry;

static test_entry g_tests[256];
static int g_test_count = 0;

void register_test(const char *name, test_fn fn)
{
    if (g_test_count < 256) {
        g_tests[g_test_count].name = name;
        g_tests[g_test_count].fn = fn;
        g_test_count++;
    }
}

/* ------------------------------------------------------------------------- */
/* File and buffer helpers                                                    */
/* ------------------------------------------------------------------------- */

uint8_t *tu_read_file(const char *path, size_t *out_size)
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
    if (sz < 0) {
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

void tu_buf_init(tu_buf *b)
{
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void tu_buf_free(tu_buf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void tu_buf_put(tu_buf *b, const uint8_t *p, size_t n)
{
    if (b->len + n > b->cap) {
        size_t nc = b->cap ? b->cap : 64u;
        while (nc < b->len + n)
            nc *= 2u;
        b->data = (uint8_t *)realloc(b->data, nc);
        if (b->data == NULL) {
            fprintf(stderr, "test util: out of memory\n");
            exit(70);
        }
        b->cap = nc;
    }
    memcpy(b->data + b->len, p, n);
    b->len += n;
}

void tu_buf_put_u8(tu_buf *b, uint8_t v)
{
    tu_buf_put(b, &v, 1u);
}

void tu_buf_add_nal_lp(tu_buf *b, int len_size, const uint8_t *nal, uint32_t len)
{
    uint8_t hdr[4];
    int i;
    for (i = 0; i < len_size; i++)
        hdr[i] = (uint8_t)((len >> (8 * (len_size - 1 - i))) & 0xFFu);
    tu_buf_put(b, hdr, (size_t)len_size);
    tu_buf_put(b, nal, len);
}

void tu_buf_add_nal_lp4(tu_buf *b, const uint8_t *nal, uint32_t len)
{
    tu_buf_add_nal_lp(b, 4, nal, len);
}

void tu_buf_add_nal_annexb(tu_buf *b, const uint8_t *nal, uint32_t len)
{
    static const uint8_t sc[4] = {0, 0, 0, 1};
    tu_buf_put(b, sc, 4u);
    tu_buf_put(b, nal, len);
}

/* Independent Annex B splitter (does not call the library). */
int tu_split_annexb(const uint8_t *data, size_t size, tu_nal *out, int max_out)
{
    size_t pos[256];
    size_t sclen[256];
    int ns = 0;
    int n = 0;
    int i;
    size_t at = 0;

    while (at + 3u <= size) {
        if (data[at] == 0u && data[at + 1u] == 0u) {
            if (data[at + 2u] == 1u) {
                if (ns < 256) {
                    pos[ns] = at;
                    sclen[ns] = 3u;
                    ns++;
                }
                at += 3u;
                continue;
            }
            if (at + 4u <= size && data[at + 2u] == 0u && data[at + 3u] == 1u) {
                if (ns < 256) {
                    pos[ns] = at;
                    sclen[ns] = 4u;
                    ns++;
                }
                at += 4u;
                continue;
            }
        }
        at++;
    }
    for (i = 0; i < ns && n < max_out; i++) {
        size_t begin = pos[i] + sclen[i];
        size_t end = (i + 1 < ns) ? pos[i + 1] : size;
        while (end > begin && i + 1 < ns && data[end - 1u] == 0u)
            end--;
        if (end > begin) {
            out[n].data = data + begin;
            out[n].size = (uint32_t)(end - begin);
            n++;
        }
    }
    return n;
}

uint8_t *tu_repack_length_prefixed(const tu_nal *nals, int n, int len_size, size_t *out_size)
{
    tu_buf b;
    uint8_t *res;
    int i;

    tu_buf_init(&b);
    for (i = 0; i < n; i++)
        tu_buf_add_nal_lp(&b, len_size, nals[i].data, nals[i].size);
    *out_size = b.len;
    res = b.data;
    return res;
}

/* ------------------------------------------------------------------------- */
/* Independent BitWriter                                                      */
/* ------------------------------------------------------------------------- */

void tu_bw_init(tu_bw *b)
{
    memset(b, 0, sizeof(*b));
}

void tu_bw_u(tu_bw *b, uint32_t v, int n)
{
    int i;
    if (n <= 0 || n > 32)
        return;
    for (i = n - 1; i >= 0; i--) {
        size_t byte_idx = b->nbits >> 3;
        uint32_t bit = (v >> i) & 1u;
        if (byte_idx >= sizeof(b->buf)) {
            b->overflow = 1;
            return;
        }
        if (bit)
            b->buf[byte_idx] |= (uint8_t)(1u << (7 - (b->nbits & 7u)));
        b->nbits++;
    }
}

void tu_bw_flag(tu_bw *b, int v)
{
    tu_bw_u(b, (uint32_t)(v ? 1 : 0), 1);
}

void tu_bw_ue(tu_bw *b, uint32_t v)
{
    uint64_t code = (uint64_t)v + 1u;
    int bits = 0;
    uint64_t t = code;
    int i;

    while (t > 0) {
        bits++;
        t >>= 1;
    }
    for (i = 0; i < bits - 1; i++)
        tu_bw_u(b, 0u, 1);
    /* write 'bits' bits of code, MSB first */
    {
        uint32_t code32 = (uint32_t)code;
        for (i = bits - 1; i >= 0; i--)
            tu_bw_u(b, (code32 >> i) & 1u, 1);
    }
}

void tu_bw_se(tu_bw *b, int32_t v)
{
    uint32_t code;
    if (v <= 0)
        code = (uint32_t)(-2LL * (long long)v);
    else
        code = (uint32_t)(2LL * (long long)v - 1LL);
    tu_bw_ue(b, code);
}

void tu_bw_trailing(tu_bw *b)
{
    tu_bw_u(b, 1u, 1);
    while ((b->nbits & 7u) != 0u)
        tu_bw_u(b, 0u, 1);
}

void tu_bw_align_zero(tu_bw *b)
{
    while ((b->nbits & 7u) != 0u)
        tu_bw_u(b, 0u, 1);
}

size_t tu_escape_rbsp(const uint8_t *rbsp, size_t len, uint8_t *dst, size_t cap)
{
    size_t i;
    size_t o = 0;
    int zeros = 0;

    for (i = 0; i < len; i++) {
        uint8_t v = rbsp[i];
        if (zeros >= 2 && v <= 3u) {
            if (o + 1u >= cap)
                return 0;
            dst[o++] = 0x03u;
            zeros = 0;
        }
        if (o >= cap)
            return 0;
        dst[o++] = v;
        zeros = (v == 0u) ? zeros + 1 : 0;
    }
    return o;
}

size_t tu_bw_bytes(const tu_bw *b, uint8_t *dst, size_t cap)
{
    size_t nbytes = (b->nbits + 7u) / 8u;
    uint8_t raw[2048];

    if (nbytes > sizeof(raw))
        return 0;
    memcpy(raw, b->buf, nbytes);
    return tu_escape_rbsp(raw, nbytes, dst, cap);
}

void tu_bw_nal(tu_bw *b, uint8_t nal_type, uint8_t layer_id, uint8_t tid_plus1,
               uint8_t *nal_out, size_t *nal_size)
{
    uint8_t b0 = (uint8_t)(((nal_type & 0x3Fu) << 1) | ((layer_id >> 5) & 1u));
    uint8_t b1 = (uint8_t)(((layer_id & 0x1Fu) << 3) | (tid_plus1 & 7u));
    size_t o = 0;
    if (nal_out == NULL || nal_size == NULL)
        return;
    nal_out[o++] = b0;
    nal_out[o++] = b1;
    o += tu_bw_bytes(b, nal_out + o, 2048u - o);
    *nal_size = o;
}

/* ------------------------------------------------------------------------- */
/* main                                                                       */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    int i;
    int passed = 0;
    int failed = 0;

    if (argc < 9) {
        fprintf(stderr, "usage: %s MAIN.h265 LEN4.h265 MAIN10.h265 HVCC.bin VT30.h265 VT60.h265 "
                        "HVCC_VT30.bin VT30_LEN4.h265\n", argv[0]);
        return 64;
    }
    g_path_main = argv[1];
    g_path_len4 = argv[2];
    g_path_main10 = argv[3];
    g_path_hvcc = argv[4];
    g_path_vt30 = argv[5];
    g_path_vt60 = argv[6];
    g_path_hvcc_vt30 = argv[7];
    g_path_vt30_len4 = argv[8];

    register_core_tests();
    register_dpb_tests();
    register_session_tests();

    for (i = 0; i < g_test_count; i++) {
        int before = g_test_failed;
        g_checks = 0;
        printf("TEST %s ... ", g_tests[i].name);
        fflush(stdout);
        g_tests[i].fn();
        if (g_test_failed == before) {
            printf("PASS (%d checks)\n", g_checks);
            passed++;
        } else {
            printf("FAIL (%d failures)\n", g_test_failed - before);
            failed++;
        }
    }
    printf("HOST_TESTS: %d tests, %d passed, %d failed\n", g_test_count, passed, failed);
    return failed == 0 ? 0 : 1;
}
