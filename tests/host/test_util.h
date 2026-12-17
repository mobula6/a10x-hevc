/* SPDX-License-Identifier: MIT */
/*
 * test_util.h -- minimal test harness and independent helpers for tests/host.
 *
 * Independent helpers (Annex B splitter, length-prefix repacker, BitWriter,
 * synthetic stream builders) are written only with ITU-T H.265 syntax in mind;
 * expected values in tests come from the P1.3 hevc_ps_analyzer.py / ffmpeg
 * trace_headers reference outputs, never from the library under test.
 */
#ifndef CHEVC_TEST_UTIL_H
#define CHEVC_TEST_UTIL_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cinehevc/cinehevc.h"
#include "cinehevc/cinehevc_backend.h"
#include "chevc_test_backend.h"

typedef void (*test_fn)(void);

extern int g_checks;
extern int g_test_failed;

extern const char *g_path_main;
extern const char *g_path_len4;
extern const char *g_path_main10;
extern const char *g_path_hvcc;
extern const char *g_path_vt30;
extern const char *g_path_vt60;
extern const char *g_path_hvcc_vt30;
extern const char *g_path_vt30_len4;

void register_test(const char *name, test_fn fn);
void register_core_tests(void);
void register_dpb_tests(void);
void register_session_tests(void);

#define CHECK(cond)                                                              \
    do {                                                                         \
        g_checks++;                                                              \
        if (!(cond)) {                                                           \
            g_test_failed++;                                                     \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        }                                                                        \
    } while (0)

#define CHECK_EQ_U(actual, expected)                                             \
    do {                                                                         \
        unsigned long long _a = (unsigned long long)(actual);                    \
        unsigned long long _e = (unsigned long long)(expected);                  \
        g_checks++;                                                              \
        if (_a != _e) {                                                          \
            g_test_failed++;                                                     \
            fprintf(stderr, "FAIL %s:%d: %s = %llu, expected %llu\n", __FILE__,  \
                    __LINE__, #actual, _a, _e);                                  \
        }                                                                        \
    } while (0)

#define CHECK_EQ_I(actual, expected)                                             \
    do {                                                                         \
        long long _a = (long long)(actual);                                      \
        long long _e = (long long)(expected);                                    \
        g_checks++;                                                              \
        if (_a != _e) {                                                          \
            g_test_failed++;                                                     \
            fprintf(stderr, "FAIL %s:%d: %s = %lld, expected %lld\n", __FILE__,  \
                    __LINE__, #actual, _a, _e);                                  \
        }                                                                        \
    } while (0)

#define CHECK_ST(expr, expected)                                                 \
    do {                                                                         \
        chevc_status _s = (expr);                                                \
        g_checks++;                                                              \
        if (_s != (expected)) {                                                  \
            g_test_failed++;                                                     \
            fprintf(stderr, "FAIL %s:%d: %s = %d (%s), expected %d (%s)\n",      \
                    __FILE__, __LINE__, #expr, (int)_s, chevc_status_name(_s),   \
                    (int)(expected), chevc_status_name(expected));               \
        }                                                                        \
    } while (0)

/* ---- independent helpers ---- */

uint8_t *tu_read_file(const char *path, size_t *out_size);

typedef struct tu_nal {
    const uint8_t *data;
    uint32_t size;
} tu_nal;

int tu_split_annexb(const uint8_t *data, size_t size, tu_nal *out, int max_out);
uint8_t *tu_repack_length_prefixed(const tu_nal *nals, int n, int len_size, size_t *out_size);

typedef struct tu_buf {
    uint8_t *data;
    size_t len;
    size_t cap;
} tu_buf;

void tu_buf_init(tu_buf *b);
void tu_buf_free(tu_buf *b);
void tu_buf_put(tu_buf *b, const uint8_t *p, size_t n);
void tu_buf_put_u8(tu_buf *b, uint8_t v);
void tu_buf_add_nal_lp4(tu_buf *b, const uint8_t *nal, uint32_t len);
void tu_buf_add_nal_lp(tu_buf *b, int len_size, const uint8_t *nal, uint32_t len);
void tu_buf_add_nal_annexb(tu_buf *b, const uint8_t *nal, uint32_t len);

typedef struct tu_bw {
    uint8_t buf[2048];
    size_t nbits;
    int overflow;
} tu_bw;

void tu_bw_init(tu_bw *b);
void tu_bw_u(tu_bw *b, uint32_t v, int n);
void tu_bw_flag(tu_bw *b, int v);
void tu_bw_ue(tu_bw *b, uint32_t v);
void tu_bw_se(tu_bw *b, int32_t v);
void tu_bw_trailing(tu_bw *b);
void tu_bw_align_zero(tu_bw *b);
size_t tu_bw_bytes(const tu_bw *b, uint8_t *dst, size_t cap); /* escapes emulation prevention */
void tu_bw_nal(tu_bw *b, uint8_t nal_type, uint8_t layer_id, uint8_t tid_plus1,
               uint8_t *nal_out, size_t *nal_size);

/* Independent escape of an RBSP into NAL payload bytes (no 00 00 00/01/02/03). */
size_t tu_escape_rbsp(const uint8_t *rbsp, size_t len, uint8_t *dst, size_t cap);

#endif /* CHEVC_TEST_UTIL_H */
