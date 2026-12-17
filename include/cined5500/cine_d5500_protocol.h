/* SPDX-License-Identifier: MIT */
/*
 * cine_d5500_protocol.h -- clean-room D5500/DEVA Host<->MTX protocol data model
 *                          (offline simulation / trace model ONLY).
 *
 * ============================================================================
 * WHAT THIS IS -- AND WHAT THIS IS NOT
 * ============================================================================
 *   This header models ONLY the wire/form layout facts that P1.3 confirmed
 *   from the P1.1 iOS 11.4.1 AppleD5500 disassembly (submitCommandInternal
 *   0x67935e8) and published in the P1.3 A3 report/model
 *   (03a-协议模型f34修订与反证测试报告.md, d5500_protocol_model.py, T0.3):
 *     - the 6-word / 7-word Host->MTX command message layout (type 0x87/0x88/0x81);
 *     - the kind selector -> message type rule, flag16/w4 transforms, `last`
 *       rule, f80 dead-store rule, w3 context word and id16 arithmetic;
 *     - the confirmed fragments around it: 5-word 0x80 init message, 40-byte
 *       firmware descriptor layout, command-buffer container constants,
 *       firmware->host message classification (0xC0 / 0xC6 / 0xC7 / mask).
 *
 *   It is NOT a firmware implementation, NOT hardware semantics and NOT a
 *   statement that DEVA firmware accepts or executes any of these bytes.
 *   It NEVER talks to hardware, firmware, MMIO, DMA or any device.
 *
 * ============================================================================
 * PROVENANCE / EVIDENCE DISCIPLINE (every field carries a provenance)
 * ============================================================================
 *   P1.3 evidence grades (faithful translation, see docs/protocol-model.md):
 *     CINED5500_PROV_VERIFIED     "P1.3 证据确认" / [V]:
 *         offset, wire size, or formula is directly confirmed by the P1.1
 *         disassembly / P1.3 A3 report and regression-tested by the P1.3 model.
 *     CINED5500_PROV_INFERRED     "推断" / [I]:
 *         derived by documented layout arithmetic / inference; not a direct
 *         instruction-level read.
 *     CINED5500_PROV_UNCONFIRMED  "未确认" / [U]:
 *         NOT verified.  In particular the firmware-side MEANING of the
 *         payload fields f10/f14/f18/f1c/f30/f34/f80, the opaque helper
 *         0x67d0b70 value, the semantic name of caller_byte and the runtime
 *         value of [core+0x25] (6/7-word selector) are UNCONFIRMED.  They
 *         must never be presented as verified hardware/protocol truth.
 *     CINED5500_PROV_EXTERNAL     [EP]: external-public only (for example
 *         Orchard driver role names DECODE/DEBLOCK/RENDER_TARGET, newer kext);
 *         never a local fact.
 *
 *   Each field in the wire message is described twice: the WIRE LAYOUT
 *   provenance (usually VERIFIED) and the FIRMWARE SEMANTICS provenance
 *   (usually UNCONFIRMED).  Printing functions always emit both labels.
 *
 * ============================================================================
 * COORDINATE SYSTEMS (P1.3 A3 T0.3, do not mix them up)
 * ============================================================================
 *   subcmd+NN : offset from the sub-command record header x23 points at
 *               {u32 opcode 0x80000007, u32 len, u32 magic 0xABCDEFAB}.
 *   payload+MM: payload starts at subcmd+0x0C, so MM = NN - 0x0C.
 *   msg+KK    : byte offset in the outgoing wire message (buffer base sp+0xa8);
 *               word w_i is at msg+4*i.  Six-word messages transmit
 *               msg+0x00..0x17; seven-word messages also transmit msg+0x18..0x1B.
 *
 *   This header follows the P1.3 field names (f10, f14, f18, f1c, f30, f34,
 *   f80, type) verbatim.  It does NOT invent hardware names for them.
 *
 * ============================================================================
 * ABI / PORTABILITY
 * ============================================================================
 *   C11, C++ compatible via extern "C"; fixed-width integers only.  Every
 *   input struct starts with uint32_t struct_size (set to sizeof(Type)).
 *   Return codes use chevc_status from include/cinehevc/cinehevc.h.
 *
 * Clean-room note: this file was written independently from the P1.3 report
 * facts and the confirmed P1.1 disassembly anchors.  It contains no code
 * copied from OrchardLinux / GPL sources and no firmware bytes.
 */

#ifndef CINED5500_CINE_D5500_PROTOCOL_H
#define CINED5500_CINE_D5500_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#include "../cinehevc/cinehevc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* 1. Provenance grades                                                      */
/* ------------------------------------------------------------------------- */

typedef enum cined5500_provenance {
    CINED5500_PROV_UNKNOWN     = 0, /* no provenance recorded; never a fact */
    CINED5500_PROV_VERIFIED    = 1, /* P1.3 证据确认: [V] local disasm / report fact */
    CINED5500_PROV_INFERRED    = 2, /* P1.3 推断: [I] layout arithmetic / inference */
    CINED5500_PROV_EXTERNAL    = 3, /* [EP] external-public reference only */
    CINED5500_PROV_UNCONFIRMED = 4  /* P1.3 未确认: [U] NOT verified */
} cined5500_provenance;

/* "UNKNOWN" / "P1.3-VERIFIED" / "P1.3-INFERRED" / "EXTERNAL-PUBLIC" / "UNCONFIRMED" */
const char *cined5500_provenance_name(uint8_t provenance);
/* Chinese label matching the P0/P1.3 ledger: "P1.3 证据确认" / "推断" / "未确认" ... */
const char *cined5500_provenance_label(uint8_t provenance);

/* ------------------------------------------------------------------------- */
/* 2. Confirmed constants (P1.3 A3 T0.3 / P1.1 disassembly)                  */
/* ------------------------------------------------------------------------- */

#define CINED5500_WORDS_6                   6u /* [V] 6-word form (core+0x25 == 0) */
#define CINED5500_WORDS_7                   7u /* [V] 7-word form (core+0x25 != 0) */
#define CINED5500_CMD_MAX_WORDS             7u
#define CINED5500_CMD_MAX_WIRE_BYTES        28u /* 7 * 4; 6-word form uses 24 */

#define CINED5500_MSG_TYPE_INIT             0x80u /* [V] 5-word init message type */
#define CINED5500_MSG_TYPE_81               0x81u /* [V] selected when [subcmd+0x58] not in {3,4} */
#define CINED5500_MSG_TYPE_87               0x87u /* [V] selected when [subcmd+0x58] == 3 */
#define CINED5500_MSG_TYPE_88               0x88u /* [V] selected when [subcmd+0x58] == 4 */

#define CINED5500_INIT_WORD0                0x00008005u /* [V] (0x80 << 8) | 5 */
#define CINED5500_INIT_WORDS                5u
#define CINED5500_INIT_DEFAULT_WORD3        0xFFFF0000u /* [V] */
#define CINED5500_INIT_DEFAULT_WORD4        0x00000000u /* [V] */

/* Kind selector values at [subcmd+0x58] = payload+0x4C [V offset + selection]. */
#define CINED5500_KIND_SELECTOR_3           3u
#define CINED5500_KIND_SELECTOR_4           4u
/* Any other selector value (e.g. 1, the value observed for HEVC slice
 * sub-commands in DecodePicture) selects type 0x81. */

/* Flag constants [V] (submitCommandInternal disassembly). */
#define CINED5500_FLAG_LAST                 0x4004u /* w25 == 0 -> LAST sub-command */
#define CINED5500_FLAG_81_NONLAST           0x2000u /* 0x81 non-last only */
#define CINED5500_KIND3_W4_MASK             (~UINT32_C(0x6000))
#define CINED5500_KIND3_W4_OR               UINT32_C(0x4000)

/* Command-buffer container fragments [V] (not part of the 6/7-word message
 * itself; provided so trace/tests use the confirmed constants only). */
#define CINED5500_CONTAINER_WORD0           0x80000007u /* [V] */
#define CINED5500_CONTAINER_MAGIC           0xABCDEFABu /* [V] */
#define CINED5500_CONTAINER_MAGIC_OFFSET    0x08u       /* [V] */
#define CINED5500_CONTAINER_TYPE_OFFSET     0x58u       /* [V] == payload+0x4C */
#define CINED5500_SUBCMD_HEADER_BYTES       0x0Cu       /* [V] {opcode,len,magic} */
#define CINED5500_SLICE_SUBCMD_OPCODE       0x80000007u /* [V] */
#define CINED5500_SLICE_SUBCMD_LEN          0x78u       /* [V] */

/* Firmware metadata fragments [V layout].  No firmware bytes live here. */
#define CINED5500_FW_DESCRIPTOR_BYTES       40u
#define CINED5500_FW_DESCRIPTOR_FLAG_REQ    0x04000000u /* [V] flags & 0x04000000 must be set */
#define CINED5500_FW_DESCRIPTOR_FLAG_CONSUMED 0x80000000u /* [V] set by GetFirmwareDescriptor after check */
#define CINED5500_FW_READY_REG_OFFSET       0x2014u     /* [V] poll reg 0x2014 == 0xA5A5A5A5 */
#define CINED5500_FW_READY_MAGIC            0xA5A5A5A5u /* [V] */
#define CINED5500_VLR_BASE                  0x2000u     /* [V] comms window base */

/* ------------------------------------------------------------------------- */
/* 3. Field / word descriptions with provenance                              */
/* ------------------------------------------------------------------------- */

/* Sub-command payload field identifiers (P1.3 field keys; NOT firmware names). */
typedef enum cined5500_field_id {
    CINED5500_FIELD_F10 = 0, /* [subcmd+0x10] = payload+0x04 -> w1[15:0] flag16  */
    CINED5500_FIELD_F14,     /* [subcmd+0x14] = payload+0x08 -> w4 flag32        */
    CINED5500_FIELD_F18,     /* [subcmd+0x18] = payload+0x0C -> w1[31:16] hi16   */
    CINED5500_FIELD_F1C,     /* [subcmd+0x1C] = payload+0x10 -> w2               */
    CINED5500_FIELD_F30,     /* [subcmd+0x30] = payload+0x24 -> w5 (6 and 7 word) */
    CINED5500_FIELD_F34,     /* [subcmd+0x34] = payload+0x28 -> w6 (7-word only)  */
    CINED5500_FIELD_TYPE,    /* [subcmd+0x58] = payload+0x4C kind selector       */
    CINED5500_FIELD_F80,     /* [subcmd+0x80] = payload+0x74 read only in 0x81   */
    CINED5500_FIELD_COUNT
} cined5500_field_id;

typedef struct cined5500_field_spec {
    const char *name;             /* P1.3 key: "f10","f14","f18","f1c","f30","f34","type","f80" */
    uint32_t subcmd_offset;       /* subcmd+NN (x23 header-relative) [V] */
    uint32_t payload_offset;      /* payload+MM = subcmd+NN - 0x0C [V arithmetic] */
    int32_t  msg_byte_offset;     /* msg+KK wire byte offset; -1 if not transmitted directly */
    uint32_t wire_size;           /* bytes transmitted in the wire message; 0 if not on wire */
    uint8_t  offset_provenance;   /* cined5500_provenance of the offset mapping (VERIFIED) */
    uint8_t  transform_provenance;/* cined5500_provenance of the wire transform (VERIFIED) */
    uint8_t  semantics_provenance;/* cined5500_provenance of firmware meaning (UNCONFIRMED) */
    uint8_t  reserved;
    const char *wire_transform;   /* confirmed formula/transform summary */
    const char *semantics_note;   /* explicit UNCONFIRMED / unverified statement */
} cined5500_field_spec;

const cined5500_field_spec *cined5500_field_spec_get(cined5500_field_id id);
uint32_t cined5500_field_spec_count(void);

/* Wire message words w0..w6. */
typedef struct cined5500_word_spec {
    uint8_t  word_index;           /* 0..6 */
    uint8_t  byte_offset;          /* msg+4*word_index */
    uint8_t  present_in_6word;     /* 1 for w0..w5, 0 for w6 */
    uint8_t  present_in_7word;     /* 1 for w0..w6 */
    uint8_t  layout_provenance;    /* cined5500_provenance of wire layout */
    uint8_t  semantics_provenance; /* cined5500_provenance of firmware meaning */
    uint8_t  reserved[2];
    const char *name;              /* "w0".."w6" */
    const char *layout_formula;    /* P1.3 confirmed layout formula */
    const char *semantics_note;    /* what remains UNCONFIRMED */
} cined5500_word_spec;

const cined5500_word_spec *cined5500_word_spec_get(uint32_t word_index);
uint32_t cined5500_word_spec_count(void);

/* ------------------------------------------------------------------------- */
/* 4. Sub-command input record (what submitCommandInternal reads at x23)     */
/* ------------------------------------------------------------------------- */

/*
 * Raw field values as read from [subcmd+NN] / payload+MM.  Offsets/transforms
 * are [V]; the firmware-side meaning of every fNN value is [U] (UNCONFIRMED).
 */
typedef struct cined5500_subcmd_fields {
    uint32_t struct_size;   /* sizeof(cined5500_subcmd_fields) */
    uint32_t kind_selector; /* [subcmd+0x58]=payload+0x4C [V offset]; 3 -> 0x87, 4 -> 0x88, other -> 0x81 [V]; role semantics [U] */
    uint32_t f10;           /* [subcmd+0x10]=payload+0x04 [V]; u16 contributes to flag16 (w1[15:0]) [V transform]; meaning [U] */
    uint32_t f14;           /* [subcmd+0x14]=payload+0x08 [V]; -> w4 (kind 3 mask/OR) [V transform]; meaning [U] */
    uint32_t f18;           /* [subcmd+0x18]=payload+0x0C [V]; (f18>>shift)&0xFFFF -> w1[31:16] [V transform]; meaning [U] */
    uint32_t f1c;           /* [subcmd+0x1C]=payload+0x10 [V]; -> w2 raw u32 [V transform]; meaning [U] */
    uint32_t f30;           /* [subcmd+0x30]=payload+0x24 [V]; -> w5 raw u32 in 6- and 7-word forms [V]; meaning [U] */
    uint32_t f34;           /* [subcmd+0x34]=payload+0x28 [V]; -> w6 raw u32 ONLY in 7-word form [V]; meaning [U] */
    uint32_t f80;           /* [subcmd+0x80]=payload+0x74 [V]; read only in 0x81 branch; +0xf store is dead -> NO wire effect [V]; meaning [U] */
} cined5500_subcmd_fields;

/* Zeroes *fields and sets struct_size. */
void cined5500_subcmd_fields_init(cined5500_subcmd_fields *fields);

/* ------------------------------------------------------------------------- */
/* 5. Command-message encoding (6-word / 7-word forms)                       */
/* ------------------------------------------------------------------------- */

/*
 * Encode parameters.  Every value here is a HOST-SIDE input to the confirmed
 * formula; none of it is derived from hardware state.
 *
 * Word form selector:
 *   7 words when [core+0x25] != 0, else 6 words (core = [driver+0x2e58]) [V
 *   branch].  The runtime value of [core+0x25] on a given chip is [U]; the
 *   caller states the form explicitly via word_form.
 */
typedef struct cined5500_cmd_encode_params {
    uint32_t struct_size;      /* sizeof(cined5500_cmd_encode_params) */
    uint32_t subcmd_index;     /* i (0-based sub-command index); id16 = (((fence & 0xFFF) << 4) | ((2*i) & 0xE)) + channel, & 0xFFFF [V] */
    uint32_t fence_id;         /* fence value; only bits [11:0] enter id16 [V arithmetic]; fence semantics [I] */
    uint32_t channel;          /* arg x5, added to id16 [V arithmetic]; pipe/channel meaning [U] */
    uint64_t ctx_value;        /* opaque x0 value (from helper 0x67d0b70 [U]); w3 = ((x0>>8) & 0xFFFFFF00) | caller_byte [V transform] */
    uint8_t  caller_byte;      /* arg x3 low byte [V source]; semantic name [U] */
    uint8_t  word_form;        /* CINED5500_WORDS_6 or CINED5500_WORDS_7 */
    uint8_t  is_last;          /* 1 = last sub-command (w25 == 0): 0x4004; 0 = non-last [V]; must be 0 or 1 */
    uint8_t  apply_write_back; /* 1 = replicate 0x81 write-back of (f10|cond) into [subcmd+0x10] [V side effect]; 0 = pure. must be 0 or 1 */
    uint32_t reserved;         /* must be 0 */
} cined5500_cmd_encode_params;

/* Zeroes *params and sets struct_size (word_form defaults to CINED5500_WORDS_6). */
void cined5500_cmd_encode_params_init(cined5500_cmd_encode_params *params);

/* cined5500_cmd_message.flags bits. */
#define CINED5500_CMD_FLAG_IS_LAST             (UINT32_C(1) << 0)
#define CINED5500_CMD_FLAG_WRITE_BACK_APPLIED  (UINT32_C(1) << 1)
#define CINED5500_CMD_FLAG_HAS_F34_WORD        (UINT32_C(1) << 2) /* 7-word form: words[6] == f34 */

typedef struct cined5500_cmd_message {
    uint32_t struct_size;       /* sizeof(cined5500_cmd_message) */
    uint32_t nwords;            /* 6 or 7; == (words[0] & 0xFF) */
    uint32_t msg_type;          /* 0x81, 0x87 or 0x88; == (words[0] >> 8) & 0xFF */
    uint32_t flags;             /* CINED5500_CMD_FLAG_* */
    uint16_t id16;              /* words[0] >> 16 */
    uint16_t flag16;            /* w1[15:0] as transmitted (after kind-dependent OR, masked 0xFFFF) */
    uint16_t w1_hi16;           /* w1[31:16] = (f18 >> shift) & 0xFFFF */
    uint16_t reserved0;         /* 0 */
    uint32_t words[CINED5500_CMD_MAX_WORDS]; /* host little-endian u32 view of the wire message */
    uint32_t f10_before;        /* input f10 & 0xFFFFFFFF */
    uint32_t f10_after_write_back; /* [subcmd+0x10] value after the 0x81 write-back (== f10_before otherwise) */
    uint32_t ctx_word;          /* w3 */
    uint32_t flag32;            /* w4 */
} cined5500_cmd_message;

/*
 * Kind selector -> message type [V]: 3 -> 0x87, 4 -> 0x88, anything else -> 0x81.
 * Message type -> f18 right shift [V]: 0x88 -> 3, 0x87/0x81 -> 2, else 0 invalid.
 */
uint32_t cined5500_cmd_msg_type_for_kind(uint32_t kind_selector);
uint32_t cined5500_cmd_shift_for_type(uint32_t msg_type);

/* Wire size in bytes for nwords (6 -> 24, 7 -> 28, otherwise 0). */
size_t cined5500_cmd_wire_size(uint32_t nwords);

/*
 * Encode one Host->MTX command message as submitCommandInternal (0x67935e8)
 * would lay it out [V model of Host static logic].
 *
 *   w0 msg+0x00: byte0=nwords(6|7), byte1=type(0x81|0x87|0x88), u16@+0x02=id16
 *   w1 msg+0x04: u16@+0x04=flag16, u16@+0x06=(f18 >> shift) & 0xFFFF
 *   w2 msg+0x08: f1c
 *   w3 msg+0x0C: ((ctx_value >> 8) & 0xFFFFFF00) | (caller_byte & 0xFF)
 *   w4 msg+0x10: kind3: (f14 & ~0x6000) | 0x4000; kind4/0x81: raw f14
 *   w5 msg+0x14: f30 (both 6- and 7-word forms)
 *   w6 msg+0x18: f34 (7-word form ONLY; omitted in 6-word form)
 *
 * Kind-dependent flag16 [V]:
 *   kind 3 (0x87): flag16 = f10 & 0xFFFF (no OR)            ; w4 = (f14 & ~0x6000) | 0x4000
 *   kind 4 (0x88): flag16 = (f10 | (last ? 0x4004 : 0)) & 0xFFFF ; w4 = f14
 *   other (0x81): flag16 = (f10 | (last ? 0x4004 : 0x2000)) & 0xFFFF ; w4 = f14 ;
 *                 with apply_write_back: [subcmd+0x10] <- (f10 | cond) [V]
 *
 * f80 does not change any wire byte (its +0xf store is overwritten by the
 * caller byte at 0x6793b2c) [V].
 *
 * Returns CHEVC_OK, CHEVC_ERR_INVALID_ARGUMENT, or CHEVC_ERR_PROTOCOL.
 * Does not assert that firmware accepts or executes the message.
 */
chevc_status cined5500_cmd_encode(const cined5500_subcmd_fields *subcmd,
                                  const cined5500_cmd_encode_params *params,
                                  cined5500_cmd_message *out_msg);

/*
 * Serialize msg->words[0..nwords-1] as nwords little-endian 32-bit words.
 * out_capacity must be >= 4*nwords (CHEVC_ERR_BUFFER_TOO_SMALL otherwise).
 * out_size may be NULL.  out_buf and out_size may not alias msg.
 */
chevc_status cined5500_cmd_serialize_le(const cined5500_cmd_message *msg,
                                        uint8_t *out_buf, size_t out_capacity, size_t *out_size);

/*
 * Format the wire words exactly like the P1.3 golden vector convention:
 * lowercase "0x%08x" per word, single space between words, wire word order,
 * NUL terminated.  Example (7-word P1.3 gate vector):
 *   "0x12328707 0x00400001 0xcafebabe 0x0123450a 0x00005234 0x55667788 0x99aabbcc"
 * Required capacity is 11*nwords bytes (7 -> 77, 6 -> 66).
 */
chevc_status cined5500_cmd_format_hex(const cined5500_cmd_message *msg,
                                      char *out_buf, size_t out_capacity, size_t *out_len);

/*
 * Format a human-readable multi-line description.  Every line carries the
 * layout provenance and the explicit UNCONFIRMED firmware-semantics label for
 * unverified fields.  Required capacity is at most 2048 bytes; returns
 * CHEVC_ERR_BUFFER_TOO_SMALL when out_capacity is insufficient.
 */
chevc_status cined5500_cmd_format_text(const cined5500_cmd_message *msg,
                                       char *out_buf, size_t out_capacity, size_t *out_len);

/* ------------------------------------------------------------------------- */
/* 6. Related confirmed fragments (P1.3 report sections 2-5)                 */
/* ------------------------------------------------------------------------- */

/*
 * 5-word 0x80 init message (InitMessageBuffers 0x679f6c4..0x679f70c) [V]:
 *   w0 = 0x00008005
 *   w1 = fw_addr_word                      (caller supplies low 32 bits of [[core+0x28]+0x10])
 *   w2 = ((mmu_size_or_reg >> 12) & 0xFFFF) | ((core_70 & 0xFF) << 16)
 *   w3 = 0xFFFF0000, w4 = 0
 */
typedef struct cined5500_init_message {
    uint32_t struct_size; /* sizeof(cined5500_init_message) */
    uint32_t nwords;      /* 5 */
    uint32_t words[5];    /* host little-endian u32 view */
} cined5500_init_message;

chevc_status cined5500_init_message_encode(uint32_t fw_addr_word, uint32_t mmu_size_or_reg,
                                           uint32_t core_70, cined5500_init_message *out_msg);

/*
 * 40-byte firmware descriptor, layout "<QQIIQII" [V from P1.1/P1.3]:
 *   version_ptr(u64), date_ptr(u64), min_mtx_mem(u32), fw_size(u32),
 *   fw_ptr(u64), flags(u32), fw_id(u32).
 * GetFirmwareDescriptor acceptance predicate [V]: (flags & 0x04000000) == 0x04000000
 * and (flags & 0x80000001) == 0; afterwards bit31 is set.  Acceptance by DEVA
 * firmware is [U] in offline environments.
 */
typedef struct cined5500_fw_descriptor {
    uint32_t struct_size;      /* sizeof(cined5500_fw_descriptor) */
    uint64_t version_ptr;      /* +0x00 */
    uint64_t date_ptr;         /* +0x08 */
    uint32_t min_mtx_mem;      /* +0x10 */
    uint32_t fw_size;          /* +0x14 */
    uint64_t fw_ptr;           /* +0x18 */
    uint32_t flags;            /* +0x20 */
    uint32_t fw_id;            /* +0x24 */
    uint32_t consumed_flags_ok;/* derived predicate above (1/0) [V] */
    uint32_t reserved;
} cined5500_fw_descriptor;

chevc_status cined5500_fw_descriptor_parse_le(const uint8_t *data, size_t size,
                                              cined5500_fw_descriptor *out_desc);

/*
 * Firmware->Host message classification (ProcessFWMessages 0x67a0080) [V
 * classification rules; payload field meaning beyond the flags word is U]:
 *   - len < 3                         -> too_short, result 0x10
 *   - id in 0xC6..0xE4:
 *       bit 1<<(id-0xC6) & 0x78007800 -> recognized_error (0xD1-D4, 0xE1-E4), result 0x100
 *       0xC6                          -> contiguity_warning, result 0x10
 *       0xC7                          -> panic, result 0x8010
 *       otherwise (incl. 0xE0)        -> unknown, result 0x10
 *   - id == 0xC0                      -> completion, result 0x100; flags=word2, word3=aux:
 *       (flags & 0x18000000) == 0             -> normal
 *       bit28 set and word3 == 0              -> completion after core reset
 *       else                                  -> fault with EP/PP label
 *       bit31 set                             -> reattempt singlepipe (overrides detail)
 *   - otherwise                       -> unknown, result 0x10
 */
#define CINED5500_FW_RESULT_COMPLETED        0x100u
#define CINED5500_FW_RESULT_PANIC            0x8010u
#define CINED5500_FW_RESULT_UNKNOWN          0x10u
#define CINED5500_FW_ERROR_MASK              0x78007800u
#define CINED5500_FW_ERROR_RANGE_LO          0xC6u
#define CINED5500_FW_ERROR_RANGE_HI          0xE4u

#define CINED5500_COMPLETION_DETAIL_NOT_APPLICABLE       0xFFFFFFFFu
#define CINED5500_COMPLETION_DETAIL_NORMAL               0u
#define CINED5500_COMPLETION_DETAIL_AFTER_CORE_RESET     1u
#define CINED5500_COMPLETION_DETAIL_FAULT_WITH_EP_PP     2u
#define CINED5500_COMPLETION_DETAIL_REATTEMPT_SINGLEPIPE 3u

typedef enum cined5500_fw_msg_class {
    CINED5500_FW_CLASS_TOO_SHORT           = 0,
    CINED5500_FW_CLASS_COMPLETION          = 1,
    CINED5500_FW_CLASS_CONTIGUITY_WARNING  = 2,
    CINED5500_FW_CLASS_PANIC               = 3,
    CINED5500_FW_CLASS_RECOGNIZED_ERROR    = 4,
    CINED5500_FW_CLASS_UNKNOWN             = 5
} cined5500_fw_msg_class;

typedef struct cined5500_fw_msg_classification {
    uint32_t struct_size;        /* sizeof(cined5500_fw_msg_classification) */
    uint32_t msg_class;          /* cined5500_fw_msg_class */
    uint32_t msg_id;             /* (word0 >> 8) & 0xFF, or 0xFFFFFFFF for too_short */
    uint32_t result_code;        /* 0x100 / 0x8010 / 0x10 [V classification] */
    uint32_t completion_detail;  /* CINED5500_COMPLETION_DETAIL_* (0xC0 only) */
    uint32_t flags_word;         /* completion flags word (word2) for 0xC0 */
    uint8_t  evidence;           /* CINED5500_PROV_VERIFIED for the classification rule */
    uint8_t  reserved[3];
} cined5500_fw_msg_classification;

chevc_status cined5500_fw_msg_classify(const uint32_t *words, size_t nwords,
                                       cined5500_fw_msg_classification *out_cls);

const char *cined5500_fw_msg_class_name(uint32_t msg_class);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CINED5500_CINE_D5500_PROTOCOL_H */
