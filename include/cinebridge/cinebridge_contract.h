/* SPDX-License-Identifier: MIT */
/*
 * cinebridge_contract.h -- P2 phase 1 "extremely thin bridge" abstract contract
 * (v0.1 OFFLINE SIMULATION CONTRACT ONLY; status: INSUFFICIENT_FOR_REAL_BRIDGE).
 *
 * ============================================================================
 * STATUS: INSUFFICIENT_FOR_REAL_BRIDGE (review F4/F5 fix, 2026-12-17)
 * ============================================================================
 *   The "v0.1 freeze" applies ONLY to the P2 offline Host / Mock / host-bridge
 *   simulation boundary (host_shim + cinebridge_host + tests under
 *   tests/bridge).  It does NOT freeze or approve a real XNU kernel bridge.
 *   docs/kernel-bridge.md section 14.4 documents 8 missing/opaque areas that
 *   make this v0.1 ABI insufficient for a real CineD5500Bridge implementation:
 *     (1) entitlement/permission error code + CLIENT_OPEN capability intent
 *         (kernel-side IOUserClient::copyClientEntitlement/initWithTask);
 *     (2) firmware load/verify/start lifecycle, states and error codes plus
 *         PM suspend/resume/runtime PM;
 *     (3) multi-segment/scatter IOVA lists, cache sync/invalidate, TLB/IOMMU
 *         invalidation and inner D5500 40-bit IMG MMU page-table attach;
 *         EL1 (never EL0) must own GART/inner page-table/PTE construction, PA
 *         whitelist validation, page pinning and TLB/cache maintenance;
 *     (4) per-job fence/cancel/timeout and in-flight drain on unmap/reset;
 *     (5) VLR/FIFO ring and command submit objects with pipe/context/fence
 *         (0x80 init, 0x2000..0x2030 ring registers are not exposed by v0.1);
 *     (6) global DEVICE_CLAIM/IRQ ownership, coexistence/arbitration with the
 *         original AppleD5500 driver and multi-pipe IRQ mapping;
 *     (7) kernel-side firmware integrity verification and permission codes;
 *     (8) IOSurface pixel format/secure/tile/usage fields and non-contiguous
 *         plane segments.
 *   A v0.2 minor extension (bumping CINEBRIDGE_ABI_VERSION_MINOR) is REQUIRED
 *   for any real XNU bridge and must be defined after the KG0/M0 offline ABI
 *   extraction and independent-device empty-shell gate (KG1) close.  Until
 *   then: NO new host-mock/bridge features may be added to v0.1, and no real
 *   kext/driver may be implemented against v0.1 alone.  Also unresolved:
 *   device ownership/coexistence with AppleD5500 (both match
 *   AppleARMIODevice + vxd,s5l8920x), and the PMGR/provider power method.
 * ============================================================================
 *
 * ============================================================================
 * WHAT THIS FILE IS (AND IS NOT)
 * ============================================================================
 *   IS:
 *     - A host-compilable (C11, also valid C++) interface contract for the
 *       minimal kernel-bridge operations required by the P2 independent
 *       A10X / D5500 HEVC prototype:
 *         (a) device power-on / reset / version identification
 *         (b) coherent DMA buffer allocate / free / map to device-visible IOVA
 *         (c) IOSurface map / unmap returning device-visible IOVA + sizes
 *         (d) MTX kick + IRQ / asynchronous completion notification
 *       plus client open/close and an exact-size request/response dispatch
 *       table that can later be mirrored 1:1 by a real IOUserClient.
 *     - Pure fixed-width integer structs, opaque 64-bit handles, status codes,
 *       inline boundary-validation helpers and a host-side ops vtable.
 *
 *   IS NOT:
 *     - It is NOT a XNU kernel header, NOT an IOKit header, NOT a driver, and
 *       contains NO IOKit / Mach / BSD types, NO MMIO code, NO firmware, NO
 *       loadable kext and NO bootable kernel.  Real IOKit class/method names
 *       appear ONLY in comments and in docs/kernel-bridge.md, always marked
 *       [UNCONFIRMED] where this offline campaign could not verify them.
 *     - Passing the host mock self-test does NOT prove any hardware, XNU,
 *       DART, GART, IOSurface or firmware behaviour.  The test backend is a
 *       host simulation only (never "hardware decoding").
 *     - It is NOT a frozen real-kernel ABI; see STATUS above.
 *
 * ============================================================================
 * EVIDENCE LABELS (aligned with P0 / P1.x / sibling cinehevc.h)
 * ============================================================================
 *   [VERIFIED]    reproduced locally in this session or in P1.1/P1.2/P1.3
 *                 evidence files (disassembly, kext bytes, protocol model).
 *   [EXTERNAL]    external-public source / vendor docs only; not reproduced.
 *   [INFERRED]    reasonable inference from verified facts.
 *   [HYPOTHESIS]  plausible but untested.
 *   [UNCONFIRMED] insufficient evidence; MUST NOT be treated as protocol truth.
 *   [BLOCKED]     cannot be checked in this offline, no-device campaign.
 *   [NOT RUN]     not executed (no device, no kernel build, no signing).
 *
 * The contract itself is a design artifact [HYPOTHESIS] until a real
 * implementation on an independent experimental device validates it.
 *
 * ============================================================================
 * LAYERING
 * ============================================================================
 *   User-space HEVC Host / protocol engine (libcinehevc)
 *        |
 *        v  (this header; logical request/response + event records)
 *   Bridge implementation (two mutually exclusive kinds):
 *     - host mock / simulation (tests only; no hardware; offline)
 *     - real XNU/IOKit kernel bridge (NOT implemented here; see
 *       docs/kernel-bridge.md sections 4-8, 14 for dependency list, public
 *       vs closed-source APIs, v0.2 required extensions, KG0-M5 gates,
 *       toolchain notes and minimum device experiments)
 *
 *   In a real kernel implementation each CINEBRIDGE_OP_* maps to one
 *   IOExternalMethodDispatch entry with checkScalarInputCount = 0,
 *   checkScalarOutputCount = 0 and exact checkStructureInputSize /
 *   checkStructureOutputSize equal to sizeof(the request/response struct).
 *   That 5-field dispatch layout is [VERIFIED] in public xnu-3789.70.16
 *   iokit/IOKit/IOUserClient.h:154-163.  The numeric opcodes and struct sizes
 *   below are NEW P2 prototype ABI; they are NOT the 9-selector
 *   AppleD5500UserClient ABI (selector 0..8; iOS 10.3.3 selector 0 is
 *   0x100/0x40, iOS 11.4.1 is 0x100/0x48 [VERIFIED local P1.1]).
 *
 * ============================================================================
 * ABI / PORTABILITY RULES (v0.1 OFFLINE SIMULATION FREEZE SCOPE ONLY)
 * ============================================================================
 *   - C11 and C++11+, no headers other than <stddef.h> and <stdint.h>.
 *   - No pointers, no enum-typed fields in request/response structs: every
 *     field is uint8/16/32/64 or int32.  Enum constants below are stored in
 *     uint32_t fields.  The only pointer in the header is the host-side
 *     cinebridge_ops::context and typed wrapper parameters, which are NEVER
 *     copied across the kernel/user boundary.
 *   - Every request/response starts with a header whose first field is
 *     struct_size.  Callers set struct_size = sizeof(the struct) and
 *     abi_major/abi_minor to the constants below.  This ABI accepts exact
 *     struct sizes only (no smaller/larger structs); future growth must
 *     consume reserved fields or bump CINEBRIDGE_ABI_VERSION_MINOR.
 *   - Requests MUST zero all reserved fields and reserved[] arrays; receivers
 *     reject non-zero reserved values with CINEBRIDGE_ERR_INVALID_ARGUMENT.
 *     Responses are fully zero-filled by the implementation before population
 *     so no uninitialized kernel memory can leak.
 *   - Handles are opaque 64-bit values encoding class tag | generation | slot.
 *     They are scoped to one client and one device_generation.  Any handle
 *     from another client, a closed client, a superseded slot generation, or
 *     a device generation invalidated by reset/power-off is rejected.
 *   - Alignment of all structs is natural (max member alignment 8); static
 *     assertions at the end of this header freeze every public struct size
 *     for the offline simulation only.
 *   - Host inline wrappers perform convenience pre-validation ONLY.  A real
 *     kernel bridge MUST repeat every check on the untrusted user-space input
 *     before acting (user-space wrappers are not a security boundary).
 *   - NO user-space (EL0) construction of GART/inner-MMU page tables or PTEs
 *     is permitted by this contract; if such data is accepted it MUST be
 *     validated by EL1 against a physical-address whitelist and page pinning
 *     (v0.2 extension; see STATUS above).  Until the v0.2 contract and
 *     independent-device fault-injection gates exist, do not claim
 *     user-space crash isolation.
 */

#ifndef CINEBRIDGE_CINEBRIDGE_CONTRACT_H
#define CINEBRIDGE_CINEBRIDGE_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* 1. Version, limits and protocol constants                                 */
/* ------------------------------------------------------------------------- */

#define CINEBRIDGE_ABI_VERSION_MAJOR 0u
#define CINEBRIDGE_ABI_VERSION_MINOR 1u
#define CINEBRIDGE_ABI_VERSION_PATCH 0u
#define CINEBRIDGE_ABI_VERSION \
    ((uint32_t)(((CINEBRIDGE_ABI_VERSION_MAJOR) << 16) | \
                ((CINEBRIDGE_ABI_VERSION_MINOR) << 8) | \
                (CINEBRIDGE_ABI_VERSION_PATCH)))

/*
 * Contract status markers (machine-checkable; see STATUS banner above).
 * v0.1 is an offline Host/Mock simulation contract only.  A real XNU bridge
 * requires v0.2 minor extension after KG0/M0 and KG1 gates; DO NOT implement
 * a loadable driver against v0.1 alone.
 */
#define CINEBRIDGE_CONTRACT_REAL_BRIDGE_STATUS "INSUFFICIENT_FOR_REAL_BRIDGE"
#define CINEBRIDGE_CONTRACT_INSUFFICIENT_FOR_REAL_BRIDGE 1
#define CINEBRIDGE_CONTRACT_REQUIRED_MINOR 2u
#define CINEBRIDGE_CONTRACT_FREEZE_SCOPE "P2_OFFLINE_HOST_MOCK_SIMULATION_ONLY"
#define CINEBRIDGE_CONTRACT_V02_REQUIRED_FEATURES \
    "permission/entitlement; firmware load/verify/start+PM suspend/resume; " \
    "multi-segment/cache-sync/TLB/inner-page-table (EL1-owned); " \
    "per-job fence/cancel/timeout; VLR/FIFO command submit; " \
    "DEVICE_CLAIM/IRQ ownership+multi-pipe; kernel-side firmware verify; " \
    "IOSurface format/plane segments"

/* Handle sentinel.  A real handle is never zero. */
#define CINEBRIDGE_HANDLE_INVALID UINT64_C(0)

/* Handle class tags stored in bits 63..48 of a handle. */
#define CINEBRIDGE_HANDLE_CLASS_CLIENT     UINT16_C(0xCB01)
#define CINEBRIDGE_HANDLE_CLASS_DMA        UINT16_C(0xCB02)
#define CINEBRIDGE_HANDLE_CLASS_DMA_MAP    UINT16_C(0xCB03)
#define CINEBRIDGE_HANDLE_CLASS_SURF_MAP   UINT16_C(0xCB04)
#define CINEBRIDGE_HANDLE_CLASS_IRQ        UINT16_C(0xCB05)

/*
 * Sizing and quota bounds.
 *
 * CINEBRIDGE_DMA_MAX_ALLOC_BYTES = 0x06400000 (100 MiB) mirrors the local
 * AppleD5500 135.4.0 / 165.3.0 allocateKernelMemoryInternal bound:
 *   iOS 10.3.3 0xfffffff006783ddc..e8  mov w8,#0x6400000 ; movk w8,#0x1 ; cmp x25,x8 ; b.lo
 *   iOS 11.4.1 0xfffffff006793e30..3c  mov w8,#0x1 ; movk w8,#0x640,lsl#16 ; cmp x24,x8 ; b.lo
 * i.e. size <= 0x6400000 is accepted, size >= 0x6400001 is rejected
 * [VERIFIED local disassembly].  The per-client total, buffer count,
 * surface quota and alignment cap are P2 prototype quotas [HYPOTHESIS], not
 * AppleD5500 limits.
 */
#define CINEBRIDGE_PAGE_SIZE_MIN               UINT32_C(4096)
#define CINEBRIDGE_PAGE_SIZE_MAX               UINT32_C(65536)
#define CINEBRIDGE_IOVA_BITS_MAX               UINT32_C(32)
#define CINEBRIDGE_DMA_MAX_ALLOC_BYTES         UINT64_C(0x0000000006400000)
#define CINEBRIDGE_DMA_MAX_ALIGNMENT           UINT64_C(0x0000000000100000)
#define CINEBRIDGE_DMA_MAX_CLIENT_BYTES        UINT64_C(0x0000000010000000)
#define CINEBRIDGE_DMA_MAX_BUFFERS             UINT32_C(64)
#define CINEBRIDGE_SURFACE_MAX_PLANES          UINT32_C(4)
#define CINEBRIDGE_SURFACE_MAX_BYTES           UINT64_C(0x0000000004000000)
#define CINEBRIDGE_SURFACE_MAX_MAPS            UINT32_C(64)
#define CINEBRIDGE_IRQ_BIT20                   UINT32_C(0x00100000)
#define CINEBRIDGE_IRQ_SUPPORTED_MASK          UINT32_C(0x00100000)
#define CINEBRIDGE_IRQ_QUEUE_MIN               UINT32_C(16)
#define CINEBRIDGE_IRQ_QUEUE_MAX               UINT32_C(4096)
#define CINEBRIDGE_IRQ_QUEUE_DEFAULT           UINT32_C(256)
#define CINEBRIDGE_MAX_EVENTS_PER_DEQUEUE      UINT32_C(8)
#define CINEBRIDGE_DEVICE_TIMEOUT_DEFAULT_MS   UINT32_C(2000)
#define CINEBRIDGE_DEVICE_TIMEOUT_MAX_MS       UINT32_C(60000)

/*
 * MTX kick whitelist [VERIFIED local P1.2/P1.3 evidence]:
 *   - 0x88 = 1 : MTX doorbell written by AppleD5500 SendMessage after pushing
 *                FIFO words (0x679f854 / 0x678b874 families) [VERIFIED].
 *   - 0x200 = 1: core start write in LoadFirmwareAndStartCore (0x6795874 /
 *                0x6785830 family) [VERIFIED].
 * Arbitrary caller-supplied register offsets/values are deliberately NOT
 * exposed by this contract (least privilege, prevents register-write abuse
 * and interrupt-storm triggering) [INFERRED design decision].
 */
#define CINEBRIDGE_KICK_MMIO_DOORBELL          UINT32_C(0x88)
#define CINEBRIDGE_KICK_MMIO_DOORBELL_VALUE    UINT32_C(1)
#define CINEBRIDGE_KICK_MMIO_FW_START          UINT32_C(0x200)
#define CINEBRIDGE_KICK_MMIO_FW_START_VALUE    UINT32_C(1)

/*
 * Firmware message classification result codes observed in local
 * AppleD5500 ProcessFWMessages (0x67a0080 / 0x678c09c family):
 *   0xC0 completion -> 0x100; 0xC7 panic -> 0x8010; other/unknown -> 0x10
 *   (0xE0 falls in the unrecognized range, not a signature selector)
 * [VERIFIED local P1.2/P1.3; message semantics beyond classification U].
 */
#define CINEBRIDGE_FW_RESULT_COMPLETION        UINT32_C(0x00000100)
#define CINEBRIDGE_FW_RESULT_PANIC             UINT32_C(0x00008010)
#define CINEBRIDGE_FW_RESULT_UNKNOWN           UINT32_C(0x00000010)

/* ------------------------------------------------------------------------- */
/* 2. Enumerations (stored in uint32_t struct fields)                        */
/* ------------------------------------------------------------------------- */

typedef enum cinebridge_status {
    /* Non-error positive values */
    CINEBRIDGE_OK                        = 0,
    CINEBRIDGE_PENDING                   = 1,  /* async op accepted, not complete */
    CINEBRIDGE_NO_EVENT                  = 2,  /* reserved non-error poll code; EVENT_DEQUEUE returns OK + event_count=0 */

    /* Errors (negative) */
    CINEBRIDGE_ERR_INVALID_ARGUMENT      = -1,  /* NULL, bad enum, non-zero reserved */
    CINEBRIDGE_ERR_BAD_ABI               = -2,  /* unsupported abi major/minor */
    CINEBRIDGE_ERR_BAD_STRUCT_SIZE       = -3,  /* struct_size != exact expected size */
    CINEBRIDGE_ERR_INVALID_HANDLE        = -4,  /* wrong class/owner/never valid */
    CINEBRIDGE_ERR_STALE_HANDLE          = -5,  /* freed/closed/reset/superseded */
    CINEBRIDGE_ERR_BAD_STATE             = -6,  /* op illegal in current state */
    CINEBRIDGE_ERR_NOT_POWERED           = -7,  /* device is not READY */
    CINEBRIDGE_ERR_ALIGNMENT             = -8,  /* misaligned size/offset/iova/align */
    CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE     = -9,  /* 0, overflow, or > quota/limit */
    CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE  = -10, /* IOVA width/range violation */
    CINEBRIDGE_ERR_QUOTA_EXCEEDED        = -11, /* per-client total/table quota */
    CINEBRIDGE_ERR_SURFACE_NOT_FOUND     = -12, /* IOSurfaceID lookup failed */
    CINEBRIDGE_ERR_SURFACE_NOT_OWNED     = -13, /* surface not owned by caller */
    CINEBRIDGE_ERR_MAP_IN_USE            = -14, /* free/unmap while still mapped */
    CINEBRIDGE_ERR_NOT_MAPPED            = -15, /* unmapped buffer state */
    CINEBRIDGE_ERR_KICK_NOT_ALLOWED      = -16, /* offset/value not whitelisted */
    CINEBRIDGE_ERR_IRQ_NOT_ARMED         = -17, /* kick/dequeue needs armed IRQ */
    CINEBRIDGE_ERR_QUEUE_FULL            = -18, /* event/kick queue capacity hit */
    CINEBRIDGE_ERR_QUEUE_OVERFLOW        = -19, /* sticky IRQ event overflow */
    CINEBRIDGE_ERR_SEQ_MISMATCH          = -20, /* expected_kick_seq mismatch */
    CINEBRIDGE_ERR_TIMEOUT               = -21, /* bounded wait expired */
    CINEBRIDGE_ERR_IO                    = -22, /* MMIO/DMA/bus access fault */
    CINEBRIDGE_ERR_FAULTED               = -23, /* device faulted; reset required */
    CINEBRIDGE_ERR_UNSUPPORTED           = -24, /* valid but unsupported request */
    CINEBRIDGE_ERR_NOT_IMPLEMENTED       = -25, /* reserved for future op */
    CINEBRIDGE_ERR_NO_MEMORY             = -26, /* host/kernel allocation failed */
    CINEBRIDGE_ERR_INTERNAL              = -27  /* contract-invariant failure */
} cinebridge_status;

typedef enum cinebridge_opcode {
    CINEBRIDGE_OP_CLIENT_OPEN      = 1u,
    CINEBRIDGE_OP_CLIENT_CLOSE     = 2u,
    CINEBRIDGE_OP_DEVICE_CONTROL   = 3u,  /* (a) identify/power-on/reset/power-off */
    CINEBRIDGE_OP_DMA_ALLOC        = 4u,  /* (b) allocate coherent DMA buffer */
    CINEBRIDGE_OP_DMA_MAP          = 5u,  /* (b) map buffer -> device IOVA */
    CINEBRIDGE_OP_DMA_UNMAP        = 6u,  /* (b) remove IOVA mapping */
    CINEBRIDGE_OP_DMA_FREE         = 7u,  /* (b) free DMA buffer */
    CINEBRIDGE_OP_SURFACE_MAP      = 8u,  /* (c) map IOSurface -> IOVA/planes */
    CINEBRIDGE_OP_SURFACE_UNMAP    = 9u,  /* (c) release surface mapping */
    CINEBRIDGE_OP_IRQ_ARM          = 10u, /* (d) arm completion event queue */
    CINEBRIDGE_OP_IRQ_DISARM       = 11u, /* (d) disarm and drop queue */
    CINEBRIDGE_OP_MTX_KICK         = 12u, /* (d) whitelisted MTX kick */
    CINEBRIDGE_OP_EVENT_DEQUEUE    = 13u  /* (d) dequeue IRQ/FW events */
} cinebridge_opcode;

typedef enum cinebridge_failed_stage {
    CINEBRIDGE_STAGE_NONE     = 0u,
    CINEBRIDGE_STAGE_VALIDATE = 1u, /* header/args/reserved/range */
    CINEBRIDGE_STAGE_LOOKUP   = 2u, /* handle/owner/surface lookup */
    CINEBRIDGE_STAGE_STATE    = 3u, /* state machine check */
    CINEBRIDGE_STAGE_ALLOC    = 4u, /* buffer/slot allocation */
    CINEBRIDGE_STAGE_PIN      = 5u, /* surface pin/retain */
    CINEBRIDGE_STAGE_MAP      = 6u, /* IOVA/plane mapping */
    CINEBRIDGE_STAGE_PROGRAM  = 7u, /* MMIO/DMA programming */
    CINEBRIDGE_STAGE_COMMIT   = 8u, /* publish result */
    CINEBRIDGE_STAGE_ROLLBACK = 9u, /* failure while unwinding */
    CINEBRIDGE_STAGE_NOTIFY   = 10u,/* IRQ/async notification */
    CINEBRIDGE_STAGE_INTERNAL = 11u /* implementation returned error w/o stage */
} cinebridge_failed_stage;

typedef enum cinebridge_device_state {
    CINEBRIDGE_DEVICE_DOWN      = 0u,
    CINEBRIDGE_DEVICE_POWERING  = 1u,
    CINEBRIDGE_DEVICE_RESETTING = 2u,
    CINEBRIDGE_DEVICE_READY     = 3u,
    CINEBRIDGE_DEVICE_FAULTED   = 4u,
    CINEBRIDGE_DEVICE_CLOSED    = 5u
} cinebridge_device_state;

typedef enum cinebridge_device_action {
    CINEBRIDGE_DEVICE_ACT_IDENTIFY = 0u,
    CINEBRIDGE_DEVICE_ACT_POWER_ON = 1u,
    CINEBRIDGE_DEVICE_ACT_RESET    = 2u,
    CINEBRIDGE_DEVICE_ACT_POWER_OFF= 3u
} cinebridge_device_action;

/*
 * Meaning of the device-visible address returned by DMA_MAP / SURFACE_MAP.
 * Local evidence (docs/kernel-bridge.md section 8) shows AppleD5500
 * self-manages a GART while the Gemini report assumes external DART
 * (IODARTMapper).  The contract therefore does not bake in either meaning;
 * the implementation reports which one it uses.
 */
typedef enum cinebridge_addr_kind {
    CINEBRIDGE_ADDR_UNKNOWN           = 0u,
    CINEBRIDGE_ADDR_DART_IOVA         = 1u, /* external IOMMU/DART IOVA [UNCONFIRMED] */
    CINEBRIDGE_ADDR_GART_DEVICE_VA    = 2u, /* device-internal GART VA [local GART evidence] */
    CINEBRIDGE_ADDR_PHYSICAL_IDENTITY = 3u  /* raw physical address, no translation */
} cinebridge_addr_kind;

/* Capability bits reported by IDENTIFY / OPEN. */
#define CINEBRIDGE_CAP_DMA_BUFFERS      (UINT32_C(1) << 0)
#define CINEBRIDGE_CAP_SURFACE_MAPPING  (UINT32_C(1) << 1)
#define CINEBRIDGE_CAP_IRQ_BIT20        (UINT32_C(1) << 2)
#define CINEBRIDGE_CAP_ASYNC_NOTIFY     (UINT32_C(1) << 3)
#define CINEBRIDGE_CAP_PHYS_ADDR        (UINT32_C(1) << 4)
#define CINEBRIDGE_CAP_DART_TRANSLATION (UINT32_C(1) << 5)
#define CINEBRIDGE_CAP_GART_TRANSLATION (UINT32_C(1) << 6)

/* Request flags. */
#define CINEBRIDGE_MAP_FLAG_READ              (UINT32_C(1) << 0)
#define CINEBRIDGE_MAP_FLAG_WRITE             (UINT32_C(1) << 1)
#define CINEBRIDGE_MAP_FLAG_ALLOWED_BITS      (CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE)

#define CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS   (UINT32_C(1) << 0) /* request; may fail UNSUPPORTED */
#define CINEBRIDGE_DMA_FLAG_ZERO_ON_ALLOC     (UINT32_C(1) << 1) /* zero buffer before return */
#define CINEBRIDGE_DMA_FLAG_ALLOWED_BITS \
    (CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS | CINEBRIDGE_DMA_FLAG_ZERO_ON_ALLOC)

#define CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION (UINT32_C(1) << 0)
#define CINEBRIDGE_KICK_FLAG_ALLOWED_BITS      CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION

#define CINEBRIDGE_IRQ_MODE_QUEUE_ONLY         UINT32_C(0)
#define CINEBRIDGE_IRQ_MODE_QUEUE_AND_NOTIFY   UINT32_C(1)

/* Event kinds delivered through EVENT_DEQUEUE. */
typedef enum cinebridge_event_kind {
    CINEBRIDGE_EVENT_NONE           = 0u,
    CINEBRIDGE_EVENT_IRQ_STATUS     = 1u, /* raw IRQ observed, BIT20 status */
    CINEBRIDGE_EVENT_FW_COMPLETION  = 2u, /* firmware 0xC0 */
    CINEBRIDGE_EVENT_FW_ERROR       = 3u, /* firmware 0xC6..0xE4 masked errors */
    CINEBRIDGE_EVENT_FW_PANIC       = 4u, /* firmware 0xC7 */
    CINEBRIDGE_EVENT_FW_UNKNOWN     = 5u, /* unrecognized message incl. 0xE0 */
    CINEBRIDGE_EVENT_TIMEOUT        = 6u,
    CINEBRIDGE_EVENT_QUEUE_OVERFLOW = 7u, /* loss marker; reset/re-arm required */
    CINEBRIDGE_EVENT_DEVICE_FAULT   = 8u
} cinebridge_event_kind;

typedef enum cinebridge_kick_kind {
    CINEBRIDGE_KICK_NONE         = 0u,
    CINEBRIDGE_KICK_MTX_DOORBELL = 1u, /* whitelist -> offset 0x88, value 1 */
    CINEBRIDGE_KICK_FW_START     = 2u  /* whitelist -> offset 0x200, value 1 */
} cinebridge_kick_kind;

/* ------------------------------------------------------------------------- */
/* 3. Common headers and handles                                             */
/* ------------------------------------------------------------------------- */

typedef struct cinebridge_req_hdr {
    uint32_t struct_size; /* sizeof containing request struct */
    uint16_t abi_major;   /* CINEBRIDGE_ABI_VERSION_MAJOR */
    uint16_t abi_minor;   /* <= CINEBRIDGE_ABI_VERSION_MINOR */
    uint32_t opcode;      /* CINEBRIDGE_OP_* */
    uint32_t flags;       /* per-op flags, defined by the specific struct */
    uint32_t seq;         /* client-chosen request sequence (echoed) */
    uint32_t reserved0;   /* MUST be 0 */
} cinebridge_req_hdr;

typedef struct cinebridge_resp_hdr {
    uint32_t struct_size; /* sizeof containing response struct */
    uint16_t abi_major;
    uint16_t abi_minor;
    uint32_t opcode;
    uint32_t flags;       /* per-op response flags (0 unless defined) */
    uint32_t seq;         /* echo of request seq */
    int32_t  status;      /* cinebridge_status of this call */
    uint32_t failed_stage;/* cinebridge_failed_stage when status < 0 */
    uint32_t reserved0;   /* 0 */
    uint32_t reserved1;   /* 0 */
    uint64_t device_generation; /* incremented on every reset/power cycle */
} cinebridge_resp_hdr;

/* Opaque handle helpers: class (16) | generation (16) | slot (32). */
static inline uint64_t cinebridge_handle_make(uint16_t handle_class,
                                              uint16_t generation,
                                              uint32_t slot)
{
    return ((uint64_t)handle_class << 48) |
           ((uint64_t)generation << 32) |
           (uint64_t)slot;
}

static inline uint16_t cinebridge_handle_class(uint64_t handle)
{
    return (uint16_t)((handle >> 48) & UINT64_C(0xFFFF));
}

static inline uint16_t cinebridge_handle_generation(uint64_t handle)
{
    return (uint16_t)((handle >> 32) & UINT64_C(0xFFFF));
}

static inline uint32_t cinebridge_handle_slot(uint64_t handle)
{
    return (uint32_t)(handle & UINT64_C(0xFFFFFFFF));
}

static inline int cinebridge_handle_is_valid(uint64_t handle,
                                             uint16_t expected_class)
{
    return handle != CINEBRIDGE_HANDLE_INVALID &&
           cinebridge_handle_class(handle) == expected_class &&
           cinebridge_handle_generation(handle) != 0u;
}

/* ------------------------------------------------------------------------- */
/* 4. (a) Device identification / power / reset                              */
/* ------------------------------------------------------------------------- */

typedef struct cinebridge_device_identity {
    uint32_t device_type;        /* ADT /arm-io/vxd vxd-version value; T8011 expected 10 [EXTERNAL/UNCONFIRMED] */
    uint32_t device_state;       /* cinebridge_device_state */
    uint32_t soc_chip_id;        /* e.g. 0x8011 for T8011 [VERIFIED BuildManifest]; 0 if not exposed */
    uint32_t core_id;            /* ID register candidate 0x630 [UNCONFIRMED which of 0x630/0x640] */
    uint32_t core_rev;           /* version register candidate 0x640 [UNCONFIRMED] */
    uint32_t pipe_count;         /* number of VXD pixel pipes (T8011 expected 2 [EXTERNAL]) */
    uint32_t fw_id;              /* DEVA descriptor id: target .14 = 0x9c92d132; historical .10 = 0x111b4f77 [VERIFIED] */
    uint32_t fw_size;            /* DEVA image bytes: target .14 = 97944; historical .10 = 97556 [VERIFIED] */
    uint32_t fw_min_mtx_mem;     /* descriptor min_mtx_mem: target .14 = 0xa1a0; historical .10 = 0xa020 [VERIFIED] */
    uint32_t mtx_memory_size;    /* CoreInit formula from reg 0x500 [formula VERIFIED; runtime value UNCONFIRMED] */
    uint32_t page_size;          /* CPU/kernel page size backing buffers (4096 or 16384) */
    uint32_t iova_bits;          /* device-visible address width, <= 32 per contract */
    uint32_t addr_kind;          /* cinebridge_addr_kind */
    uint32_t capability_flags;   /* CINEBRIDGE_CAP_* */
    uint32_t irq_supported_mask; /* CINEBRIDGE_IRQ_SUPPORTED_MASK (BIT20) */
    uint32_t reserved0;          /* MUST be 0 (completes 16 x uint32 = 64 B) */
} cinebridge_device_identity;

typedef struct cinebridge_device_control_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint32_t action;        /* cinebridge_device_action */
    uint32_t control_flags; /* MUST be 0 for this ABI */
    uint32_t timeout_ms;    /* 0 => default 2000; else 1..60000 */
    uint32_t reserved0;     /* MUST be 0 */
    uint64_t reserved[4];   /* MUST be 0 */
} cinebridge_device_control_req;

typedef struct cinebridge_device_control_resp {
    cinebridge_resp_hdr hdr;
    cinebridge_device_identity identity;
    uint32_t power_domain_mask; /* opaque impl-defined domains enabled; 0 unknown */
    uint32_t clock_mask;        /* opaque impl-defined clocks enabled; 0 unknown */
    uint32_t reset_count;       /* resets completed on this device instance */
    uint32_t reserved0;
    uint64_t reserved[2];
} cinebridge_device_control_resp;

/* ------------------------------------------------------------------------- */
/* 5. (b) Coherent DMA buffer allocate / map / unmap / free                  */
/* ------------------------------------------------------------------------- */

typedef struct cinebridge_dma_alloc_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint64_t size;       /* requested bytes; rounded up to page_size internally */
    uint64_t alignment;  /* 0 => page_size; else power of two in [page_size, 1 MiB] */
    uint32_t dma_flags;  /* CINEBRIDGE_DMA_FLAG_* */
    uint32_t reserved0;  /* MUST be 0 */
    uint64_t reserved[2];
} cinebridge_dma_alloc_req;

typedef struct cinebridge_dma_alloc_resp {
    cinebridge_resp_hdr hdr;
    uint64_t buffer_handle; /* class DMA; 0 on failure */
    uint64_t alloc_size;    /* page-rounded size actually allocated */
    uint64_t alignment;     /* effective alignment */
    uint64_t user_va;       /* opaque CPU-visible mapping token/address; see note below */
    uint32_t page_size;     /* page size used for rounding */
    uint32_t dma_flags;     /* granted flags (subset of requested) */
    uint64_t reserved[2];
} cinebridge_dma_alloc_resp;

/*
 * user_va note: in a real kernel bridge this is the caller-task mapping
 * address returned by IOMemoryDescriptor::createMappingInTask (signature
 * [VERIFIED] in public xnu-3789.70.16 IOMemoryDescriptor.h).  In the host
 * mock it is a synthetic non-zero token and MUST NOT be dereferenced.  The
 * contract never accepts a user_va as input and never dereferences it.
 */

typedef struct cinebridge_dma_map_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint64_t buffer_handle; /* class DMA */
    uint64_t offset;        /* page-aligned offset into buffer */
    uint64_t length;        /* 0 => alloc_size - offset; else page-aligned, > 0 */
    uint32_t map_flags;     /* READ and/or WRITE, no other bits */
    uint32_t reserved0;     /* MUST be 0 */
    uint64_t reserved[2];
} cinebridge_dma_map_req;

typedef struct cinebridge_dma_map_resp {
    cinebridge_resp_hdr hdr;
    uint64_t mapping_handle; /* class DMA_MAP; 0 on failure */
    uint64_t buffer_handle;
    uint64_t iova;           /* device-visible address; non-zero, page aligned, < 2^iova_bits */
    uint64_t length;         /* mapped bytes */
    uint64_t phys_addr;      /* first PA if identity/physical contiguous, else 0 */
    uint32_t addr_kind;      /* cinebridge_addr_kind actually used */
    uint32_t segment_count;  /* MUST be 1 on success (single contiguous device range) */
    uint64_t reserved[2];
} cinebridge_dma_map_resp;

typedef struct cinebridge_dma_unmap_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint64_t mapping_handle; /* class DMA_MAP; invalidated on success */
    uint64_t reserved[2];
} cinebridge_dma_unmap_req;

typedef struct cinebridge_dma_unmap_resp {
    cinebridge_resp_hdr hdr;
    uint64_t mapping_handle; /* echo of the invalidated handle */
    uint64_t buffer_handle;
    uint64_t iova;           /* IOVA removed (informational) */
    uint64_t length;
    uint64_t reserved[2];
} cinebridge_dma_unmap_resp;

typedef struct cinebridge_dma_free_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint64_t buffer_handle; /* class DMA; must not be mapped */
    uint64_t reserved[2];
} cinebridge_dma_free_req;

typedef struct cinebridge_dma_free_resp {
    cinebridge_resp_hdr hdr;
    uint64_t buffer_handle; /* echo of the invalidated handle */
    uint64_t released_bytes;
    uint64_t reserved[2];
} cinebridge_dma_free_resp;

/* ------------------------------------------------------------------------- */
/* 6. (c) IOSurface map / unmap                                              */
/* ------------------------------------------------------------------------- */

typedef struct cinebridge_plane {
    uint64_t iova;        /* device-visible address for this plane; non-zero, page aligned */
    uint64_t size;        /* plane byte size; > 0 */
    uint64_t offset;      /* offset within surface (informational); offset+size <= total_bytes */
    uint32_t stride;      /* bytes per row if known; 0 = unspecified */
    uint32_t width;       /* pixels if known; 0 = unspecified */
    uint32_t height;      /* pixels if known; 0 = unspecified */
    uint32_t plane_index; /* 0-based, must equal array index */
} cinebridge_plane;

typedef struct cinebridge_surface_map_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint32_t surface_id; /* IOSurfaceID; MUST be non-zero */
    uint32_t map_flags;  /* READ and/or WRITE, no other bits */
    uint64_t reserved[2];
} cinebridge_surface_map_req;

typedef struct cinebridge_surface_map_resp {
    cinebridge_resp_hdr hdr;
    uint64_t mapping_handle; /* class SURF_MAP; 0 on failure */
    uint32_t surface_id;
    uint32_t plane_count;    /* 1..CINEBRIDGE_SURFACE_MAX_PLANES on success */
    uint32_t addr_kind;      /* cinebridge_addr_kind actually used */
    uint32_t map_flags;      /* granted flags */
    uint64_t total_bytes;    /* > 0 and <= CINEBRIDGE_SURFACE_MAX_BYTES */
    cinebridge_plane planes[CINEBRIDGE_SURFACE_MAX_PLANES];
    uint64_t reserved[2];
} cinebridge_surface_map_resp;

typedef struct cinebridge_surface_unmap_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint64_t mapping_handle; /* class SURF_MAP; invalidated on success */
    uint64_t reserved[2];
} cinebridge_surface_unmap_req;

typedef struct cinebridge_surface_unmap_resp {
    cinebridge_resp_hdr hdr;
    uint64_t mapping_handle;
    uint32_t surface_id;
    uint32_t reserved0;
    uint64_t total_bytes;
    uint64_t reserved[2];
} cinebridge_surface_unmap_resp;

/* ------------------------------------------------------------------------- */
/* 7. (d) IRQ arm/disarm, MTX kick, asynchronous completion events           */
/* ------------------------------------------------------------------------- */

typedef struct cinebridge_irq_arm_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint32_t mode;        /* CINEBRIDGE_IRQ_MODE_* */
    uint32_t irq_mask;    /* subset of CINEBRIDGE_IRQ_SUPPORTED_MASK; non-zero */
    uint32_t queue_depth; /* 0 => default 256; else power of two in [16, 4096] */
    uint32_t arm_flags;   /* MUST be 0 for this ABI */
    uint64_t reserved[2];
} cinebridge_irq_arm_req;

typedef struct cinebridge_irq_arm_resp {
    cinebridge_resp_hdr hdr;
    uint64_t irq_handle; /* class IRQ; 0 on failure */
    uint32_t mode;
    uint32_t armed_mask;
    uint32_t queue_depth;
    uint32_t reserved0;
    uint64_t reserved[2];
} cinebridge_irq_arm_resp;

typedef struct cinebridge_irq_disarm_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint64_t irq_handle; /* class IRQ; invalidated on success */
    uint64_t reserved[2];
} cinebridge_irq_disarm_req;

typedef struct cinebridge_irq_disarm_resp {
    cinebridge_resp_hdr hdr;
    uint64_t irq_handle;
    uint32_t dropped_events;
    uint32_t reserved0;
    uint64_t reserved[2];
} cinebridge_irq_disarm_resp;

typedef struct cinebridge_mtx_kick_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint64_t irq_handle;    /* class IRQ; MUST be armed and owned by client */
    uint64_t job_token;     /* opaque client token echoed in completion events */
    uint32_t kick_kind;     /* CINEBRIDGE_KICK_MTX_DOORBELL or _FW_START */
    uint32_t kick_flags;    /* CINEBRIDGE_KICK_FLAG_* */
    uint32_t expected_kick_seq; /* 0 => auto; else MUST equal next kick seq */
    uint32_t reserved0;     /* MUST be 0 */
    uint64_t reserved[2];
} cinebridge_mtx_kick_req;

/*
 * The kick request carries NO register offset and NO value.  The actual
 * (offset, value) pair is resolved exclusively through the fixed whitelist
 * (cinebridge_kick_resolve) and echoed in the response.
 */
typedef struct cinebridge_mtx_kick_resp {
    cinebridge_resp_hdr hdr;
    uint64_t kick_seq;   /* bridge-assigned monotonic kick sequence (starts at 1) */
    uint64_t job_token;  /* echo of request job_token */
    uint32_t mmio_offset;/* whitelisted offset programmed (0x88 or 0x200) */
    uint32_t mmio_value; /* whitelisted value written (1) */
    uint32_t outstanding_kicks; /* kicks issued minus completion events observed */
    uint32_t reserved0;
    uint64_t reserved[2];
} cinebridge_mtx_kick_resp;

typedef struct cinebridge_event {
    uint64_t event_seq;  /* bridge-assigned monotonic event sequence (starts at 1) */
    uint64_t kick_seq;   /* kick that caused this event, 0 if unsolicited */
    uint64_t job_token;  /* token from that kick, 0 if unsolicited */
    uint64_t timestamp_ns; /* monotonic timestamp at observation */
    uint32_t kind;       /* cinebridge_event_kind */
    uint32_t irq_status; /* observed 0x410 status value (0 if N/A) */
    uint32_t irq_clear;  /* value written to 0x414 (0x00100000) when cleared */
    uint32_t fw_msg_id;  /* firmware message id byte (0xC0/0xC6/0xC7/0xD1../0xE0) */
    uint32_t fw_flags;   /* 0xC0 flags word (msg+8) or 0 */
    uint32_t result_code;/* 0x100/0x8010/0x10 per firmware classification, 0.. */
    uint32_t fw_result;  /* message status word if present, else 0 */
    uint32_t reserved0;  /* 0 */
    uint64_t reserved[2];/* 0 */
} cinebridge_event;

typedef struct cinebridge_event_dequeue_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle;
    uint64_t irq_handle;    /* class IRQ; MUST be armed and owned by client */
    uint32_t max_events;    /* 1..CINEBRIDGE_MAX_EVENTS_PER_DEQUEUE */
    uint32_t dequeue_flags; /* MUST be 0 for this ABI */
    uint64_t reserved[2];
} cinebridge_event_dequeue_req;

typedef struct cinebridge_event_dequeue_resp {
    cinebridge_resp_hdr hdr;
    uint32_t event_count;    /* 0..max_events */
    uint32_t pending_events; /* events still queued after this dequeue */
    uint32_t queue_depth;
    uint32_t dropped_total;  /* total events lost to overflow */
    uint32_t overflow_flag;  /* 1 while an overflow marker is still queued */
    uint32_t reserved0;
    uint64_t reserved[2];
    cinebridge_event events[CINEBRIDGE_MAX_EVENTS_PER_DEQUEUE];
} cinebridge_event_dequeue_resp;

/* ------------------------------------------------------------------------- */
/* 8. Client open / close                                                    */
/* ------------------------------------------------------------------------- */

typedef struct cinebridge_open_req {
    cinebridge_req_hdr hdr;
    uint32_t client_flags; /* MUST be 0 for this ABI */
    uint32_t reserved0;    /* MUST be 0 */
    uint64_t reserved[2];
} cinebridge_open_req;

typedef struct cinebridge_open_resp {
    cinebridge_resp_hdr hdr;
    uint64_t client_handle; /* class CLIENT; 0 on failure */
    cinebridge_device_identity identity;
    uint32_t max_dma_alloc_bytes;
    uint32_t max_surface_bytes;
    uint32_t iova_bits;
    uint32_t page_size;
    uint32_t max_dma_buffers;
    uint32_t max_surface_maps;
    uint32_t max_outstanding_kicks;
    uint32_t max_queue_depth;
    uint64_t reserved[2];
} cinebridge_open_resp;

typedef struct cinebridge_close_req {
    cinebridge_req_hdr hdr;
    uint64_t client_handle; /* class CLIENT; invalidated on success */
    uint64_t reserved[2];
} cinebridge_close_req;

typedef struct cinebridge_close_resp {
    cinebridge_resp_hdr hdr;
    uint32_t dma_buffers_freed;
    uint32_t surface_maps_unmapped;
    uint32_t irqs_disarmed;
    uint32_t events_discarded;
    uint64_t reserved[2];
} cinebridge_close_resp;

/* ------------------------------------------------------------------------- */
/* 9. Host-side ops vtable and inline validation helpers                     */
/* ------------------------------------------------------------------------- */

/*
 * Host-side dispatch vtable.  In a host mock this points at the in-process
 * simulation.  In a user-space client of a real kernel bridge this would
 * wrap IOConnectCallStructMethod; in the kernel itself the real code is an
 * IOService / IOUserClient subclass (NOT declared here; see platform doc).
 */
typedef struct cinebridge_ops {
    uint32_t struct_size; /* sizeof(cinebridge_ops) */
    uint32_t abi_version; /* CINEBRIDGE_ABI_VERSION */
    void *context;        /* host-only pointer; never crosses ABI */
    cinebridge_status (*call)(void *context,
                              uint32_t opcode,
                              const void *req,
                              uint32_t req_size,
                              void *resp,
                              uint32_t resp_size);
} cinebridge_ops;

static inline int cinebridge_is_power_of_two_u64(uint64_t v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

/* Overflow-safe round-up to power-of-two alignment. */
static inline cinebridge_status cinebridge_align_up_u64(uint64_t value,
                                                        uint64_t alignment,
                                                        uint64_t *out)
{
    uint64_t mask;
    if (out == NULL || !cinebridge_is_power_of_two_u64(alignment)) {
        return CINEBRIDGE_ERR_ALIGNMENT;
    }
    mask = alignment - 1u;
    if (value > UINT64_MAX - mask) {
        return CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE;
    }
    *out = (value + mask) & ~mask;
    return CINEBRIDGE_OK;
}

/* Validate a page-aligned subrange [offset, offset+length) of a buffer. */
static inline cinebridge_status cinebridge_validate_subrange_u64(uint64_t total_size,
                                                                 uint64_t offset,
                                                                 uint64_t length,
                                                                 uint64_t alignment,
                                                                 uint64_t *out_length)
{
    uint64_t end;
    if (out_length == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (!cinebridge_is_power_of_two_u64(alignment)) {
        return CINEBRIDGE_ERR_ALIGNMENT;
    }
    if (total_size == 0u || offset >= total_size) {
        return CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE;
    }
    if ((offset & (alignment - 1u)) != 0u) {
        return CINEBRIDGE_ERR_ALIGNMENT;
    }
    if (length == 0u) {
        if (total_size > UINT64_MAX - offset) {
            return CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE;
        }
        *out_length = total_size - offset;
        if ((*out_length & (alignment - 1u)) != 0u) {
            return CINEBRIDGE_ERR_ALIGNMENT;
        }
        return CINEBRIDGE_OK;
    }
    if ((length & (alignment - 1u)) != 0u) {
        return CINEBRIDGE_ERR_ALIGNMENT;
    }
    if (length > total_size || offset > total_size - length) {
        return CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE;
    }
    end = offset + length;
    if (end > total_size || end < offset) {
        return CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE;
    }
    *out_length = length;
    return CINEBRIDGE_OK;
}

/* Device-visible address validation: non-zero, aligned, < 2^iova_bits. */
static inline int cinebridge_iova_is_valid(uint64_t iova,
                                           uint32_t iova_bits,
                                           uint32_t page_size)
{
    uint64_t limit;
    if (iova == 0u || iova_bits == 0u || iova_bits > CINEBRIDGE_IOVA_BITS_MAX ||
        page_size < CINEBRIDGE_PAGE_SIZE_MIN || page_size > CINEBRIDGE_PAGE_SIZE_MAX ||
        !cinebridge_is_power_of_two_u64(page_size)) {
        return 0;
    }
    if ((iova & ((uint64_t)page_size - 1u)) != 0u) {
        return 0;
    }
    limit = (iova_bits >= 64u) ? UINT64_MAX : (UINT64_C(1) << iova_bits);
    return iova < limit;
}

/*
 * Fixed MTX kick whitelist.  Returns 1 and fills offset/value for an allowed
 * kick kind, 0 otherwise.  No caller-provided offset/value exists.
 */
static inline int cinebridge_kick_resolve(uint32_t kick_kind,
                                          uint32_t *mmio_offset,
                                          uint32_t *mmio_value)
{
    if (mmio_offset == NULL || mmio_value == NULL) {
        return 0;
    }
    switch (kick_kind) {
    case CINEBRIDGE_KICK_MTX_DOORBELL:
        *mmio_offset = CINEBRIDGE_KICK_MMIO_DOORBELL;
        *mmio_value = CINEBRIDGE_KICK_MMIO_DOORBELL_VALUE;
        return 1;
    case CINEBRIDGE_KICK_FW_START:
        *mmio_offset = CINEBRIDGE_KICK_MMIO_FW_START;
        *mmio_value = CINEBRIDGE_KICK_MMIO_FW_START_VALUE;
        return 1;
    default:
        return 0;
    }
}

/* Portable byte zeroing without <string.h>. */
static inline void cinebridge_zero_mem(void *dst, size_t n)
{
    volatile uint8_t *p = (volatile uint8_t *)dst;
    while (n-- > 0u) {
        *p++ = 0u;
    }
}

static inline int cinebridge_abi_compatible(uint16_t major, uint16_t minor)
{
    return major == (uint16_t)CINEBRIDGE_ABI_VERSION_MAJOR &&
           minor <= (uint16_t)CINEBRIDGE_ABI_VERSION_MINOR;
}

static inline cinebridge_status cinebridge_req_hdr_check(const cinebridge_req_hdr *hdr,
                                                         uint32_t expected_opcode,
                                                         uint32_t expected_size)
{
    if (hdr == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (!cinebridge_abi_compatible(hdr->abi_major, hdr->abi_minor)) {
        return CINEBRIDGE_ERR_BAD_ABI;
    }
    if (hdr->struct_size != expected_size) {
        return CINEBRIDGE_ERR_BAD_STRUCT_SIZE;
    }
    if (hdr->opcode != expected_opcode) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (hdr->reserved0 != 0u) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    return CINEBRIDGE_OK;
}

static inline cinebridge_status cinebridge_resp_hdr_check(const cinebridge_resp_hdr *hdr,
                                                          uint32_t expected_opcode,
                                                          uint32_t expected_size)
{
    if (hdr == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (!cinebridge_abi_compatible(hdr->abi_major, hdr->abi_minor)) {
        return CINEBRIDGE_ERR_BAD_ABI;
    }
    if (hdr->struct_size != expected_size) {
        return CINEBRIDGE_ERR_BAD_STRUCT_SIZE;
    }
    if (hdr->opcode != expected_opcode) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (hdr->status != (int32_t)CINEBRIDGE_OK) {
        return (cinebridge_status)hdr->status;
    }
    return CINEBRIDGE_OK;
}

/* Exact (input, output) structure sizes for each opcode. Returns 1 if known. */
static inline int cinebridge_op_io_sizes(uint32_t opcode,
                                         uint32_t *in_size,
                                         uint32_t *out_size)
{
    uint32_t in = 0u;
    uint32_t out = 0u;
    switch (opcode) {
    case CINEBRIDGE_OP_CLIENT_OPEN:
        in = (uint32_t)sizeof(cinebridge_open_req);
        out = (uint32_t)sizeof(cinebridge_open_resp);
        break;
    case CINEBRIDGE_OP_CLIENT_CLOSE:
        in = (uint32_t)sizeof(cinebridge_close_req);
        out = (uint32_t)sizeof(cinebridge_close_resp);
        break;
    case CINEBRIDGE_OP_DEVICE_CONTROL:
        in = (uint32_t)sizeof(cinebridge_device_control_req);
        out = (uint32_t)sizeof(cinebridge_device_control_resp);
        break;
    case CINEBRIDGE_OP_DMA_ALLOC:
        in = (uint32_t)sizeof(cinebridge_dma_alloc_req);
        out = (uint32_t)sizeof(cinebridge_dma_alloc_resp);
        break;
    case CINEBRIDGE_OP_DMA_MAP:
        in = (uint32_t)sizeof(cinebridge_dma_map_req);
        out = (uint32_t)sizeof(cinebridge_dma_map_resp);
        break;
    case CINEBRIDGE_OP_DMA_UNMAP:
        in = (uint32_t)sizeof(cinebridge_dma_unmap_req);
        out = (uint32_t)sizeof(cinebridge_dma_unmap_resp);
        break;
    case CINEBRIDGE_OP_DMA_FREE:
        in = (uint32_t)sizeof(cinebridge_dma_free_req);
        out = (uint32_t)sizeof(cinebridge_dma_free_resp);
        break;
    case CINEBRIDGE_OP_SURFACE_MAP:
        in = (uint32_t)sizeof(cinebridge_surface_map_req);
        out = (uint32_t)sizeof(cinebridge_surface_map_resp);
        break;
    case CINEBRIDGE_OP_SURFACE_UNMAP:
        in = (uint32_t)sizeof(cinebridge_surface_unmap_req);
        out = (uint32_t)sizeof(cinebridge_surface_unmap_resp);
        break;
    case CINEBRIDGE_OP_IRQ_ARM:
        in = (uint32_t)sizeof(cinebridge_irq_arm_req);
        out = (uint32_t)sizeof(cinebridge_irq_arm_resp);
        break;
    case CINEBRIDGE_OP_IRQ_DISARM:
        in = (uint32_t)sizeof(cinebridge_irq_disarm_req);
        out = (uint32_t)sizeof(cinebridge_irq_disarm_resp);
        break;
    case CINEBRIDGE_OP_MTX_KICK:
        in = (uint32_t)sizeof(cinebridge_mtx_kick_req);
        out = (uint32_t)sizeof(cinebridge_mtx_kick_resp);
        break;
    case CINEBRIDGE_OP_EVENT_DEQUEUE:
        in = (uint32_t)sizeof(cinebridge_event_dequeue_req);
        out = (uint32_t)sizeof(cinebridge_event_dequeue_resp);
        break;
    default:
        return 0;
    }
    if (in_size != NULL) {
        *in_size = in;
    }
    if (out_size != NULL) {
        *out_size = out;
    }
    return 1;
}

static inline void cinebridge_write_error_resp(void *resp,
                                               uint32_t resp_size,
                                               uint32_t opcode,
                                               uint32_t seq,
                                               cinebridge_status status,
                                               uint32_t failed_stage)
{
    cinebridge_resp_hdr *hdr;
    if (resp == NULL || resp_size < (uint32_t)sizeof(cinebridge_resp_hdr)) {
        return;
    }
    cinebridge_zero_mem(resp, (size_t)resp_size);
    hdr = (cinebridge_resp_hdr *)resp;
    hdr->struct_size = resp_size;
    hdr->abi_major = (uint16_t)CINEBRIDGE_ABI_VERSION_MAJOR;
    hdr->abi_minor = (uint16_t)CINEBRIDGE_ABI_VERSION_MINOR;
    hdr->opcode = opcode;
    hdr->seq = seq;
    hdr->status = (int32_t)status;
    hdr->failed_stage = failed_stage;
}

/*
 * Generic host-side invocation.
 * Validates ops/vtable, exact req/resp sizes, and untrusted-looking header
 * fields before dispatch; implementations MUST repeat all validation.
 */
static inline cinebridge_status cinebridge_call_raw(const cinebridge_ops *ops,
                                                    uint32_t opcode,
                                                    const void *req,
                                                    uint32_t req_size,
                                                    void *resp,
                                                    uint32_t resp_size)
{
    uint32_t want_in = 0u;
    uint32_t want_out = 0u;
    uint32_t seq = 0u;
    cinebridge_status st;
    const cinebridge_req_hdr *rh;

    if (ops == NULL || ops->call == NULL || req == NULL || resp == NULL) {
        cinebridge_write_error_resp(resp, resp_size, opcode, 0u,
                                    CINEBRIDGE_ERR_INVALID_ARGUMENT,
                                    (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (ops->struct_size != (uint32_t)sizeof(cinebridge_ops) ||
        ops->abi_version != CINEBRIDGE_ABI_VERSION) {
        cinebridge_write_error_resp(resp, resp_size, opcode, 0u,
                                    CINEBRIDGE_ERR_BAD_ABI,
                                    (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
        return CINEBRIDGE_ERR_BAD_ABI;
    }
    if (!cinebridge_op_io_sizes(opcode, &want_in, &want_out)) {
        cinebridge_write_error_resp(resp, resp_size, opcode, 0u,
                                    CINEBRIDGE_ERR_INVALID_ARGUMENT,
                                    (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (req_size != want_in || resp_size != want_out) {
        cinebridge_write_error_resp(resp, resp_size, opcode, 0u,
                                    CINEBRIDGE_ERR_BAD_STRUCT_SIZE,
                                    (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
        return CINEBRIDGE_ERR_BAD_STRUCT_SIZE;
    }
    rh = (const cinebridge_req_hdr *)req;
    seq = rh->seq;
    st = cinebridge_req_hdr_check(rh, opcode, req_size);
    if (st != CINEBRIDGE_OK) {
        cinebridge_write_error_resp(resp, resp_size, opcode, seq, st,
                                    (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
        return st;
    }

    cinebridge_zero_mem(resp, (size_t)resp_size);
    st = ops->call(ops->context, opcode, req, req_size, resp, resp_size);
    if (st < (cinebridge_status)0) {
        cinebridge_resp_hdr *oh = (cinebridge_resp_hdr *)resp;
        if (oh->status == (int32_t)CINEBRIDGE_OK) {
            oh->status = (int32_t)st;
            oh->failed_stage = (uint32_t)CINEBRIDGE_STAGE_INTERNAL;
        }
        return st;
    }
    return st;
}

/* ------------------------------------------------------------------------- */
/* 10. Typed wrappers (inline convenience; no external symbols)              */
/* ------------------------------------------------------------------------- */

#define CINEBRIDGE_DEFINE_WRAPPER(fn_name, op_enum, req_type, resp_type) \
    static inline cinebridge_status fn_name(const cinebridge_ops *ops, \
                                            const req_type *req, \
                                            resp_type *resp) \
    { \
        return cinebridge_call_raw(ops, (op_enum), req, \
                                   (uint32_t)sizeof(req_type), resp, \
                                   (uint32_t)sizeof(resp_type)); \
    }

CINEBRIDGE_DEFINE_WRAPPER(cinebridge_client_open,  CINEBRIDGE_OP_CLIENT_OPEN,  cinebridge_open_req,        cinebridge_open_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_client_close, CINEBRIDGE_OP_CLIENT_CLOSE, cinebridge_close_req,       cinebridge_close_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_device_control, CINEBRIDGE_OP_DEVICE_CONTROL, cinebridge_device_control_req, cinebridge_device_control_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_dma_alloc,    CINEBRIDGE_OP_DMA_ALLOC,    cinebridge_dma_alloc_req,   cinebridge_dma_alloc_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_dma_map,      CINEBRIDGE_OP_DMA_MAP,      cinebridge_dma_map_req,     cinebridge_dma_map_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_dma_unmap,    CINEBRIDGE_OP_DMA_UNMAP,    cinebridge_dma_unmap_req,   cinebridge_dma_unmap_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_dma_free,     CINEBRIDGE_OP_DMA_FREE,     cinebridge_dma_free_req,    cinebridge_dma_free_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_surface_map,  CINEBRIDGE_OP_SURFACE_MAP,  cinebridge_surface_map_req, cinebridge_surface_map_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_surface_unmap,CINEBRIDGE_OP_SURFACE_UNMAP,cinebridge_surface_unmap_req,cinebridge_surface_unmap_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_irq_arm,      CINEBRIDGE_OP_IRQ_ARM,      cinebridge_irq_arm_req,     cinebridge_irq_arm_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_irq_disarm,   CINEBRIDGE_OP_IRQ_DISARM,   cinebridge_irq_disarm_req,  cinebridge_irq_disarm_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_mtx_kick,     CINEBRIDGE_OP_MTX_KICK,     cinebridge_mtx_kick_req,    cinebridge_mtx_kick_resp)
CINEBRIDGE_DEFINE_WRAPPER(cinebridge_event_dequeue,CINEBRIDGE_OP_EVENT_DEQUEUE,cinebridge_event_dequeue_req,cinebridge_event_dequeue_resp)

#undef CINEBRIDGE_DEFINE_WRAPPER

/* Human-readable static status name. */
static inline const char *cinebridge_status_name(cinebridge_status s)
{
    switch (s) {
    case CINEBRIDGE_OK: return "OK";
    case CINEBRIDGE_PENDING: return "PENDING";
    case CINEBRIDGE_NO_EVENT: return "NO_EVENT";
    case CINEBRIDGE_ERR_INVALID_ARGUMENT: return "ERR_INVALID_ARGUMENT";
    case CINEBRIDGE_ERR_BAD_ABI: return "ERR_BAD_ABI";
    case CINEBRIDGE_ERR_BAD_STRUCT_SIZE: return "ERR_BAD_STRUCT_SIZE";
    case CINEBRIDGE_ERR_INVALID_HANDLE: return "ERR_INVALID_HANDLE";
    case CINEBRIDGE_ERR_STALE_HANDLE: return "ERR_STALE_HANDLE";
    case CINEBRIDGE_ERR_BAD_STATE: return "ERR_BAD_STATE";
    case CINEBRIDGE_ERR_NOT_POWERED: return "ERR_NOT_POWERED";
    case CINEBRIDGE_ERR_ALIGNMENT: return "ERR_ALIGNMENT";
    case CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE: return "ERR_SIZE_OUT_OF_RANGE";
    case CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE: return "ERR_ADDRESS_OUT_OF_RANGE";
    case CINEBRIDGE_ERR_QUOTA_EXCEEDED: return "ERR_QUOTA_EXCEEDED";
    case CINEBRIDGE_ERR_SURFACE_NOT_FOUND: return "ERR_SURFACE_NOT_FOUND";
    case CINEBRIDGE_ERR_SURFACE_NOT_OWNED: return "ERR_SURFACE_NOT_OWNED";
    case CINEBRIDGE_ERR_MAP_IN_USE: return "ERR_MAP_IN_USE";
    case CINEBRIDGE_ERR_NOT_MAPPED: return "ERR_NOT_MAPPED";
    case CINEBRIDGE_ERR_KICK_NOT_ALLOWED: return "ERR_KICK_NOT_ALLOWED";
    case CINEBRIDGE_ERR_IRQ_NOT_ARMED: return "ERR_IRQ_NOT_ARMED";
    case CINEBRIDGE_ERR_QUEUE_FULL: return "ERR_QUEUE_FULL";
    case CINEBRIDGE_ERR_QUEUE_OVERFLOW: return "ERR_QUEUE_OVERFLOW";
    case CINEBRIDGE_ERR_SEQ_MISMATCH: return "ERR_SEQ_MISMATCH";
    case CINEBRIDGE_ERR_TIMEOUT: return "ERR_TIMEOUT";
    case CINEBRIDGE_ERR_IO: return "ERR_IO";
    case CINEBRIDGE_ERR_FAULTED: return "ERR_FAULTED";
    case CINEBRIDGE_ERR_UNSUPPORTED: return "ERR_UNSUPPORTED";
    case CINEBRIDGE_ERR_NOT_IMPLEMENTED: return "ERR_NOT_IMPLEMENTED";
    case CINEBRIDGE_ERR_NO_MEMORY: return "ERR_NO_MEMORY";
    case CINEBRIDGE_ERR_INTERNAL: return "ERR_INTERNAL";
    default: return "UNKNOWN";
    }
}

/* ------------------------------------------------------------------------- */
/* 11. Frozen structure sizes (static assertions)                            */
/* ------------------------------------------------------------------------- */

#if defined(__cplusplus)
#define CINEBRIDGE_STATIC_ASSERT(cond, tag) static_assert((cond), #tag)
#else
#define CINEBRIDGE_STATIC_ASSERT(cond, tag) _Static_assert((cond), #tag)
#endif

CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_req_hdr) == 24u, req_hdr_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_resp_hdr) == 48u, resp_hdr_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_device_identity) == 64u, device_identity_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_device_control_req) == 80u, device_control_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_device_control_resp) == 144u, device_control_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_dma_alloc_req) == 72u, dma_alloc_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_dma_alloc_resp) == 104u, dma_alloc_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_dma_map_req) == 80u, dma_map_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_dma_map_resp) == 112u, dma_map_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_dma_unmap_req) == 56u, dma_unmap_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_dma_unmap_resp) == 96u, dma_unmap_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_dma_free_req) == 56u, dma_free_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_dma_free_resp) == 80u, dma_free_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_plane) == 40u, plane_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_surface_map_req) == 56u, surface_map_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_surface_map_resp) == 256u, surface_map_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_surface_unmap_req) == 56u, surface_unmap_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_surface_unmap_resp) == 88u, surface_unmap_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_irq_arm_req) == 64u, irq_arm_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_irq_arm_resp) == 88u, irq_arm_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_irq_disarm_req) == 56u, irq_disarm_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_irq_disarm_resp) == 80u, irq_disarm_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_mtx_kick_req) == 80u, mtx_kick_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_mtx_kick_resp) == 96u, mtx_kick_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_event) == 80u, event_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_event_dequeue_req) == 64u, event_dequeue_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_event_dequeue_resp) == 728u, event_dequeue_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_open_req) == 48u, open_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_open_resp) == 168u, open_resp_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_close_req) == 48u, close_req_size);
CINEBRIDGE_STATIC_ASSERT(sizeof(cinebridge_close_resp) == 80u, close_resp_size);

#undef CINEBRIDGE_STATIC_ASSERT

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CINEBRIDGE_CINEBRIDGE_CONTRACT_H */
