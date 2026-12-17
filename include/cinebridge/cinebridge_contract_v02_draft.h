/* SPDX-License-Identifier: MIT */
/*
 * CineD5500Bridge v0.2 contract DRAFT (KG0/M0 design draft, NOT a frozen ABI,
 * NOT implemented, NOT a kernel driver, NOT loadable).
 *
 * Status: DRAFT_FOR_KG0_REVIEW.  This header records the required v0.2
 * extensions identified by the review and M0 static audit.  It is deliberately
 * separate from include/cinebridge/cinebridge_contract.h (v0.1), which remains
 * frozen ONLY as the P2 offline host/mock simulation contract and is marked
 * INSUFFICIENT_FOR_REAL_BRIDGE.
 *
 * Hard rules for any future real implementation (all drafted, none implemented):
 *   1. EL1 owns GART/inner-MMU page-table construction, PTE writes, physical
 *      address whitelist checks, page pinning, cache maintenance and TLB/GART
 *      invalidation.  EL0 may only present data buffers and opaque handles; it
 *      MUST NOT supply raw GART/MMU PTE bytes or physical addresses.
 *   2. Device ownership is decided before binding: an exclusive replacement
 *      driver model (proposed Option A) requires a device claim/arbitration
 *      protocol; original AppleD5500 H.264 hardware decode may be lost and
 *      software fallback is only a HYPOTHESIS until measured on an independent
 *      device under KG1.
 *   3. Firmware image identity, integrity verification, load/start, suspend and
 *      resume are kernel-side lifecycle operations; user space receives only
 *      metadata/status, never raw firmware bytes or unsandboxed DMA.
 *   4. This draft does not by itself authorize kernel extension compilation,
 *      loading, preboot injection or any device operation.
 *
 * Draft design only.  All struct layout/size values remain subject to final
 * ABI extraction (KG0/M0) and owner sign-off; do not pack/copy into a driver.
 */
#ifndef CINEBRIDGE_CONTRACT_V02_DRAFT_H
#define CINEBRIDGE_CONTRACT_V02_DRAFT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CINEBRIDGE_V02_DRAFT 1u
#define CINEBRIDGE_CONTRACT_VERSION_MAJOR 1u
#define CINEBRIDGE_CONTRACT_VERSION_MINOR 2u
#define CINEBRIDGE_V02_STATUS "DRAFT_NOT_FROZEN_NOT_IMPLEMENTED"

/* Ownership/coexistence: recorded proposal from M0 static audit, pending owner. */
#define CINEBRIDGE_V02_OWNERSHIP_MODEL "OPTION_A_EXCLUSIVE_REPLACE_VXD_PENDING_OWNER_ACK"
#define CINEBRIDGE_V02_OWNERSHIP_MODEL_ID 1u /* 1=A replace, 2=B coexist, 3=C terminate */
#define CINEBRIDGE_V02_EL1_OWNS_MMU 1u
#define CINEBRIDGE_V02_EL0_MAY_WRITE_PTE 0u

/* Extended status codes (v0.1 values -1..-27 stay reserved/compatible). */
typedef enum cinebridge_v02_status_ext {
    CINEBRIDGE_V02_OK = 0,
    CINEBRIDGE_V02_ERR_PERMISSION_DENIED        = -28,
    CINEBRIDGE_V02_ERR_ENTITLEMENT_MISSING      = -29,
    CINEBRIDGE_V02_ERR_DEVICE_OWNED_BY_OTHER    = -30,
    CINEBRIDGE_V02_ERR_DEVICE_NOT_CLAIMED       = -31,
    CINEBRIDGE_V02_ERR_IRQ_OWNED_BY_OTHER       = -32,
    CINEBRIDGE_V02_ERR_FIRMWARE_VERIFY_FAILED   = -33,
    CINEBRIDGE_V02_ERR_FIRMWARE_NOT_LOADED      = -34,
    CINEBRIDGE_V02_ERR_FIRMWARE_NOT_STARTED     = -35,
    CINEBRIDGE_V02_ERR_FIRMWARE_BUSY            = -36,
    CINEBRIDGE_V02_ERR_INVALID_PTE              = -37,
    CINEBRIDGE_V02_ERR_PA_OUT_OF_RANGE          = -38,
    CINEBRIDGE_V02_ERR_PA_NOT_WHITELISTED       = -39,
    CINEBRIDGE_V02_ERR_PAGE_NOT_PINNED          = -40,
    CINEBRIDGE_V02_ERR_SCATTER_TOO_MANY         = -41,
    CINEBRIDGE_V02_ERR_IOMMU_FAULT              = -42,
    CINEBRIDGE_V02_ERR_CACHE_MAINTENANCE_FAILED = -43,
    CINEBRIDGE_V02_ERR_TLB_INVALIDATE_FAILED    = -44,
    CINEBRIDGE_V02_ERR_JOB_TIMEOUT              = -45,
    CINEBRIDGE_V02_ERR_JOB_CANCELLED            = -46,
    CINEBRIDGE_V02_ERR_JOB_FENCE_MISMATCH       = -47,
    CINEBRIDGE_V02_ERR_VLR_COMMAND_INVALID      = -48,
    CINEBRIDGE_V02_ERR_SUSPENDED                = -49,
    CINEBRIDGE_V02_ERR_NOT_SUSPENDED            = -50
} cinebridge_v02_status_ext;

/* v0.1 selectors 1..13 remain; v0.2 adds the following opcodes. */
typedef enum cinebridge_v02_opcode_ext {
    CINEBRIDGE_V02_OP_DEVICE_CLAIM         = 32u, /* claim AppleARMIODevice provider */
    CINEBRIDGE_V02_OP_DEVICE_RELEASE       = 33u,
    CINEBRIDGE_V02_OP_IRQ_CLAIM            = 34u, /* own/steal IRQ only after claim */
    CINEBRIDGE_V02_OP_IRQ_RELEASE          = 35u,
    CINEBRIDGE_V02_OP_FIRMWARE_LOAD        = 36u, /* copy verified blob into DMA memory */
    CINEBRIDGE_V02_OP_FIRMWARE_VERIFY      = 37u, /* kernel-side hash/identity/range check */
    CINEBRIDGE_V02_OP_FIRMWARE_START       = 38u,
    CINEBRIDGE_V02_OP_SUSPEND              = 39u,
    CINEBRIDGE_V02_OP_RESUME               = 40u,
    CINEBRIDGE_V02_OP_GART_MAP_SCATTER     = 41u, /* EL1 builds/validates PTE list */
    CINEBRIDGE_V02_OP_GART_UNMAP           = 42u,
    CINEBRIDGE_V02_OP_CACHE_SYNC           = 43u,
    CINEBRIDGE_V02_OP_TLB_INVALIDATE       = 44u, /* GART/TLB/MMU invalidation */
    CINEBRIDGE_V02_OP_JOB_SUBMIT           = 45u, /* per-job token/fence/timeout */
    CINEBRIDGE_V02_OP_JOB_CANCEL           = 46u,
    CINEBRIDGE_V02_OP_JOB_FENCE_WAIT       = 47u,
    CINEBRIDGE_V02_OP_VLR_COMMAND_SUBMIT   = 48u, /* VLR/FIFO submit object */
    CINEBRIDGE_V02_OP_FIRMWARE_INTEGRITY   = 49u, /* kernel-side integrity status */
    CINEBRIDGE_V02_OP_SURFACE_QUERY_PLANE  = 50u, /* private IOSurface plane fields, EL1 */
    CINEBRIDGE_V02_OP_OWNERSHIP_STATUS     = 51u,
    CINEBRIDGE_V02_OP_PERMISSION_QUERY     = 52u
} cinebridge_v02_opcode_ext;

#define CINEBRIDGE_V02_MAX_SCATTER_SEGMENTS 256u
#define CINEBRIDGE_V02_MAX_PA_BITS 40u
#define CINEBRIDGE_V02_GART_PAGE_SIZE 4096u

/* Common draft request/response headers: fixed sizes to be frozen in v0.2. */
typedef struct cinebridge_v02_req_hdr {
    uint32_t struct_size;      /* exact sizeof(struct containing this header) */
    uint32_t opcode;           /* CINEBRIDGE_V02_OP_* */
    uint32_t abi_major;
    uint32_t abi_minor;        /* must be >= 2 for this header */
    uint64_t client_handle;    /* opaque v0.2 client handle */
    uint64_t job_token;        /* 0 unless per-job operation */
} cinebridge_v02_req_hdr;

typedef struct cinebridge_v02_resp_hdr {
    uint32_t struct_size;
    uint32_t opcode;
    int32_t status;            /* cinebridge_v02_status_ext / v0.1 codes */
    uint32_t flags;
    uint64_t job_token;
    uint64_t fence_seq;
} cinebridge_v02_resp_hdr;

/* Ownership/claim arbitration. */
typedef struct cinebridge_v02_device_claim_req {
    cinebridge_v02_req_hdr hdr;
    uint32_t ownership_model;  /* CINEBRIDGE_V02_OWNERSHIP_MODEL_ID */
    uint32_t flags;            /* bit0: allow replace only if original absent */
    char provider_name[64];    /* e.g. "vxd,s5l8920x" (draft fixed buffer) */
} cinebridge_v02_device_claim_req;

typedef struct cinebridge_v02_device_claim_resp {
    cinebridge_v02_resp_hdr hdr;
    uint32_t claimed_model;
    uint32_t conflict_flags;   /* bit0: original driver attached, bit1: IRQ busy */
    uint64_t provider_registry_id; /* opaque, never a user-controlled pointer */
} cinebridge_v02_device_claim_resp;

/* Kernel-owned firmware lifecycle: EL0 references a verified image by token. */
typedef struct cinebridge_v02_firmware_load_req {
    cinebridge_v02_req_hdr hdr;
    uint32_t fw_kind;          /* target DEVA image identity (e.g. .14 metadata) */
    uint32_t flags;            /* must be 0 in draft */
    uint32_t fw_size;          /* metadata only; bytes supplied via kernel-owned path */
    uint32_t reserved0;
    uint64_t expected_fw_id;   /* e.g. 0x9c92d132 for .14 baseline */
    uint64_t expected_min_mtx_mem;
} cinebridge_v02_firmware_load_req;

typedef struct cinebridge_v02_firmware_verify_resp {
    cinebridge_v02_resp_hdr hdr;
    uint32_t verified;         /* 0/1; kernel-side identity/hash/range result */
    uint32_t integrity_flags;  /* bit0 hash ok, bit1 range ok, bit2 owner ack */
    uint32_t fw_id;
    uint32_t fw_size;
    uint64_t fw_min_mtx_mem;
    uint64_t firmware_token;   /* opaque kernel token, not user pointer */
} cinebridge_v02_firmware_verify_resp;

/* Scatter/GART mapping: EL0 passes pages/buffers; EL1 validates PA and writes PTE. */
typedef struct cinebridge_v02_scatter_seg {
    uint64_t buffer_handle;    /* EL1-owned DMA/IOSurface buffer handle */
    uint64_t offset;           /* offset inside buffer, 4KiB aligned */
    uint64_t length;           /* 4KiB aligned */
    uint64_t device_iova;      /* requested device VA; 0 = kernel chooses */
} cinebridge_v02_scatter_seg;

typedef struct cinebridge_v02_gart_map_scatter_req {
    cinebridge_v02_req_hdr hdr;
    uint32_t segment_count;    /* 0..CINEBRIDGE_V02_MAX_SCATTER_SEGMENTS */
    uint32_t flags;            /* bit0 read-only, bit1 non-coherent, rest 0 */
    uint32_t page_size_log2;   /* must be 12 for GART; 16 only if proven DART */
    uint32_t reserved0;
    uint64_t device_iova_base; /* used when segment.device_iova == 0 */
    cinebridge_v02_scatter_seg segments[1]; /* variable-length draft shape */
} cinebridge_v02_gart_map_scatter_req;

typedef struct cinebridge_v02_mmu_maintenance_req {
    cinebridge_v02_req_hdr hdr;
    uint32_t operation;        /* 0=cache clean, 1=cache invalidate, 2=GART TLB invalidate */
    uint32_t scope;            /* 0=range, 1=all */
    uint64_t device_iova;
    uint64_t length;
} cinebridge_v02_mmu_maintenance_req;

/* Per-job fence/cancel/timeout and VLR submit draft shapes. */
typedef struct cinebridge_v02_job_submit_req {
    cinebridge_v02_req_hdr hdr;
    uint32_t queue_index;      /* bounded pipe/FIFO index */
    uint32_t cmd_format;       /* VLR/FIFO command format id, validated EL1 */
    uint64_t fence_token;      /* caller completion correlation */
    uint64_t timeout_ns;       /* bounded; 0 = default bounded value */
    uint64_t vlr_object_handle;/* opaque handle to kernel-validated command object */
} cinebridge_v02_job_submit_req;

typedef struct cinebridge_v02_job_cancel_req {
    cinebridge_v02_req_hdr hdr;
    uint64_t fence_token;
    uint32_t reason;           /* 0=user cancel, 1=timeout, 2=reset/teardown */
    uint32_t flags;
} cinebridge_v02_job_cancel_req;

typedef struct cinebridge_v02_surface_plane_query_req {
    cinebridge_v02_req_hdr hdr;
    uint64_t surface_handle;   /* kernel-validated opaque surface handle */
    uint32_t plane_index;
    uint32_t flags;
} cinebridge_v02_surface_plane_query_req;

typedef struct cinebridge_v02_surface_plane_query_resp {
    cinebridge_v02_resp_hdr hdr;
    uint32_t width;
    uint32_t height;
    uint32_t bytes_per_row;
    uint32_t bytes_per_element;
    uint32_t offset;
    uint32_t size;
    uint64_t base_address;     /* EL1-resolved device-visible address */
    uint32_t cache_mode;
    uint32_t locked;           /* refcount/lock state not leaked as raw pointer */
} cinebridge_v02_surface_plane_query_resp;

/*
 * Design checklist for final v0.2 (each must be closed before code):
 *   [ ] ownership decision signed by project owner (Option A/B/C)
 *   [ ] IOKit matching/claim arbitration and KG1 ioreg verification plan
 *   [ ] EL1 GART/inner-MMU page-table owner, PA whitelist, pin, invalidate order
 *   [ ] firmware lifecycle load/verify/start/suspend/resume + kernel integrity
 *   [ ] scatter segment list vs kernel-internal single-buffer mapping
 *   [ ] cache sync / TLB/GART invalidate opcodes and error codes
 *   [ ] per-job fence/cancel/timeout and VLR/FIFO submit object
 *   [ ] private IOSurface plane/stride fields from KG0 or zero_copy=0 fallback
 *   [ ] permission/entitlement naming and error codes (no policy bypass)
 */

#ifdef __cplusplus
}
#endif

#endif /* CINEBRIDGE_CONTRACT_V02_DRAFT_H */
