/* SPDX-License-Identifier: MIT */
/*
 * cinebridge_host.h -- HOST-ONLY SIMULATION bridge implementation API.
 *
 * v0.1 contract status: INSUFFICIENT_FOR_REAL_BRIDGE (offline simulation only;
 * see cinebridge_contract.h STATUS banner and docs/kernel-bridge.md section
 * 14.4).  NO new host-mock/bridge feature expansion until KG0/M0 offline gate
 * and KG1 independent-device empty-shell gate close.  Default identity now
 * targets .14 (fw_id 0x9c92d132, fw_size 97944, fw_min_mtx_mem 0xa1a0); .10
 * values remain historical metadata only.
 *
 * ============================================================================
 * !!! HOST-ONLY SIMULATION -- NOT XNU, NOT IOKit, NOT A DRIVER, NOT HARDWARE !!!
 * ============================================================================
 * This header declares the host-side simulation backend that implements the
 * abstract "extremely thin bridge" contract in cinebridge_contract.h using
 * only the synthetic placeholder primitives in host_shim.h and standard C
 * library memory allocation for internal bookkeeping.
 *
 * It is:
 *   - A single-threaded, deterministic, in-process test double.
 *   - Intended to be compiled with a normal host C compiler and exercised by
 *     tests/bridge/run_tests.py.
 *   - Useful for validating parameter checks, handle lifetimes, mapping
 *     rollback, queue overflow / stale completion handling and destroy-time
 *     resource cleanup / leak detection.
 *
 * It is NOT:
 *   - A kext, kernel extension, IOService/IOUserClient implementation, MMIO
 *     driver, firmware loader, DART/GART programming code, or anything that
 *     may be loaded on a device.  Never compile it into a kernel, kernelcache
 *     or bootable image.
 *   - Evidence of real hardware or XNU behaviour.  All addresses, tokens,
 *     register values and IRQ events are synthetic [HYPOTHESIS] data.
 *
 * THREADING: single-threaded.  No mutex/atomic/thread APIs are used; the
 * caller must serialize all calls on one host instance.  Re-entrant calls
 * from inside ops->call are rejected with CINEBRIDGE_ERR_INTERNAL.
 */

#ifndef CINEBRIDGE_CINEBRIDGE_HOST_H
#define CINEBRIDGE_CINEBRIDGE_HOST_H

#include "cinebridge/cinebridge_contract.h"
#include "cinebridge/host_shim.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CINEBRIDGE_HOST_MAX_CLIENTS 8u

/* Host config flags */
#define CINEBRIDGE_HOST_CFG_ALLOW_PHYS_CONTIGUOUS (UINT32_C(1) << 0)

/* One-shot simulation fault injection bits (cleared when consumed). */
#define CINEBRIDGE_SIM_FAULT_DMA_ALLOC     (UINT32_C(1) << 0) /* next DMA_ALLOC -> NO_MEMORY */
#define CINEBRIDGE_SIM_FAULT_DMA_MAP       (UINT32_C(1) << 1) /* next DMA_MAP -> IO */
#define CINEBRIDGE_SIM_FAULT_SURFACE_MAP   (UINT32_C(1) << 2) /* next SURFACE_MAP after pin -> IO */
#define CINEBRIDGE_SIM_FAULT_KICK_IO       (UINT32_C(1) << 3) /* next MTX_KICK write -> IO + FAULTED */
#define CINEBRIDGE_SIM_FAULT_ALL_BITS \
    (CINEBRIDGE_SIM_FAULT_DMA_ALLOC | CINEBRIDGE_SIM_FAULT_DMA_MAP | \
     CINEBRIDGE_SIM_FAULT_SURFACE_MAP | CINEBRIDGE_SIM_FAULT_KICK_IO)

typedef struct cinebridge_host_config {
    uint32_t struct_size; /* sizeof(cinebridge_host_config) */
    uint32_t abi_version; /* CINEBRIDGE_ABI_VERSION */
    uint32_t page_size;   /* synthetic backing page size (4096..65536 power of two) */
    uint32_t iova_bits;   /* synthetic device-visible address width (1..32) */
    uint32_t addr_kind;   /* cinebridge_addr_kind: DART_IOVA/GART_DEVICE_VA/PHYSICAL_IDENTITY */
    uint32_t device_type; /* synthetic vxd-version value */
    uint32_t chip_id;     /* synthetic SoC chip id (0x8011 for T8011 anchor) */
    uint32_t core_id;     /* synthetic ID register value (not hardware) */
    uint32_t core_rev;    /* synthetic version register value (not hardware) */
    uint32_t pipe_count;  /* synthetic pipe count */
    uint32_t fw_id;       /* synthetic DEVA descriptor id */
    uint32_t fw_size;     /* synthetic DEVA image size */
    uint32_t fw_min_mtx_mem; /* synthetic descriptor min_mtx_mem */
    uint32_t mtx_memory_size;/* synthetic computed MTX memory size */
    uint32_t capability_flags; /* 0 => derive defaults from addr_kind */
    uint32_t max_clients; /* 0 => CINEBRIDGE_HOST_MAX_CLIENTS; else 1..8 */
    uint32_t flags;       /* CINEBRIDGE_HOST_CFG_* */
    uint32_t reserved0;   /* MUST be 0 */
    uint64_t reserved[2]; /* MUST be 0 */
} cinebridge_host_config;

typedef struct cinebridge_host_leak_report {
    uint32_t struct_size;
    uint32_t active_clients;
    uint32_t active_dma_buffers;
    uint32_t active_dma_maps;
    uint32_t active_surface_maps;
    uint32_t active_irqs;
    uint32_t shim_dma_blocks;
    uint32_t shim_iova_ranges;
    uint32_t shim_surface_pins;
    uint32_t live_resource_count; /* sum of the counters above; 0 expected when idle */
    uint32_t stale_completions_dropped;
    uint32_t overflow_drops;
    uint32_t events_discarded;
    uint32_t reserved0;
    uint64_t dma_bytes_in_use;
    uint64_t iova_bytes_in_use;
    uint64_t dma_alloc_calls;
    uint64_t dma_free_calls;
    uint64_t iova_alloc_calls;
    uint64_t iova_free_calls;
    uint64_t reserved[2];
} cinebridge_host_leak_report;

typedef struct cinebridge_host_destroy_report {
    uint32_t struct_size;
    uint32_t clients_closed;
    uint32_t dma_buffers_freed;
    uint32_t dma_maps_freed;
    uint32_t surface_maps_freed;
    uint32_t irqs_disarmed;
    uint32_t events_discarded;
    uint32_t shim_dma_blocks_remaining;
    uint32_t shim_iova_ranges_remaining;
    uint32_t shim_surface_pins_remaining;
    uint32_t leaks_detected;
    uint32_t reserved0;
    uint64_t dma_bytes_freed;
    uint64_t reserved[2];
} cinebridge_host_destroy_report;

typedef struct cinebridge_host cinebridge_host_t;

/* Fill a valid default host-simulation configuration. Returns OK/BAD_ARG. */
cinebridge_status cinebridge_host_default_config(cinebridge_host_config *out);

/* Create/destroy an instance. On failure *out_host = NULL. */
cinebridge_status cinebridge_host_create(const cinebridge_host_config *cfg,
                                         cinebridge_host_t **out_host);
/*
 * Destroy always sweeps any remaining clients/resources, frees dynamic memory
 * and verifies via shim leak counters that nothing leaked.  If out_report is
 * non-NULL it receives cleanup counts and leaks_detected.  Returns OK when
 * leaks_detected == 0, CINEBRIDGE_ERR_INTERNAL if a leak was detected, or
 * CINEBRIDGE_ERR_INVALID_ARGUMENT for NULL host (or INTERNAL for corrupt
 * magic).
 */
cinebridge_status cinebridge_host_destroy(cinebridge_host_t *h,
                                          cinebridge_host_destroy_report *out_report);

/* Return the ops vtable (host-side only; never crosses a kernel ABI). */
const cinebridge_ops *cinebridge_host_ops(cinebridge_host_t *h);

/* Query live resources / monotonic counters without destroying the host. */
cinebridge_status cinebridge_host_query_leaks(const cinebridge_host_t *h,
                                              cinebridge_host_leak_report *out);

/* --- simulation controls (not part of the bridge ABI) ------------------- */

/* Register/remove a synthetic surface in the shim registry. */
cinebridge_status cinebridge_host_sim_register_surface(cinebridge_host_t *h,
                                                       const cb_shim_surface_desc *desc);
cinebridge_status cinebridge_host_sim_remove_surface(cinebridge_host_t *h,
                                                     uint32_t surface_id);

/* Query synthetic pin count for one registered surface (test/debug only). */
cinebridge_status cinebridge_host_sim_surface_pin_count(const cinebridge_host_t *h,
                                                        uint32_t surface_id,
                                                        uint32_t *out_pin_count);

/* Look up the synthetic task id assigned to an open client (for surface owners). */
cinebridge_status cinebridge_host_sim_client_task_id(const cinebridge_host_t *h,
                                                     uint64_t client_handle,
                                                     uint32_t *out_task_id);

/* OR one-shot fault bits into the pending fault mask. */
cinebridge_status cinebridge_host_sim_set_fault(cinebridge_host_t *h, uint32_t fault_mask);

/*
 * Emulate a firmware -> host completion/error/panic/unknown message arriving
 * on the IRQ line:
 *   kick_seq != 0 : must match an outstanding kick on this IRQ instance; the
 *                   matching kick is consumed and its job_token is attached.
 *                   Unknown/duplicate/old kick_seq is a STALE completion:
 *                   dropped, counted in stale_completions_dropped and returns
 *                   CINEBRIDGE_ERR_SEQ_MISMATCH without queueing an event.
 *   kick_seq == 0 : unsolicited firmware message (kick_seq/job_token = 0).
 * Stale/invalid irq_handle is dropped/counted and returns its handle error.
 * Message classification matches local ProcessFWMessages evidence:
 *   0xC0 -> FW_COMPLETION/0x100; 0xC7 -> FW_PANIC/0x8010 (+ device FAULTED);
 *   0xD1..0xD4, 0xE1..0xE4 -> FW_ERROR/0x100; 0xC6 -> FW_ERROR/0x100 [UNCONFIRMED];
 *   anything else incl. 0xE0 -> FW_UNKNOWN/0x10.
 */
cinebridge_status cinebridge_host_sim_inject_fw_message(cinebridge_host_t *h,
                                                        uint64_t irq_handle,
                                                        uint64_t kick_seq,
                                                        uint32_t fw_msg_id,
                                                        uint32_t fw_flags,
                                                        uint32_t fw_result,
                                                        uint32_t irq_status_bits);

/* Emulate a raw IRQ status event (must include BIT20); queues IRQ_STATUS event. */
cinebridge_status cinebridge_host_sim_inject_irq_status(cinebridge_host_t *h,
                                                        uint64_t irq_handle,
                                                        uint32_t irq_status_bits);

/* Read the synthetic MMIO register window (test/debug only). */
cinebridge_status cinebridge_host_sim_read_mmio(const cinebridge_host_t *h,
                                                uint32_t offset, uint32_t *out_value);

#ifdef __cplusplus
}
#endif

#endif /* CINEBRIDGE_CINEBRIDGE_HOST_H */
