/* SPDX-License-Identifier: MIT */
/*
 * host_shim.h -- HOST-ONLY SIMULATION placeholder primitives.
 *
 * ============================================================================
 * !!! HOST-ONLY SIMULATION -- NOT XNU, NOT IOKit, NOT A DRIVER, NOT HARDWARE !!!
 * ============================================================================
 * This header defines synthetic, in-process placeholder types that stand in
 * for hypothetical platform resources (a register window, an interrupt line,
 * a DMA address space, an IOSurface-like registry and a monotonic clock) so
 * that the host prototype of cinebridge_contract.h can be compiled and tested
 * offline on macOS/Linux with a normal C compiler.
 *
 * It deliberately:
 *   - contains NO XNU / IOKit / Mach / BSD kernel headers or types;
 *   - contains NO real device access, syscalls, MMIO, DMA, IRQ or firmware;
 *   - does NOT pretend to implement any real XNU/IOKit private API;
 *   - must NEVER be compiled into a kext, kernelcache or bootable image.
 *
 * Every address, token, register value and event produced by these helpers is
 * synthetic test data [HYPOTHESIS].  Passing tests that use this shim proves
 * only host-side contract behaviour, never hardware or XNU behaviour.
 */

#ifndef CINEBRIDGE_HOST_SHIM_H
#define CINEBRIDGE_HOST_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CB_SHIM_HOST_ONLY 1u
#define CB_SHIM_MMIO_WORDS 4096u       /* placeholder window: offsets 0x0000..0x3FFC */
#define CB_SHIM_MAX_DMA_BLOCKS 64u     /* synthetic DMA allocation slots */
#define CB_SHIM_MAX_IOVA_RANGES 128u   /* synthetic device-visible IOVA slots */
#define CB_SHIM_MAX_SURFACES 32u       /* synthetic surface registry entries */
#define CB_SHIM_MAX_PLANES 4u
#define CB_SHIM_IOVA_BASE UINT64_C(0x10000000)
#define CB_SHIM_UVA_TOKEN_BASE UINT64_C(0x00007f0000000000)
#define CB_SHIM_UVA_TOKEN_STEP UINT64_C(0x0000000000010000)

/* --- synthetic MMIO register window ------------------------------------- */

typedef struct cb_shim_mmio {
    uint32_t regs[CB_SHIM_MMIO_WORDS];
    uint64_t host_writes; /* writes issued by the simulated bridge */
    uint64_t hw_writes;   /* writes issued by simulated device/firmware */
    uint64_t reads;
    uint32_t last_host_offset;
    uint32_t last_host_value;
} cb_shim_mmio_t;

void cb_shim_mmio_init(cb_shim_mmio_t *m);
void cb_shim_mmio_reset_regs(cb_shim_mmio_t *m);
int cb_shim_mmio_host_write32(cb_shim_mmio_t *m, uint32_t offset, uint32_t value);
int cb_shim_mmio_hw_write32(cb_shim_mmio_t *m, uint32_t offset, uint32_t value);
int cb_shim_mmio_hw_or32(cb_shim_mmio_t *m, uint32_t offset, uint32_t bits);
int cb_shim_mmio_hw_and32(cb_shim_mmio_t *m, uint32_t offset, uint32_t mask);
int cb_shim_mmio_read32(const cb_shim_mmio_t *m, uint32_t offset, uint32_t *out_value);

/* --- synthetic interrupt controller ------------------------------------- */

typedef struct cb_shim_irq {
    uint32_t pending_bits;
    uint32_t last_raised_mask;
    uint64_t raises;
} cb_shim_irq_t;

void cb_shim_irq_init(cb_shim_irq_t *irq);
void cb_shim_irq_clear_pending(cb_shim_irq_t *irq);
int cb_shim_irq_raise(cb_shim_irq_t *irq, uint32_t bits);
uint32_t cb_shim_irq_take(cb_shim_irq_t *irq);

/* --- synthetic monotonic clock ------------------------------------------ */

typedef struct cb_shim_clock {
    uint64_t now_ns;
    uint64_t ticks;
} cb_shim_clock_t;

void cb_shim_clock_init(cb_shim_clock_t *clk, uint64_t start_ns);
uint64_t cb_shim_clock_tick(cb_shim_clock_t *clk, uint64_t delta_ns);

/* --- synthetic DMA + IOVA address space --------------------------------- */

typedef struct cb_shim_dma_block {
    uint8_t in_use;
    uint64_t size;
    uint64_t alignment;
    uint64_t uva_token;
    uint64_t tag;
} cb_shim_dma_block;

typedef struct cb_shim_iova_entry {
    uint8_t in_use;
    uint32_t kind; /* cinebridge_addr_kind, opaque to the shim */
    uint64_t iova;
    uint64_t length;
    uint64_t tag;
} cb_shim_iova_entry;

typedef struct cb_shim_dma {
    cb_shim_dma_block blocks[CB_SHIM_MAX_DMA_BLOCKS];
    cb_shim_iova_entry iovas[CB_SHIM_MAX_IOVA_RANGES];
    uint64_t next_iova;
    uint64_t next_uva_token;
    uint32_t page_size;
    uint64_t alloc_calls;
    uint64_t free_calls;
    uint64_t iova_alloc_calls;
    uint64_t iova_free_calls;
} cb_shim_dma_t;

void cb_shim_dma_init(cb_shim_dma_t *dma, uint32_t page_size);
int cb_shim_dma_alloc(cb_shim_dma_t *dma, uint64_t size, uint64_t alignment,
                      uint64_t tag, uint64_t *out_uva_token, uint64_t *out_rounded_size);
int cb_shim_dma_free(cb_shim_dma_t *dma, uint64_t uva_token);
int cb_shim_dma_iova_alloc(cb_shim_dma_t *dma, uint64_t size, uint64_t alignment,
                           uint32_t kind, uint64_t tag, uint64_t *out_iova);
int cb_shim_dma_iova_free(cb_shim_dma_t *dma, uint64_t iova);
uint32_t cb_shim_dma_active_blocks(const cb_shim_dma_t *dma);
uint32_t cb_shim_dma_active_iovas(const cb_shim_dma_t *dma);
uint64_t cb_shim_dma_active_bytes(const cb_shim_dma_t *dma);
uint64_t cb_shim_dma_active_iova_bytes(const cb_shim_dma_t *dma);

/* --- synthetic surface registry (IOSurface-like placeholder) ------------ */

typedef struct cb_shim_surface_plane {
    uint64_t size;
    uint64_t offset;
    uint32_t stride;
    uint32_t width;
    uint32_t height;
    uint32_t reserved0;
} cb_shim_surface_plane;

typedef struct cb_shim_surface_desc {
    uint32_t surface_id;
    uint32_t owner_task;
    uint32_t plane_count;
    uint32_t fail_plane_index; /* host simulation fault injection: >=4 disables */
    uint64_t total_bytes;
    cb_shim_surface_plane planes[CB_SHIM_MAX_PLANES];
} cb_shim_surface_desc;

typedef struct cb_shim_surface_entry {
    uint8_t present;
    uint8_t reserved0[3];
    uint32_t pin_count;
    uint32_t reserved1;
    uint64_t acquire_calls;
    cb_shim_surface_desc desc;
} cb_shim_surface_entry;

typedef struct cb_shim_surface_registry {
    cb_shim_surface_entry entries[CB_SHIM_MAX_SURFACES];
    uint64_t lookups;
    uint64_t pins;
    uint64_t unpins;
} cb_shim_surface_registry_t;

/* Return codes for cb_shim_surface_acquire()/release() */
#define CB_SHIM_SURFACE_OK 0
#define CB_SHIM_SURFACE_NOT_FOUND 1
#define CB_SHIM_SURFACE_NOT_OWNED 2
#define CB_SHIM_SURFACE_INVALID 3
#define CB_SHIM_SURFACE_FULL 4
#define CB_SHIM_SURFACE_PIN_ERROR 5

void cb_shim_surfaces_init(cb_shim_surface_registry_t *reg);
int cb_shim_surface_add(cb_shim_surface_registry_t *reg, const cb_shim_surface_desc *desc);
int cb_shim_surface_remove(cb_shim_surface_registry_t *reg, uint32_t surface_id);
int cb_shim_surface_acquire(cb_shim_surface_registry_t *reg, uint32_t surface_id,
                            uint32_t task_id, const cb_shim_surface_desc **out_desc);
int cb_shim_surface_release(cb_shim_surface_registry_t *reg, uint32_t surface_id);
uint32_t cb_shim_surface_pin_count(const cb_shim_surface_registry_t *reg, uint32_t surface_id);
uint32_t cb_shim_surface_total_pins(const cb_shim_surface_registry_t *reg);

#ifdef __cplusplus
}
#endif

#endif /* CINEBRIDGE_HOST_SHIM_H */
