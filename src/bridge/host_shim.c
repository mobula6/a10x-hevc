/* SPDX-License-Identifier: MIT */
/*
 * host_shim.c -- HOST-ONLY SIMULATION placeholder primitives implementation.
 *
 * !!! HOST-ONLY SIMULATION -- NOT XNU, NOT IOKit, NOT A DRIVER, NOT HARDWARE !!!
 * Pure in-process test doubles; no device/MMIO/DMA/IRQ/syscalls.  Never build
 * this into a kernel, kext, kernelcache or bootable image.
 */

#include "cinebridge/host_shim.h"

#include <string.h>

static int shim_is_pow2_u64(uint64_t v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

static int shim_align_up_u64(uint64_t value, uint64_t alignment, uint64_t *out)
{
    uint64_t mask;
    if (out == NULL || !shim_is_pow2_u64(alignment)) {
        return -1;
    }
    mask = alignment - 1u;
    if (value > UINT64_MAX - mask) {
        return -1;
    }
    *out = (value + mask) & ~mask;
    return 0;
}

static int shim_check_mmio(const cb_shim_mmio_t *m, uint32_t offset, size_t *idx)
{
    uint32_t word;
    if (m == NULL || (offset & 3u) != 0u) {
        return -1;
    }
    word = offset >> 2;
    if (word >= CB_SHIM_MMIO_WORDS) {
        return -1;
    }
    if (idx != NULL) {
        *idx = (size_t)word;
    }
    return 0;
}

void cb_shim_mmio_init(cb_shim_mmio_t *m)
{
    if (m != NULL) {
        memset(m, 0, sizeof(*m));
    }
}

void cb_shim_mmio_reset_regs(cb_shim_mmio_t *m)
{
    if (m != NULL) {
        memset(m->regs, 0, sizeof(m->regs));
        m->last_host_offset = 0u;
        m->last_host_value = 0u;
    }
}

int cb_shim_mmio_host_write32(cb_shim_mmio_t *m, uint32_t offset, uint32_t value)
{
    size_t idx = 0u;
    if (shim_check_mmio(m, offset, &idx) != 0) {
        return -1;
    }
    m->regs[idx] = value;
    m->host_writes++;
    m->last_host_offset = offset;
    m->last_host_value = value;
    return 0;
}

int cb_shim_mmio_hw_write32(cb_shim_mmio_t *m, uint32_t offset, uint32_t value)
{
    size_t idx = 0u;
    if (shim_check_mmio(m, offset, &idx) != 0) {
        return -1;
    }
    m->regs[idx] = value;
    m->hw_writes++;
    return 0;
}

int cb_shim_mmio_hw_or32(cb_shim_mmio_t *m, uint32_t offset, uint32_t bits)
{
    size_t idx = 0u;
    if (shim_check_mmio(m, offset, &idx) != 0) {
        return -1;
    }
    m->regs[idx] |= bits;
    m->hw_writes++;
    return 0;
}

int cb_shim_mmio_hw_and32(cb_shim_mmio_t *m, uint32_t offset, uint32_t mask)
{
    size_t idx = 0u;
    if (shim_check_mmio(m, offset, &idx) != 0) {
        return -1;
    }
    m->regs[idx] &= mask;
    m->hw_writes++;
    return 0;
}

int cb_shim_mmio_read32(const cb_shim_mmio_t *m, uint32_t offset, uint32_t *out_value)
{
    size_t idx = 0u;
    if (out_value == NULL || shim_check_mmio(m, offset, &idx) != 0) {
        return -1;
    }
    *out_value = m->regs[idx];
    ((cb_shim_mmio_t *)m)->reads++;
    return 0;
}

void cb_shim_irq_init(cb_shim_irq_t *irq)
{
    if (irq != NULL) {
        memset(irq, 0, sizeof(*irq));
    }
}

void cb_shim_irq_clear_pending(cb_shim_irq_t *irq)
{
    if (irq != NULL) {
        irq->pending_bits = 0u;
    }
}

int cb_shim_irq_raise(cb_shim_irq_t *irq, uint32_t bits)
{
    if (irq == NULL || bits == 0u) {
        return -1;
    }
    irq->pending_bits |= bits;
    irq->last_raised_mask = bits;
    irq->raises++;
    return 0;
}

uint32_t cb_shim_irq_take(cb_shim_irq_t *irq)
{
    uint32_t v;
    if (irq == NULL) {
        return 0u;
    }
    v = irq->pending_bits;
    irq->pending_bits = 0u;
    return v;
}

void cb_shim_clock_init(cb_shim_clock_t *clk, uint64_t start_ns)
{
    if (clk != NULL) {
        clk->now_ns = start_ns;
        clk->ticks = 0u;
    }
}

uint64_t cb_shim_clock_tick(cb_shim_clock_t *clk, uint64_t delta_ns)
{
    if (clk == NULL) {
        return 0u;
    }
    if (delta_ns > UINT64_MAX - clk->now_ns) {
        clk->now_ns = UINT64_MAX;
    } else {
        clk->now_ns += delta_ns;
    }
    clk->ticks++;
    return clk->now_ns;
}

void cb_shim_dma_init(cb_shim_dma_t *dma, uint32_t page_size)
{
    if (dma != NULL) {
        memset(dma, 0, sizeof(*dma));
        dma->next_iova = CB_SHIM_IOVA_BASE;
        dma->next_uva_token = CB_SHIM_UVA_TOKEN_BASE;
        dma->page_size = page_size;
    }
}

int cb_shim_dma_alloc(cb_shim_dma_t *dma, uint64_t size, uint64_t alignment,
                      uint64_t tag, uint64_t *out_uva_token, uint64_t *out_rounded_size)
{
    uint64_t rounded = 0u;
    uint64_t eff_align;
    uint32_t i;
    if (dma == NULL || out_uva_token == NULL || out_rounded_size == NULL ||
        size == 0u || !shim_is_pow2_u64(alignment) || dma->page_size == 0u ||
        !shim_is_pow2_u64((uint64_t)dma->page_size)) {
        return -1;
    }
    if (shim_align_up_u64(size, (uint64_t)dma->page_size, &rounded) != 0 || rounded == 0u) {
        return -1;
    }
    eff_align = (alignment > (uint64_t)dma->page_size) ? alignment : (uint64_t)dma->page_size;
    (void)eff_align;
    for (i = 0u; i < CB_SHIM_MAX_DMA_BLOCKS; i++) {
        if (!dma->blocks[i].in_use) {
            cb_shim_dma_block *b = &dma->blocks[i];
            if (dma->next_uva_token == 0u) {
                dma->next_uva_token = CB_SHIM_UVA_TOKEN_BASE;
            }
            b->in_use = 1u;
            b->size = rounded;
            b->alignment = alignment;
            b->uva_token = dma->next_uva_token;
            b->tag = tag;
            *out_uva_token = b->uva_token;
            *out_rounded_size = rounded;
            if (dma->next_uva_token > UINT64_MAX - CB_SHIM_UVA_TOKEN_STEP) {
                dma->next_uva_token = CB_SHIM_UVA_TOKEN_BASE;
            } else {
                dma->next_uva_token += CB_SHIM_UVA_TOKEN_STEP;
            }
            dma->alloc_calls++;
            return 0;
        }
    }
    return -1;
}

int cb_shim_dma_free(cb_shim_dma_t *dma, uint64_t uva_token)
{
    uint32_t i;
    if (dma == NULL || uva_token == 0u) {
        return -1;
    }
    for (i = 0u; i < CB_SHIM_MAX_DMA_BLOCKS; i++) {
        if (dma->blocks[i].in_use && dma->blocks[i].uva_token == uva_token) {
            dma->blocks[i].in_use = 0u;
            dma->free_calls++;
            return 0;
        }
    }
    return -1;
}

int cb_shim_dma_iova_alloc(cb_shim_dma_t *dma, uint64_t size, uint64_t alignment,
                           uint32_t kind, uint64_t tag, uint64_t *out_iova)
{
    uint64_t length = 0u;
    uint64_t base = 0u;
    uint64_t end;
    uint64_t eff_align;
    uint32_t i;
    if (dma == NULL || out_iova == NULL || size == 0u ||
        !shim_is_pow2_u64(alignment) || dma->page_size == 0u ||
        !shim_is_pow2_u64((uint64_t)dma->page_size)) {
        return -1;
    }
    if (shim_align_up_u64(size, (uint64_t)dma->page_size, &length) != 0 || length == 0u) {
        return -1;
    }
    eff_align = (alignment > (uint64_t)dma->page_size) ? alignment : (uint64_t)dma->page_size;
    if (shim_align_up_u64(dma->next_iova, eff_align, &base) != 0) {
        return -1;
    }
    if (base == 0u || length > UINT64_MAX - base) {
        return -1;
    }
    end = base + length;
    /* Host shim models a 32-bit device-visible address space (4 GiB). */
    if (end > (UINT64_C(1) << 32)) {
        return -1;
    }
    for (i = 0u; i < CB_SHIM_MAX_IOVA_RANGES; i++) {
        if (!dma->iovas[i].in_use) {
            cb_shim_iova_entry *e = &dma->iovas[i];
            e->in_use = 1u;
            e->kind = kind;
            e->iova = base;
            e->length = length;
            e->tag = tag;
            dma->next_iova = end;
            dma->iova_alloc_calls++;
            *out_iova = base;
            return 0;
        }
    }
    return -1;
}

int cb_shim_dma_iova_free(cb_shim_dma_t *dma, uint64_t iova)
{
    uint32_t i;
    if (dma == NULL || iova == 0u) {
        return -1;
    }
    for (i = 0u; i < CB_SHIM_MAX_IOVA_RANGES; i++) {
        if (dma->iovas[i].in_use && dma->iovas[i].iova == iova) {
            dma->iovas[i].in_use = 0u;
            dma->iova_free_calls++;
            return 0;
        }
    }
    return -1;
}

uint32_t cb_shim_dma_active_blocks(const cb_shim_dma_t *dma)
{
    uint32_t i;
    uint32_t n = 0u;
    if (dma == NULL) {
        return 0u;
    }
    for (i = 0u; i < CB_SHIM_MAX_DMA_BLOCKS; i++) {
        if (dma->blocks[i].in_use) {
            n++;
        }
    }
    return n;
}

uint32_t cb_shim_dma_active_iovas(const cb_shim_dma_t *dma)
{
    uint32_t i;
    uint32_t n = 0u;
    if (dma == NULL) {
        return 0u;
    }
    for (i = 0u; i < CB_SHIM_MAX_IOVA_RANGES; i++) {
        if (dma->iovas[i].in_use) {
            n++;
        }
    }
    return n;
}

uint64_t cb_shim_dma_active_bytes(const cb_shim_dma_t *dma)
{
    uint32_t i;
    uint64_t n = 0u;
    if (dma == NULL) {
        return 0u;
    }
    for (i = 0u; i < CB_SHIM_MAX_DMA_BLOCKS; i++) {
        if (dma->blocks[i].in_use) {
            n += dma->blocks[i].size;
        }
    }
    return n;
}

uint64_t cb_shim_dma_active_iova_bytes(const cb_shim_dma_t *dma)
{
    uint32_t i;
    uint64_t n = 0u;
    if (dma == NULL) {
        return 0u;
    }
    for (i = 0u; i < CB_SHIM_MAX_IOVA_RANGES; i++) {
        if (dma->iovas[i].in_use) {
            n += dma->iovas[i].length;
        }
    }
    return n;
}

void cb_shim_surfaces_init(cb_shim_surface_registry_t *reg)
{
    if (reg != NULL) {
        memset(reg, 0, sizeof(*reg));
    }
}

int cb_shim_surface_add(cb_shim_surface_registry_t *reg, const cb_shim_surface_desc *desc)
{
    uint32_t i;
    uint32_t free_idx = CB_SHIM_MAX_SURFACES;
    if (reg == NULL || desc == NULL || desc->surface_id == 0u) {
        return CB_SHIM_SURFACE_INVALID;
    }
    for (i = 0u; i < CB_SHIM_MAX_SURFACES; i++) {
        if (reg->entries[i].present) {
            if (reg->entries[i].desc.surface_id == desc->surface_id) {
                return CB_SHIM_SURFACE_INVALID;
            }
        } else if (free_idx == CB_SHIM_MAX_SURFACES) {
            free_idx = i;
        }
    }
    if (free_idx == CB_SHIM_MAX_SURFACES) {
        return CB_SHIM_SURFACE_FULL;
    }
    reg->entries[free_idx].present = 1u;
    reg->entries[free_idx].pin_count = 0u;
    reg->entries[free_idx].acquire_calls = 0u;
    reg->entries[free_idx].desc = *desc;
    return CB_SHIM_SURFACE_OK;
}

int cb_shim_surface_remove(cb_shim_surface_registry_t *reg, uint32_t surface_id)
{
    uint32_t i;
    if (reg == NULL || surface_id == 0u) {
        return CB_SHIM_SURFACE_INVALID;
    }
    for (i = 0u; i < CB_SHIM_MAX_SURFACES; i++) {
        if (reg->entries[i].present && reg->entries[i].desc.surface_id == surface_id) {
            if (reg->entries[i].pin_count != 0u) {
                return CB_SHIM_SURFACE_PIN_ERROR;
            }
            reg->entries[i].present = 0u;
            return CB_SHIM_SURFACE_OK;
        }
    }
    return CB_SHIM_SURFACE_NOT_FOUND;
}

int cb_shim_surface_acquire(cb_shim_surface_registry_t *reg, uint32_t surface_id,
                            uint32_t task_id, const cb_shim_surface_desc **out_desc)
{
    uint32_t i;
    if (reg == NULL || surface_id == 0u) {
        return CB_SHIM_SURFACE_INVALID;
    }
    reg->lookups++;
    for (i = 0u; i < CB_SHIM_MAX_SURFACES; i++) {
        if (reg->entries[i].present && reg->entries[i].desc.surface_id == surface_id) {
            cb_shim_surface_entry *e = &reg->entries[i];
            if (e->desc.owner_task != task_id) {
                return CB_SHIM_SURFACE_NOT_OWNED;
            }
            if (e->pin_count == UINT32_MAX) {
                return CB_SHIM_SURFACE_PIN_ERROR;
            }
            e->pin_count++;
            e->acquire_calls++;
            reg->pins++;
            if (out_desc != NULL) {
                *out_desc = &e->desc;
            }
            return CB_SHIM_SURFACE_OK;
        }
    }
    return CB_SHIM_SURFACE_NOT_FOUND;
}

int cb_shim_surface_release(cb_shim_surface_registry_t *reg, uint32_t surface_id)
{
    uint32_t i;
    if (reg == NULL || surface_id == 0u) {
        return CB_SHIM_SURFACE_INVALID;
    }
    for (i = 0u; i < CB_SHIM_MAX_SURFACES; i++) {
        if (reg->entries[i].present && reg->entries[i].desc.surface_id == surface_id) {
            if (reg->entries[i].pin_count == 0u) {
                return CB_SHIM_SURFACE_INVALID;
            }
            reg->entries[i].pin_count--;
            reg->unpins++;
            return CB_SHIM_SURFACE_OK;
        }
    }
    return CB_SHIM_SURFACE_NOT_FOUND;
}

uint32_t cb_shim_surface_pin_count(const cb_shim_surface_registry_t *reg, uint32_t surface_id)
{
    uint32_t i;
    if (reg == NULL) {
        return 0u;
    }
    for (i = 0u; i < CB_SHIM_MAX_SURFACES; i++) {
        if (reg->entries[i].present && reg->entries[i].desc.surface_id == surface_id) {
            return reg->entries[i].pin_count;
        }
    }
    return 0u;
}

uint32_t cb_shim_surface_total_pins(const cb_shim_surface_registry_t *reg)
{
    uint32_t i;
    uint32_t n = 0u;
    if (reg == NULL) {
        return 0u;
    }
    for (i = 0u; i < CB_SHIM_MAX_SURFACES; i++) {
        if (reg->entries[i].present) {
            n += reg->entries[i].pin_count;
        }
    }
    return n;
}
