/* SPDX-License-Identifier: MIT */
/*
 * cinebridge_host.c -- HOST-ONLY SIMULATION implementation of the cinebridge
 * contract (cinebridge_contract.h) on top of host_shim.h placeholders.
 *
 * Contract v0.1 status: INSUFFICIENT_FOR_REAL_BRIDGE (offline simulation only;
 * no new features until KG0/M0 + KG1 gates; see docs/kernel-bridge.md
 * section 14.4).  Default firmware identity targets .14 (Gate 2 baseline);
 * .10 values are historical metadata only.
 *
 * !!! HOST-ONLY SIMULATION -- NOT XNU, NOT IOKit, NOT A DRIVER, NOT HARDWARE !!!
 * Single-threaded, deterministic, in-process test double.  It performs no
 * device access, no syscalls, no real MMIO/DMA/IRQ, no firmware loading and
 * no video decoding.  Passing tests proves only contract/mock behaviour.
 */

#include "cinebridge/cinebridge_host.h"

#include <stdlib.h>
#include <string.h>

#define CB_HOST_MAGIC UINT32_C(0x43424831) /* "CBH1" */
#define CB_HOST_MAX_CLIENTS CINEBRIDGE_HOST_MAX_CLIENTS
#define CB_HOST_MAX_BUFFERS 64u
#define CB_HOST_MAX_DMA_MAPS 64u
#define CB_HOST_MAX_SURF_MAPS 64u
#define CB_HOST_MAX_IRQS 8u
#define CB_HOST_EVENT_MAX CINEBRIDGE_MAX_EVENTS_PER_DEQUEUE
#define CB_HOST_EVENT_DELTA_NS UINT64_C(1000000)

typedef struct host_kick_entry {
    uint64_t kick_seq;
    uint64_t job_token;
} host_kick_entry;

typedef struct host_client {
    int active;
    uint16_t gen;
    uint32_t task_id;
    uint64_t dma_bytes;
    uint32_t dma_buffer_count;
    uint32_t surface_map_count;
    int irq_slot;
} host_client;

typedef struct host_buffer {
    int active;
    uint16_t gen;
    int owner;
    uint64_t size;
    uint64_t alignment;
    uint64_t shim_token;
    uint64_t user_va;
    uint32_t page_size;
    uint32_t dma_flags;
    int map_slot;
} host_buffer;

typedef struct host_dma_map {
    int active;
    uint16_t gen;
    int owner;
    int buffer_slot;
    uint64_t iova;
    uint64_t length;
    uint32_t map_flags;
} host_dma_map;

typedef struct host_surf_map {
    int active;
    uint16_t gen;
    int owner;
    uint32_t surface_id;
    uint32_t map_flags;
    uint32_t plane_count;
    uint64_t total_bytes;
    cinebridge_plane planes[CINEBRIDGE_SURFACE_MAX_PLANES];
} host_surf_map;

typedef struct host_irq {
    int active;
    uint16_t gen;
    int owner;
    uint32_t mode;
    uint32_t mask;
    uint32_t depth;
    uint32_t head;
    uint32_t count;
    uint32_t overflow_flag;
    uint32_t overflow_marker_pending;
    uint32_t dropped_total;
    uint64_t next_kick_seq;
    uint64_t next_event_seq;
    uint64_t outstanding_kicks;
    cinebridge_event *events;
    host_kick_entry *kicks;
    uint32_t kick_count;
} host_irq;

typedef struct host_cleanup_counts {
    uint32_t clients_closed;
    uint32_t dma_buffers_freed;
    uint32_t dma_maps_freed;
    uint32_t surface_maps_freed;
    uint32_t irqs_disarmed;
    uint32_t events_discarded;
    uint64_t dma_bytes_freed;
} host_cleanup_counts;

struct cinebridge_host {
    uint32_t magic;
    uint32_t state;
    uint16_t device_generation;
    uint32_t reset_count;
    uint32_t next_task_id;
    uint32_t max_clients;
    uint32_t capability_flags;
    uint32_t flags;
    uint32_t sim_fault_mask;
    uint32_t in_call;
    cinebridge_host_config cfg;
    cb_shim_mmio_t mmio;
    cb_shim_irq_t shim_irq;
    cb_shim_clock_t clock;
    cb_shim_dma_t dma;
    cb_shim_surface_registry_t surfaces;
    host_client clients[CB_HOST_MAX_CLIENTS];
    host_buffer buffers[CB_HOST_MAX_BUFFERS];
    host_dma_map dma_maps[CB_HOST_MAX_DMA_MAPS];
    host_surf_map surf_maps[CB_HOST_MAX_SURF_MAPS];
    host_irq irqs[CB_HOST_MAX_IRQS];
    uint64_t stale_completions_dropped;
    uint64_t overflow_drops;
    uint64_t events_discarded;
    cinebridge_ops ops;
};

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

static uint16_t host_next_gen(uint16_t g)
{
    g++;
    if (g == 0u) {
        g = 1u;
    }
    return g;
}

static cinebridge_status host_resp_header(cinebridge_host_t *h, void *resp,
                                          uint32_t resp_size, uint32_t opcode,
                                          uint32_t seq, cinebridge_status st,
                                          cinebridge_failed_stage stage)
{
    cinebridge_resp_hdr *rh;
    if (resp == NULL || resp_size < (uint32_t)sizeof(cinebridge_resp_hdr)) {
        return st;
    }
    rh = (cinebridge_resp_hdr *)resp;
    rh->struct_size = resp_size;
    rh->abi_major = (uint16_t)CINEBRIDGE_ABI_VERSION_MAJOR;
    rh->abi_minor = (uint16_t)CINEBRIDGE_ABI_VERSION_MINOR;
    rh->opcode = opcode;
    rh->flags = 0u;
    rh->seq = seq;
    rh->status = (int32_t)st;
    rh->failed_stage = (uint32_t)stage;
    rh->reserved0 = 0u;
    rh->reserved1 = 0u;
    rh->device_generation = (uint64_t)((h != NULL && h->magic == CB_HOST_MAGIC) ? h->device_generation : 0u);
    return st;
}

static cinebridge_status host_fail(cinebridge_host_t *h, void *resp, uint32_t resp_size,
                                   uint32_t opcode, uint32_t seq,
                                   cinebridge_status st, cinebridge_failed_stage stage)
{
    if (resp != NULL && resp_size > 0u) {
        cinebridge_zero_mem(resp, (size_t)resp_size);
    }
    return host_resp_header(h, resp, resp_size, opcode, seq, st, stage);
}

static void host_ok_header(cinebridge_host_t *h, void *resp, uint32_t resp_size,
                           uint32_t opcode, uint32_t seq)
{
    host_resp_header(h, resp, resp_size, opcode, seq, CINEBRIDGE_OK, CINEBRIDGE_STAGE_NONE);
}

static void host_fill_identity(const cinebridge_host_t *h, cinebridge_device_identity *id)
{
    cinebridge_zero_mem((void *)id, sizeof(*id));
    id->device_type = h->cfg.device_type;
    id->device_state = h->state;
    id->soc_chip_id = h->cfg.chip_id;
    id->core_id = h->cfg.core_id;
    id->core_rev = h->cfg.core_rev;
    id->pipe_count = h->cfg.pipe_count;
    id->fw_id = h->cfg.fw_id;
    id->fw_size = h->cfg.fw_size;
    id->fw_min_mtx_mem = h->cfg.fw_min_mtx_mem;
    id->mtx_memory_size = h->cfg.mtx_memory_size;
    id->page_size = h->cfg.page_size;
    id->iova_bits = h->cfg.iova_bits;
    id->addr_kind = h->cfg.addr_kind;
    id->capability_flags = h->capability_flags;
    id->irq_supported_mask = CINEBRIDGE_IRQ_SUPPORTED_MASK;
    id->reserved0 = 0u;
}

static int host_all_zero64(const uint64_t *v, size_t n)
{
    size_t i;
    for (i = 0u; i < n; i++) {
        if (v[i] != 0u) {
            return 0;
        }
    }
    return 1;
}

static cinebridge_status host_cfg_validate(const cinebridge_host_config *cfg,
                                           uint32_t *out_caps)
{
    uint32_t known_caps = CINEBRIDGE_CAP_DMA_BUFFERS | CINEBRIDGE_CAP_SURFACE_MAPPING |
                          CINEBRIDGE_CAP_IRQ_BIT20 | CINEBRIDGE_CAP_ASYNC_NOTIFY |
                          CINEBRIDGE_CAP_PHYS_ADDR | CINEBRIDGE_CAP_DART_TRANSLATION |
                          CINEBRIDGE_CAP_GART_TRANSLATION;
    uint32_t caps;
    if (cfg == NULL || out_caps == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (cfg->struct_size != (uint32_t)sizeof(cinebridge_host_config)) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (cfg->abi_version != CINEBRIDGE_ABI_VERSION) {
        return CINEBRIDGE_ERR_BAD_ABI;
    }
    if (cfg->reserved0 != 0u || !host_all_zero64(cfg->reserved, 2u)) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (!cinebridge_is_power_of_two_u64((uint64_t)cfg->page_size) ||
        cfg->page_size < CINEBRIDGE_PAGE_SIZE_MIN || cfg->page_size > CINEBRIDGE_PAGE_SIZE_MAX) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (cfg->iova_bits == 0u || cfg->iova_bits > CINEBRIDGE_IOVA_BITS_MAX) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (cfg->addr_kind != (uint32_t)CINEBRIDGE_ADDR_DART_IOVA &&
        cfg->addr_kind != (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA &&
        cfg->addr_kind != (uint32_t)CINEBRIDGE_ADDR_PHYSICAL_IDENTITY) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if ((cfg->capability_flags & ~known_caps) != 0u) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if ((cfg->capability_flags & CINEBRIDGE_CAP_DART_TRANSLATION) != 0u &&
        (cfg->capability_flags & CINEBRIDGE_CAP_GART_TRANSLATION) != 0u) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (cfg->max_clients > CB_HOST_MAX_CLIENTS) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if ((cfg->flags & ~CINEBRIDGE_HOST_CFG_ALLOW_PHYS_CONTIGUOUS) != 0u) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (cfg->capability_flags == 0u) {
        caps = CINEBRIDGE_CAP_DMA_BUFFERS | CINEBRIDGE_CAP_SURFACE_MAPPING |
               CINEBRIDGE_CAP_IRQ_BIT20;
        if (cfg->addr_kind == (uint32_t)CINEBRIDGE_ADDR_DART_IOVA) {
            caps |= CINEBRIDGE_CAP_DART_TRANSLATION;
        } else if (cfg->addr_kind == (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA) {
            caps |= CINEBRIDGE_CAP_GART_TRANSLATION;
        }
        if ((cfg->flags & CINEBRIDGE_HOST_CFG_ALLOW_PHYS_CONTIGUOUS) != 0u) {
            caps |= CINEBRIDGE_CAP_PHYS_ADDR;
        }
    } else {
        caps = cfg->capability_flags;
    }
    *out_caps = caps;
    return CINEBRIDGE_OK;
}

cinebridge_status cinebridge_host_default_config(cinebridge_host_config *out)
{
    if (out == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    cinebridge_zero_mem((void *)out, sizeof(*out));
    out->struct_size = (uint32_t)sizeof(*out);
    out->abi_version = CINEBRIDGE_ABI_VERSION;
    out->page_size = 16384u; /* synthetic page policy (16 KiB is external/UNCONFIRMED for XNU) */
    out->iova_bits = 32u;
    out->addr_kind = (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA;
    out->device_type = 10u;
    out->chip_id = 0x8011u;
    out->core_id = 0x00000309u;  /* synthetic placeholder, not a hardware reading */
    out->core_rev = 0x0000000au; /* synthetic placeholder, not a hardware reading */
    out->pipe_count = 2u;
    out->fw_id = 0x9c92d132u;    /* target DEVA REL_812.0_14_Deva descriptor id (.14, Gate 2 baseline) [VERIFIED local P1.1/P1.2] */
    out->fw_size = 97944u;       /* .14 firmware size (0x17e98) [VERIFIED local] */
    out->fw_min_mtx_mem = 0xa1a0u;
    out->mtx_memory_size = 0xa1a0u; /* synthetic default matching .14 min_mtx_mem; runtime 0x500 value UNCONFIRMED */
    out->capability_flags = CINEBRIDGE_CAP_DMA_BUFFERS | CINEBRIDGE_CAP_SURFACE_MAPPING |
                            CINEBRIDGE_CAP_IRQ_BIT20 | CINEBRIDGE_CAP_GART_TRANSLATION;
    out->max_clients = CB_HOST_MAX_CLIENTS;
    out->flags = 0u;
    out->reserved0 = 0u;
    out->reserved[0] = 0u;
    out->reserved[1] = 0u;
    return CINEBRIDGE_OK;
}

/* ------------------------------------------------------------------------- */
/* Resource lookup                                                           */
/* ------------------------------------------------------------------------- */

static host_client *host_find_client(cinebridge_host_t *h, uint64_t handle,
                                     uint32_t *slot_out, cinebridge_status *st)
{
    uint32_t slot;
    host_client *c;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_CLIENT)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= CB_HOST_MAX_CLIENTS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    c = &h->clients[slot];
    if (!c->active) {
        *st = (c->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != c->gen) {
        *st = CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    if (slot_out != NULL) {
        *slot_out = slot;
    }
    return c;
}

static host_buffer *host_find_buffer(cinebridge_host_t *h, uint64_t handle, int owner,
                                     uint32_t *slot_out, cinebridge_status *st)
{
    uint32_t slot;
    host_buffer *b;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_DMA)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= CB_HOST_MAX_BUFFERS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    b = &h->buffers[slot];
    if (!b->active) {
        *st = (b->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != b->gen) {
        *st = CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (b->owner != owner) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    if (slot_out != NULL) {
        *slot_out = slot;
    }
    return b;
}

static host_dma_map *host_find_dma_map(cinebridge_host_t *h, uint64_t handle, int owner,
                                       uint32_t *slot_out, cinebridge_status *st)
{
    uint32_t slot;
    host_dma_map *mp;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_DMA_MAP)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= CB_HOST_MAX_DMA_MAPS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    mp = &h->dma_maps[slot];
    if (!mp->active) {
        *st = (mp->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != mp->gen) {
        *st = CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (mp->owner != owner) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    if (slot_out != NULL) {
        *slot_out = slot;
    }
    return mp;
}

static host_surf_map *host_find_surf_map(cinebridge_host_t *h, uint64_t handle, int owner,
                                         uint32_t *slot_out, cinebridge_status *st)
{
    uint32_t slot;
    host_surf_map *sm;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_SURF_MAP)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= CB_HOST_MAX_SURF_MAPS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    sm = &h->surf_maps[slot];
    if (!sm->active) {
        *st = (sm->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != sm->gen) {
        *st = CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (sm->owner != owner) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    if (slot_out != NULL) {
        *slot_out = slot;
    }
    return sm;
}

static host_irq *host_find_irq_owned(cinebridge_host_t *h, uint64_t handle, int owner,
                                     uint32_t *slot_out, cinebridge_status *st)
{
    uint32_t slot;
    host_irq *irq;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_IRQ)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= CB_HOST_MAX_IRQS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    irq = &h->irqs[slot];
    if (!irq->active) {
        *st = (irq->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != irq->gen) {
        *st = CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (irq->owner != owner) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    if (slot_out != NULL) {
        *slot_out = slot;
    }
    return irq;
}

static host_irq *host_sim_find_irq(cinebridge_host_t *h, uint64_t handle,
                                   uint32_t *slot_out, cinebridge_status *st)
{
    uint32_t slot;
    host_irq *irq;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_IRQ)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= CB_HOST_MAX_IRQS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    irq = &h->irqs[slot];
    if (!irq->active) {
        *st = (irq->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != irq->gen) {
        *st = CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    if (slot_out != NULL) {
        *slot_out = slot;
    }
    return irq;
}

static cinebridge_status host_require_ready(const cinebridge_host_t *h)
{
    if (h->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
        return CINEBRIDGE_ERR_FAULTED;
    }
    if (h->state != (uint32_t)CINEBRIDGE_DEVICE_READY) {
        return CINEBRIDGE_ERR_NOT_POWERED;
    }
    return CINEBRIDGE_OK;
}

/* ------------------------------------------------------------------------- */
/* Resource release / sweep                                                  */
/* ------------------------------------------------------------------------- */

static void host_release_dma_map_idx(cinebridge_host_t *h, uint32_t slot,
                                     host_cleanup_counts *counts)
{
    host_dma_map *mp = &h->dma_maps[slot];
    if (!mp->active) {
        return;
    }
    if (mp->buffer_slot >= 0 && mp->buffer_slot < (int)CB_HOST_MAX_BUFFERS) {
        host_buffer *b = &h->buffers[mp->buffer_slot];
        if (b->map_slot == (int)slot) {
            b->map_slot = -1;
        }
    }
    (void)cb_shim_dma_iova_free(&h->dma, mp->iova);
    mp->active = 0;
    mp->gen = host_next_gen(mp->gen);
    if (counts != NULL) {
        counts->dma_maps_freed++;
    }
}

static void host_release_buffer_idx(cinebridge_host_t *h, uint32_t slot,
                                    host_cleanup_counts *counts, int adjust_client)
{
    host_buffer *b = &h->buffers[slot];
    if (!b->active) {
        return;
    }
    if (b->map_slot >= 0 && b->map_slot < (int)CB_HOST_MAX_DMA_MAPS) {
        host_release_dma_map_idx(h, (uint32_t)b->map_slot, counts);
    }
    (void)cb_shim_dma_free(&h->dma, b->shim_token);
    if (adjust_client && b->owner >= 0 && b->owner < (int)CB_HOST_MAX_CLIENTS) {
        host_client *c = &h->clients[b->owner];
        if (c->active) {
            if (c->dma_bytes >= b->size) {
                c->dma_bytes -= b->size;
            } else {
                c->dma_bytes = 0u;
            }
            if (c->dma_buffer_count > 0u) {
                c->dma_buffer_count--;
            }
        }
    }
    if (counts != NULL) {
        counts->dma_buffers_freed++;
        counts->dma_bytes_freed += b->size;
    }
    b->active = 0;
    b->gen = host_next_gen(b->gen);
    b->map_slot = -1;
}

static void host_release_surf_map_idx(cinebridge_host_t *h, uint32_t slot,
                                      host_cleanup_counts *counts)
{
    host_surf_map *sm = &h->surf_maps[slot];
    uint32_t i;
    if (!sm->active) {
        return;
    }
    for (i = 0u; i < sm->plane_count && i < CINEBRIDGE_SURFACE_MAX_PLANES; i++) {
        (void)cb_shim_dma_iova_free(&h->dma, sm->planes[i].iova);
    }
    (void)cb_shim_surface_release(&h->surfaces, sm->surface_id);
    if (sm->owner >= 0 && sm->owner < (int)CB_HOST_MAX_CLIENTS) {
        host_client *c = &h->clients[sm->owner];
        if (c->active && c->surface_map_count > 0u) {
            c->surface_map_count--;
        }
    }
    if (counts != NULL) {
        counts->surface_maps_freed++;
    }
    sm->active = 0;
    sm->gen = host_next_gen(sm->gen);
}

static uint32_t host_release_irq_idx(cinebridge_host_t *h, uint32_t slot,
                                     host_cleanup_counts *counts)
{
    host_irq *irq = &h->irqs[slot];
    uint32_t dropped;
    if (!irq->active) {
        return 0u;
    }
    dropped = irq->count + irq->overflow_marker_pending;
    h->events_discarded += (uint64_t)dropped;
    if (counts != NULL) {
        counts->events_discarded += dropped;
        counts->irqs_disarmed++;
    }
    free(irq->events);
    free(irq->kicks);
    irq->events = NULL;
    irq->kicks = NULL;
    irq->count = 0u;
    irq->head = 0u;
    irq->kick_count = 0u;
    irq->outstanding_kicks = 0u;
    irq->overflow_flag = 0u;
    irq->overflow_marker_pending = 0u;
    if (irq->owner >= 0 && irq->owner < (int)CB_HOST_MAX_CLIENTS) {
        host_client *c = &h->clients[irq->owner];
        if (c->irq_slot == (int)slot) {
            c->irq_slot = -1;
        }
    }
    irq->active = 0;
    irq->gen = host_next_gen(irq->gen);
    return dropped;
}

static void host_sweep_client(cinebridge_host_t *h, uint32_t ci,
                              host_cleanup_counts *counts)
{
    uint32_t i;
    for (i = 0u; i < CB_HOST_MAX_BUFFERS; i++) {
        if (h->buffers[i].active && h->buffers[i].owner == (int)ci) {
            host_release_buffer_idx(h, i, counts, 0);
        }
    }
    for (i = 0u; i < CB_HOST_MAX_DMA_MAPS; i++) {
        if (h->dma_maps[i].active && h->dma_maps[i].owner == (int)ci) {
            host_release_dma_map_idx(h, i, counts);
        }
    }
    for (i = 0u; i < CB_HOST_MAX_SURF_MAPS; i++) {
        if (h->surf_maps[i].active && h->surf_maps[i].owner == (int)ci) {
            host_release_surf_map_idx(h, i, counts);
        }
    }
    for (i = 0u; i < CB_HOST_MAX_IRQS; i++) {
        if (h->irqs[i].active && h->irqs[i].owner == (int)ci) {
            (void)host_release_irq_idx(h, i, counts);
        }
    }
    h->clients[ci].dma_bytes = 0u;
    h->clients[ci].dma_buffer_count = 0u;
    h->clients[ci].surface_map_count = 0u;
    h->clients[ci].irq_slot = -1;
}

static void host_sweep_all(cinebridge_host_t *h, host_cleanup_counts *counts)
{
    uint32_t i;
    for (i = 0u; i < CB_HOST_MAX_CLIENTS; i++) {
        host_sweep_client(h, i, counts);
    }
    /* Safety net: release any orphaned resources not tied to a known client. */
    for (i = 0u; i < CB_HOST_MAX_BUFFERS; i++) {
        if (h->buffers[i].active) {
            host_release_buffer_idx(h, i, counts, 0);
        }
    }
    for (i = 0u; i < CB_HOST_MAX_DMA_MAPS; i++) {
        if (h->dma_maps[i].active) {
            host_release_dma_map_idx(h, i, counts);
        }
    }
    for (i = 0u; i < CB_HOST_MAX_SURF_MAPS; i++) {
        if (h->surf_maps[i].active) {
            host_release_surf_map_idx(h, i, counts);
        }
    }
    for (i = 0u; i < CB_HOST_MAX_IRQS; i++) {
        if (h->irqs[i].active) {
            (void)host_release_irq_idx(h, i, counts);
        }
    }
}

static void host_sweep_device(cinebridge_host_t *h, host_cleanup_counts *counts)
{
    host_sweep_all(h, counts);
    cb_shim_mmio_reset_regs(&h->mmio);
    cb_shim_irq_clear_pending(&h->shim_irq);
}

/* ------------------------------------------------------------------------- */
/* Event / IRQ simulation                                                     */
/* ------------------------------------------------------------------------- */

static void host_event_push(cinebridge_host_t *h, host_irq *irq,
                            const cinebridge_event *ev)
{
    if (irq->count >= irq->depth) {
        irq->dropped_total++;
        h->overflow_drops++;
        irq->overflow_flag = 1u;
        irq->overflow_marker_pending = 1u;
        return;
    }
    {
        uint32_t tail = (irq->head + irq->count) % irq->depth;
        irq->events[tail] = *ev;
        irq->count++;
    }
}

static uint32_t host_event_pop(host_irq *irq, cinebridge_event *out)
{
    if (irq->count == 0u) {
        return 0u;
    }
    *out = irq->events[irq->head];
    irq->head = (irq->head + 1u) % irq->depth;
    irq->count--;
    return 1u;
}

/*
 * Simulated ISR path: device/firmware sets status bits in 0x410 and raises
 * the interrupt line; filter reads 0x410, requires BIT20, writes 0x414=BIT20,
 * clears 0x410 BIT20, ticks the clock and queues the event (with overflow
 * policy).  This is a deterministic single-threaded model of the contract
 * semantics, not real interrupt code.
 */
static void host_sim_raise_locked(cinebridge_host_t *h, host_irq *irq,
                                  cinebridge_event *ev, uint32_t irq_status_bits)
{
    uint32_t pending;
    uint32_t status = 0u;
    (void)cb_shim_mmio_hw_or32(&h->mmio, 0x410u, irq_status_bits);
    (void)cb_shim_irq_raise(&h->shim_irq, irq_status_bits);
    pending = cb_shim_irq_take(&h->shim_irq);
    (void)cb_shim_mmio_read32(&h->mmio, 0x410u, &status);
    if ((pending & status & CINEBRIDGE_IRQ_BIT20) == 0u) {
        return; /* spurious: no event */
    }
    (void)cb_shim_mmio_host_write32(&h->mmio, 0x414u, CINEBRIDGE_IRQ_BIT20);
    (void)cb_shim_mmio_hw_and32(&h->mmio, 0x410u, ~CINEBRIDGE_IRQ_BIT20);
    ev->event_seq = irq->next_event_seq++;
    ev->irq_status = status;
    ev->irq_clear = CINEBRIDGE_IRQ_BIT20;
    ev->timestamp_ns = cb_shim_clock_tick(&h->clock, CB_HOST_EVENT_DELTA_NS);
    host_event_push(h, irq, ev);
}

static void host_classify_fw_message(uint32_t msg_id, uint32_t *out_kind,
                                     uint32_t *out_result)
{
    if (msg_id == 0xC0u) {
        *out_kind = (uint32_t)CINEBRIDGE_EVENT_FW_COMPLETION;
        *out_result = CINEBRIDGE_FW_RESULT_COMPLETION;
    } else if (msg_id == 0xC7u) {
        *out_kind = (uint32_t)CINEBRIDGE_EVENT_FW_PANIC;
        *out_result = CINEBRIDGE_FW_RESULT_PANIC;
    } else if ((msg_id >= 0xD1u && msg_id <= 0xD4u) ||
               (msg_id >= 0xE1u && msg_id <= 0xE4u)) {
        *out_kind = (uint32_t)CINEBRIDGE_EVENT_FW_ERROR;
        *out_result = CINEBRIDGE_FW_RESULT_COMPLETION;
    } else if (msg_id == 0xC6u) {
        /* contiguity warning takes an error path locally; result code [UNCONFIRMED] */
        *out_kind = (uint32_t)CINEBRIDGE_EVENT_FW_ERROR;
        *out_result = CINEBRIDGE_FW_RESULT_COMPLETION;
    } else {
        *out_kind = (uint32_t)CINEBRIDGE_EVENT_FW_UNKNOWN;
        *out_result = CINEBRIDGE_FW_RESULT_UNKNOWN;
    }
}

static int host_irq_consume_kick(host_irq *irq, uint64_t kick_seq, uint64_t *out_token)
{
    uint32_t i;
    for (i = 0u; i < irq->kick_count; i++) {
        if (irq->kicks[i].kick_seq == kick_seq) {
            uint32_t j;
            *out_token = irq->kicks[i].job_token;
            for (j = i + 1u; j < irq->kick_count; j++) {
                irq->kicks[j - 1u] = irq->kicks[j];
            }
            irq->kick_count--;
            irq->outstanding_kicks = (uint64_t)irq->kick_count;
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Opcode handlers                                                           */
/* ------------------------------------------------------------------------- */

static cinebridge_status host_op_open(cinebridge_host_t *h,
                                      const cinebridge_open_req *q,
                                      cinebridge_open_resp *r)
{
    uint32_t i;
    int found = -1;
    if (q->client_flags != 0u || q->reserved0 != 0u ||
        q->reserved[0] != 0u || q->reserved[1] != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_CLIENT_OPEN,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    for (i = 0u; i < h->max_clients; i++) {
        if (!h->clients[i].active) {
            found = (int)i;
            break;
        }
    }
    if (found < 0) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_CLIENT_OPEN,
                         q->hdr.seq, CINEBRIDGE_ERR_QUOTA_EXCEEDED,
                         CINEBRIDGE_STAGE_ALLOC);
    }
    {
        host_client *c = &h->clients[found];
        c->active = 1;
        c->gen = host_next_gen(c->gen);
        if (h->next_task_id == 0u) {
            h->next_task_id = 1u;
        }
        c->task_id = h->next_task_id++;
        if (h->next_task_id == 0u) {
            h->next_task_id = 1u;
        }
        c->dma_bytes = 0u;
        c->dma_buffer_count = 0u;
        c->surface_map_count = 0u;
        c->irq_slot = -1;
        host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_CLIENT_OPEN, q->hdr.seq);
        r->client_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_CLIENT,
                                                  c->gen, (uint32_t)found);
        host_fill_identity(h, &r->identity);
        r->max_dma_alloc_bytes = (uint32_t)CINEBRIDGE_DMA_MAX_ALLOC_BYTES;
        r->max_surface_bytes = (uint32_t)CINEBRIDGE_SURFACE_MAX_BYTES;
        r->iova_bits = h->cfg.iova_bits;
        r->page_size = h->cfg.page_size;
        r->max_dma_buffers = CB_HOST_MAX_BUFFERS;
        r->max_surface_maps = CB_HOST_MAX_SURF_MAPS;
        r->max_outstanding_kicks = CINEBRIDGE_IRQ_QUEUE_MAX;
        r->max_queue_depth = CINEBRIDGE_IRQ_QUEUE_MAX;
    }
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_close(cinebridge_host_t *h,
                                       const cinebridge_close_req *q,
                                       cinebridge_close_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    uint32_t slot = 0u;
    host_cleanup_counts counts;
    if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_CLIENT_CLOSE,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &slot, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_CLIENT_CLOSE,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    memset(&counts, 0, sizeof(counts));
    host_sweep_client(h, slot, &counts);
    c->active = 0;
    c->gen = host_next_gen(c->gen);
    host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_CLIENT_CLOSE, q->hdr.seq);
    r->dma_buffers_freed = counts.dma_buffers_freed;
    r->surface_maps_unmapped = counts.surface_maps_freed;
    r->irqs_disarmed = counts.irqs_disarmed;
    r->events_discarded = counts.events_discarded;
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_device(cinebridge_host_t *h,
                                        const cinebridge_device_control_req *q,
                                        cinebridge_device_control_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    host_cleanup_counts counts;
    uint32_t slot = 0u;
    if (q->control_flags != 0u || q->reserved0 != 0u ||
        q->reserved[0] != 0u || q->reserved[1] != 0u ||
        q->reserved[2] != 0u || q->reserved[3] != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DEVICE_CONTROL,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    if (q->timeout_ms > CINEBRIDGE_DEVICE_TIMEOUT_MAX_MS) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DEVICE_CONTROL,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &slot, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DEVICE_CONTROL,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    (void)slot;
    memset(&counts, 0, sizeof(counts));
    switch (q->action) {
    case CINEBRIDGE_DEVICE_ACT_IDENTIFY:
        break;
    case CINEBRIDGE_DEVICE_ACT_POWER_ON:
        if (h->state == (uint32_t)CINEBRIDGE_DEVICE_READY) {
            break;
        }
        if (h->state == (uint32_t)CINEBRIDGE_DEVICE_DOWN ||
            h->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
            if (h->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
                host_sweep_device(h, &counts);
            }
            h->state = (uint32_t)CINEBRIDGE_DEVICE_READY;
            h->device_generation = host_next_gen(h->device_generation);
        } else {
            return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DEVICE_CONTROL,
                             q->hdr.seq, CINEBRIDGE_ERR_BAD_STATE, CINEBRIDGE_STAGE_STATE);
        }
        break;
    case CINEBRIDGE_DEVICE_ACT_RESET:
        if (h->state != (uint32_t)CINEBRIDGE_DEVICE_READY &&
            h->state != (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
            return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DEVICE_CONTROL,
                             q->hdr.seq, CINEBRIDGE_ERR_BAD_STATE, CINEBRIDGE_STAGE_STATE);
        }
        host_sweep_device(h, &counts);
        h->state = (uint32_t)CINEBRIDGE_DEVICE_READY;
        h->device_generation = host_next_gen(h->device_generation);
        h->reset_count++;
        break;
    case CINEBRIDGE_DEVICE_ACT_POWER_OFF:
        if (h->state == (uint32_t)CINEBRIDGE_DEVICE_DOWN) {
            break;
        }
        host_sweep_device(h, &counts);
        h->state = (uint32_t)CINEBRIDGE_DEVICE_DOWN;
        h->device_generation = host_next_gen(h->device_generation);
        break;
    default:
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DEVICE_CONTROL,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DEVICE_CONTROL, q->hdr.seq);
    host_fill_identity(h, &r->identity);
    r->power_domain_mask = (h->state == (uint32_t)CINEBRIDGE_DEVICE_READY) ? 1u : 0u;
    r->clock_mask = (h->state == (uint32_t)CINEBRIDGE_DEVICE_READY) ? 1u : 0u;
    r->reset_count = h->reset_count;
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_dma_alloc(cinebridge_host_t *h,
                                           const cinebridge_dma_alloc_req *q,
                                           cinebridge_dma_alloc_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    uint32_t cidx = 0u;
    uint64_t alignment;
    uint64_t rounded = 0u;
    uint32_t i;
    int found = -1;
    if (q->reserved0 != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u ||
        (q->dma_flags & ~CINEBRIDGE_DMA_FLAG_ALLOWED_BITS) != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    st = host_require_ready(h);
    if (st != CINEBRIDGE_OK) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_STATE);
    }
    if ((q->dma_flags & CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS) != 0u &&
        (h->flags & CINEBRIDGE_HOST_CFG_ALLOW_PHYS_CONTIGUOUS) == 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, CINEBRIDGE_ERR_UNSUPPORTED,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    alignment = q->alignment;
    if (alignment == 0u) {
        alignment = (uint64_t)h->cfg.page_size;
    }
    if (!cinebridge_is_power_of_two_u64(alignment) ||
        alignment < (uint64_t)h->cfg.page_size ||
        alignment > CINEBRIDGE_DMA_MAX_ALIGNMENT) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, CINEBRIDGE_ERR_ALIGNMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    if (q->size == 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    st = cinebridge_align_up_u64(q->size, (uint64_t)h->cfg.page_size, &rounded);
    if (st != CINEBRIDGE_OK || rounded == 0u || rounded > CINEBRIDGE_DMA_MAX_ALLOC_BYTES) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq,
                         (st != CINEBRIDGE_OK) ? st : CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    if (c->dma_bytes > CINEBRIDGE_DMA_MAX_CLIENT_BYTES - rounded ||
        c->dma_buffer_count >= CB_HOST_MAX_BUFFERS) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, CINEBRIDGE_ERR_QUOTA_EXCEEDED,
                         CINEBRIDGE_STAGE_ALLOC);
    }
    if ((h->sim_fault_mask & CINEBRIDGE_SIM_FAULT_DMA_ALLOC) != 0u) {
        h->sim_fault_mask &= ~CINEBRIDGE_SIM_FAULT_DMA_ALLOC;
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, CINEBRIDGE_ERR_NO_MEMORY,
                         CINEBRIDGE_STAGE_ALLOC);
    }
    for (i = 0u; i < CB_HOST_MAX_BUFFERS; i++) {
        if (!h->buffers[i].active) {
            found = (int)i;
            break;
        }
    }
    if (found < 0) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                         q->hdr.seq, CINEBRIDGE_ERR_QUOTA_EXCEEDED,
                         CINEBRIDGE_STAGE_ALLOC);
    }
    {
        host_buffer *b = &h->buffers[found];
        uint64_t token = 0u;
        uint64_t shim_size = 0u;
        if (cb_shim_dma_alloc(&h->dma, rounded, alignment, (uint64_t)found,
                              &token, &shim_size) != 0 || shim_size != rounded) {
            return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC,
                             q->hdr.seq, CINEBRIDGE_ERR_NO_MEMORY,
                             CINEBRIDGE_STAGE_ALLOC);
        }
        b->active = 1;
        b->gen = host_next_gen(b->gen);
        b->owner = (int)cidx;
        b->size = rounded;
        b->alignment = alignment;
        b->shim_token = token;
        b->page_size = h->cfg.page_size;
        b->dma_flags = q->dma_flags & CINEBRIDGE_DMA_FLAG_ALLOWED_BITS;
        b->map_slot = -1;
        b->user_va = token;
        c->dma_bytes += rounded;
        c->dma_buffer_count++;
        host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_ALLOC, q->hdr.seq);
        r->buffer_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA,
                                                  b->gen, (uint32_t)found);
        r->alloc_size = b->size;
        r->alignment = b->alignment;
        r->user_va = b->user_va;
        r->page_size = b->page_size;
        r->dma_flags = b->dma_flags;
    }
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_dma_map(cinebridge_host_t *h,
                                         const cinebridge_dma_map_req *q,
                                         cinebridge_dma_map_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    host_buffer *b;
    uint32_t cidx = 0u;
    uint32_t bslot = 0u;
    uint64_t length = 0u;
    uint64_t span = 0u;
    uint64_t iova = 0u;
    uint64_t iova_last = 0u;
    uint32_t i;
    int found = -1;
    if (q->reserved0 != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u ||
        (q->map_flags & ~CINEBRIDGE_MAP_FLAG_ALLOWED_BITS) != 0u ||
        q->map_flags == 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    st = host_require_ready(h);
    if (st != CINEBRIDGE_OK) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_STATE);
    }
    b = host_find_buffer(h, q->buffer_handle, (int)cidx, &bslot, &st);
    if (b == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    if (b->map_slot >= 0) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_MAP_IN_USE,
                         CINEBRIDGE_STAGE_STATE);
    }
    st = cinebridge_validate_subrange_u64(b->size, q->offset, q->length,
                                          (uint64_t)b->page_size, &length);
    if (st != CINEBRIDGE_OK) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_VALIDATE);
    }
    if ((h->sim_fault_mask & CINEBRIDGE_SIM_FAULT_DMA_MAP) != 0u) {
        h->sim_fault_mask &= ~CINEBRIDGE_SIM_FAULT_DMA_MAP;
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_IO, CINEBRIDGE_STAGE_MAP);
    }
    st = cinebridge_align_up_u64(length, (uint64_t)b->page_size, &span);
    if (st != CINEBRIDGE_OK || span == 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE,
                         CINEBRIDGE_STAGE_MAP);
    }
    for (i = 0u; i < CB_HOST_MAX_DMA_MAPS; i++) {
        if (!h->dma_maps[i].active) {
            found = (int)i;
            break;
        }
    }
    if (found < 0) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_QUOTA_EXCEEDED,
                         CINEBRIDGE_STAGE_ALLOC);
    }
    if (cb_shim_dma_iova_alloc(&h->dma, length, (uint64_t)b->page_size,
                               h->cfg.addr_kind, (uint64_t)bslot, &iova) != 0) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE,
                         CINEBRIDGE_STAGE_MAP);
    }
    iova_last = iova + span - (uint64_t)b->page_size;
    if (!cinebridge_iova_is_valid(iova, h->cfg.iova_bits, b->page_size) ||
        !cinebridge_iova_is_valid(iova_last, h->cfg.iova_bits, b->page_size)) {
        (void)cb_shim_dma_iova_free(&h->dma, iova);
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE,
                         CINEBRIDGE_STAGE_MAP);
    }
    {
        host_dma_map *mp = &h->dma_maps[found];
        mp->active = 1;
        mp->gen = host_next_gen(mp->gen);
        mp->owner = (int)cidx;
        mp->buffer_slot = (int)bslot;
        mp->iova = iova;
        mp->length = length;
        mp->map_flags = q->map_flags;
        b->map_slot = found;
        host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_MAP, q->hdr.seq);
        r->mapping_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA_MAP,
                                                   mp->gen, (uint32_t)found);
        r->buffer_handle = q->buffer_handle;
        r->iova = iova;
        r->length = length;
        r->addr_kind = h->cfg.addr_kind;
        r->segment_count = 1u;
        if (h->cfg.addr_kind == (uint32_t)CINEBRIDGE_ADDR_PHYSICAL_IDENTITY) {
            r->phys_addr = iova;
        } else if ((b->dma_flags & CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS) != 0u) {
            r->phys_addr = UINT64_C(0x80000000) + (iova & UINT64_C(0x0FFFFFFF));
        } else {
            r->phys_addr = 0u;
        }
    }
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_dma_unmap(cinebridge_host_t *h,
                                           const cinebridge_dma_unmap_req *q,
                                           cinebridge_dma_unmap_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    host_dma_map *mp;
    uint32_t cidx = 0u;
    uint32_t mslot = 0u;
    uint32_t bslot;
    if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_UNMAP,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_UNMAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    mp = host_find_dma_map(h, q->mapping_handle, (int)cidx, &mslot, &st);
    if (mp == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_UNMAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    bslot = (uint32_t)mp->buffer_slot;
    host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_UNMAP, q->hdr.seq);
    r->mapping_handle = q->mapping_handle;
    r->buffer_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA,
                                              h->buffers[bslot].gen, bslot);
    r->iova = mp->iova;
    r->length = mp->length;
    host_release_dma_map_idx(h, mslot, NULL);
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_dma_free(cinebridge_host_t *h,
                                          const cinebridge_dma_free_req *q,
                                          cinebridge_dma_free_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    host_buffer *b;
    uint32_t cidx = 0u;
    uint32_t bslot = 0u;
    if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_FREE,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_FREE,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    b = host_find_buffer(h, q->buffer_handle, (int)cidx, &bslot, &st);
    if (b == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_FREE,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    if (b->map_slot >= 0) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_FREE,
                         q->hdr.seq, CINEBRIDGE_ERR_MAP_IN_USE,
                         CINEBRIDGE_STAGE_STATE);
    }
    {
        uint64_t released = b->size;
        host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_DMA_FREE, q->hdr.seq);
        r->buffer_handle = q->buffer_handle;
        r->released_bytes = released;
        host_release_buffer_idx(h, bslot, NULL, 1);
    }
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_surface_map(cinebridge_host_t *h,
                                             const cinebridge_surface_map_req *q,
                                             cinebridge_surface_map_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    uint32_t cidx = 0u;
    const cb_shim_surface_desc *sd = NULL;
    int rc;
    uint32_t i;
    int found = -1;
    uint64_t allocated[CINEBRIDGE_SURFACE_MAX_PLANES];
    uint32_t allocated_count = 0u;
    if (q->reserved[0] != 0u || q->reserved[1] != 0u ||
        (q->map_flags & ~CINEBRIDGE_MAP_FLAG_ALLOWED_BITS) != 0u ||
        q->map_flags == 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    if (q->surface_id == 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    st = host_require_ready(h);
    if (st != CINEBRIDGE_OK) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_STATE);
    }
    rc = cb_shim_surface_acquire(&h->surfaces, q->surface_id, c->task_id, &sd);
    if (rc == CB_SHIM_SURFACE_NOT_FOUND) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_SURFACE_NOT_FOUND,
                         CINEBRIDGE_STAGE_LOOKUP);
    }
    if (rc == CB_SHIM_SURFACE_NOT_OWNED) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_SURFACE_NOT_OWNED,
                         CINEBRIDGE_STAGE_LOOKUP);
    }
    if (rc != CB_SHIM_SURFACE_OK || sd == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_INTERNAL,
                         CINEBRIDGE_STAGE_LOOKUP);
    }
    if (sd->plane_count == 0u || sd->plane_count > CINEBRIDGE_SURFACE_MAX_PLANES ||
        sd->total_bytes == 0u || sd->total_bytes > CINEBRIDGE_SURFACE_MAX_BYTES) {
        (void)cb_shim_surface_release(&h->surfaces, q->surface_id);
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    if (c->surface_map_count >= CB_HOST_MAX_SURF_MAPS) {
        (void)cb_shim_surface_release(&h->surfaces, q->surface_id);
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_QUOTA_EXCEEDED,
                         CINEBRIDGE_STAGE_ALLOC);
    }
    for (i = 0u; i < CB_HOST_MAX_SURF_MAPS; i++) {
        if (!h->surf_maps[i].active) {
            found = (int)i;
            break;
        }
    }
    if (found < 0) {
        (void)cb_shim_surface_release(&h->surfaces, q->surface_id);
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                         q->hdr.seq, CINEBRIDGE_ERR_QUOTA_EXCEEDED,
                         CINEBRIDGE_STAGE_ALLOC);
    }
    for (i = 0u; i < sd->plane_count; i++) {
        const cb_shim_surface_plane *pd = &sd->planes[i];
        uint64_t iova = 0u;
        if (pd->size == 0u || pd->offset > sd->total_bytes ||
            pd->size > sd->total_bytes - pd->offset) {
            st = CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE;
            goto rollback;
        }
        if ((h->sim_fault_mask & CINEBRIDGE_SIM_FAULT_SURFACE_MAP) != 0u ||
            i == sd->fail_plane_index) {
            h->sim_fault_mask &= ~CINEBRIDGE_SIM_FAULT_SURFACE_MAP;
            st = CINEBRIDGE_ERR_IO;
            goto rollback;
        }
        if (cb_shim_dma_iova_alloc(&h->dma, pd->size, (uint64_t)h->cfg.page_size,
                                   h->cfg.addr_kind, (uint64_t)q->surface_id,
                                   &iova) != 0) {
            st = CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE;
            goto rollback;
        }
        if (!cinebridge_iova_is_valid(iova, h->cfg.iova_bits, h->cfg.page_size)) {
            (void)cb_shim_dma_iova_free(&h->dma, iova);
            st = CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE;
            goto rollback;
        }
        allocated[allocated_count++] = iova;
    }
    {
        host_surf_map *sm = &h->surf_maps[found];
        sm->active = 1;
        sm->gen = host_next_gen(sm->gen);
        sm->owner = (int)cidx;
        sm->surface_id = q->surface_id;
        sm->map_flags = q->map_flags;
        sm->plane_count = sd->plane_count;
        sm->total_bytes = sd->total_bytes;
        for (i = 0u; i < sd->plane_count; i++) {
            sm->planes[i].iova = allocated[i];
            sm->planes[i].size = sd->planes[i].size;
            sm->planes[i].offset = sd->planes[i].offset;
            sm->planes[i].stride = sd->planes[i].stride;
            sm->planes[i].width = sd->planes[i].width;
            sm->planes[i].height = sd->planes[i].height;
            sm->planes[i].plane_index = i;
        }
        c->surface_map_count++;
        host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP, q->hdr.seq);
        r->mapping_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_SURF_MAP,
                                                   sm->gen, (uint32_t)found);
        r->surface_id = sm->surface_id;
        r->plane_count = sm->plane_count;
        r->addr_kind = h->cfg.addr_kind;
        r->map_flags = sm->map_flags;
        r->total_bytes = sm->total_bytes;
        for (i = 0u; i < sm->plane_count; i++) {
            r->planes[i] = sm->planes[i];
        }
    }
    return CINEBRIDGE_OK;

rollback:
    for (i = 0u; i < allocated_count; i++) {
        (void)cb_shim_dma_iova_free(&h->dma, allocated[i]);
    }
    (void)cb_shim_surface_release(&h->surfaces, q->surface_id);
    return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_MAP,
                     q->hdr.seq, st,
                     (st == CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE) ? CINEBRIDGE_STAGE_VALIDATE
                                                              : CINEBRIDGE_STAGE_MAP);
}

static cinebridge_status host_op_surface_unmap(cinebridge_host_t *h,
                                               const cinebridge_surface_unmap_req *q,
                                               cinebridge_surface_unmap_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    host_surf_map *sm;
    uint32_t cidx = 0u;
    uint32_t sslot = 0u;
    if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_UNMAP,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_UNMAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    sm = host_find_surf_map(h, q->mapping_handle, (int)cidx, &sslot, &st);
    if (sm == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_UNMAP,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_SURFACE_UNMAP, q->hdr.seq);
    r->mapping_handle = q->mapping_handle;
    r->surface_id = sm->surface_id;
    r->total_bytes = sm->total_bytes;
    host_release_surf_map_idx(h, sslot, NULL);
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_irq_arm(cinebridge_host_t *h,
                                         const cinebridge_irq_arm_req *q,
                                         cinebridge_irq_arm_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    uint32_t cidx = 0u;
    uint32_t depth;
    uint32_t i;
    int found = -1;
    if (q->arm_flags != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    st = host_require_ready(h);
    if (st != CINEBRIDGE_OK) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_STATE);
    }
    if (q->mode != CINEBRIDGE_IRQ_MODE_QUEUE_ONLY &&
        q->mode != CINEBRIDGE_IRQ_MODE_QUEUE_AND_NOTIFY) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    if (q->irq_mask == 0u || (q->irq_mask & ~CINEBRIDGE_IRQ_SUPPORTED_MASK) != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    depth = q->queue_depth;
    if (depth == 0u) {
        depth = CINEBRIDGE_IRQ_QUEUE_DEFAULT;
    }
    if (!cinebridge_is_power_of_two_u64((uint64_t)depth) ||
        depth < CINEBRIDGE_IRQ_QUEUE_MIN || depth > CINEBRIDGE_IRQ_QUEUE_MAX) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    if (c->irq_slot >= 0) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                         q->hdr.seq, CINEBRIDGE_ERR_BAD_STATE,
                         CINEBRIDGE_STAGE_STATE);
    }
    for (i = 0u; i < CB_HOST_MAX_IRQS; i++) {
        if (!h->irqs[i].active) {
            found = (int)i;
            break;
        }
    }
    if (found < 0) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                         q->hdr.seq, CINEBRIDGE_ERR_QUOTA_EXCEEDED,
                         CINEBRIDGE_STAGE_ALLOC);
    }
    {
        host_irq *irq = &h->irqs[found];
        cinebridge_event *events;
        host_kick_entry *kicks;
        events = (cinebridge_event *)calloc((size_t)depth, sizeof(cinebridge_event));
        kicks = (host_kick_entry *)calloc((size_t)depth, sizeof(host_kick_entry));
        if (events == NULL || kicks == NULL) {
            free(events);
            free(kicks);
            return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM,
                             q->hdr.seq, CINEBRIDGE_ERR_NO_MEMORY,
                             CINEBRIDGE_STAGE_ALLOC);
        }
        irq->active = 1;
        irq->gen = host_next_gen(irq->gen);
        irq->owner = (int)cidx;
        irq->mode = q->mode;
        irq->mask = q->irq_mask;
        irq->depth = depth;
        irq->head = 0u;
        irq->count = 0u;
        irq->overflow_flag = 0u;
        irq->overflow_marker_pending = 0u;
        irq->dropped_total = 0u;
        irq->next_kick_seq = 1u;
        irq->next_event_seq = 1u;
        irq->outstanding_kicks = 0u;
        irq->events = events;
        irq->kicks = kicks;
        irq->kick_count = 0u;
        c->irq_slot = found;
        host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_ARM, q->hdr.seq);
        r->irq_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_IRQ,
                                               irq->gen, (uint32_t)found);
        r->mode = irq->mode;
        r->armed_mask = irq->mask;
        r->queue_depth = irq->depth;
    }
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_irq_disarm(cinebridge_host_t *h,
                                            const cinebridge_irq_disarm_req *q,
                                            cinebridge_irq_disarm_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    host_irq *irq;
    uint32_t cidx = 0u;
    uint32_t islot = 0u;
    uint32_t dropped;
    if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_DISARM,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_DISARM,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    irq = host_find_irq_owned(h, q->irq_handle, (int)cidx, &islot, &st);
    if (irq == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_DISARM,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    (void)irq;
    dropped = host_release_irq_idx(h, islot, NULL);
    host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_IRQ_DISARM, q->hdr.seq);
    r->irq_handle = q->irq_handle;
    r->dropped_events = dropped;
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_kick(cinebridge_host_t *h,
                                      const cinebridge_mtx_kick_req *q,
                                      cinebridge_mtx_kick_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    host_irq *irq;
    uint32_t cidx = 0u;
    uint32_t islot = 0u;
    uint32_t off = 0u;
    uint32_t val = 0u;
    if (q->reserved0 != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u ||
        (q->kick_flags & ~CINEBRIDGE_KICK_FLAG_ALLOWED_BITS) != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    if (!cinebridge_kick_resolve(q->kick_kind, &off, &val)) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, CINEBRIDGE_ERR_KICK_NOT_ALLOWED,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    irq = host_find_irq_owned(h, q->irq_handle, (int)cidx, &islot, &st);
    if (irq == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, CINEBRIDGE_ERR_IRQ_NOT_ARMED,
                         CINEBRIDGE_STAGE_LOOKUP);
    }
    st = host_require_ready(h);
    if (st != CINEBRIDGE_OK) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_STATE);
    }
    if (irq->overflow_flag != 0u) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, CINEBRIDGE_ERR_QUEUE_OVERFLOW,
                         CINEBRIDGE_STAGE_STATE);
    }
    if (q->expected_kick_seq != 0u &&
        (uint64_t)q->expected_kick_seq != irq->next_kick_seq) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, CINEBRIDGE_ERR_SEQ_MISMATCH,
                         CINEBRIDGE_STAGE_STATE);
    }
    if (irq->kick_count >= irq->depth) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, CINEBRIDGE_ERR_QUEUE_FULL,
                         CINEBRIDGE_STAGE_STATE);
    }
    if ((h->sim_fault_mask & CINEBRIDGE_SIM_FAULT_KICK_IO) != 0u) {
        h->sim_fault_mask &= ~CINEBRIDGE_SIM_FAULT_KICK_IO;
        h->state = (uint32_t)CINEBRIDGE_DEVICE_FAULTED;
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, CINEBRIDGE_ERR_IO, CINEBRIDGE_STAGE_PROGRAM);
    }
    if (cb_shim_mmio_host_write32(&h->mmio, off, val) != 0) {
        h->state = (uint32_t)CINEBRIDGE_DEVICE_FAULTED;
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK,
                         q->hdr.seq, CINEBRIDGE_ERR_IO, CINEBRIDGE_STAGE_PROGRAM);
    }
    {
        uint64_t seq = irq->next_kick_seq++;
        irq->kicks[irq->kick_count].kick_seq = seq;
        irq->kicks[irq->kick_count].job_token = q->job_token;
        irq->kick_count++;
        irq->outstanding_kicks = (uint64_t)irq->kick_count;
        host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_MTX_KICK, q->hdr.seq);
        r->kick_seq = seq;
        r->job_token = q->job_token;
        r->mmio_offset = off;
        r->mmio_value = val;
        r->outstanding_kicks = irq->kick_count;
    }
    (void)islot;
    return CINEBRIDGE_OK;
}

static cinebridge_status host_op_dequeue(cinebridge_host_t *h,
                                         const cinebridge_event_dequeue_req *q,
                                         cinebridge_event_dequeue_resp *r)
{
    cinebridge_status st = CINEBRIDGE_OK;
    host_client *c;
    host_irq *irq;
    uint32_t cidx = 0u;
    uint32_t islot = 0u;
    uint32_t i;
    if (q->dequeue_flags != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u ||
        q->max_events == 0u || q->max_events > CB_HOST_EVENT_MAX) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_EVENT_DEQUEUE,
                         q->hdr.seq, CINEBRIDGE_ERR_INVALID_ARGUMENT,
                         CINEBRIDGE_STAGE_VALIDATE);
    }
    c = host_find_client(h, q->client_handle, &cidx, &st);
    if (c == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_EVENT_DEQUEUE,
                         q->hdr.seq, st, CINEBRIDGE_STAGE_LOOKUP);
    }
    irq = host_find_irq_owned(h, q->irq_handle, (int)cidx, &islot, &st);
    if (irq == NULL) {
        return host_fail(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_EVENT_DEQUEUE,
                         q->hdr.seq, CINEBRIDGE_ERR_IRQ_NOT_ARMED,
                         CINEBRIDGE_STAGE_LOOKUP);
    }
    (void)islot;
    host_ok_header(h, r, (uint32_t)sizeof(*r), CINEBRIDGE_OP_EVENT_DEQUEUE, q->hdr.seq);
    for (i = 0u; i < q->max_events; i++) {
        if (!host_event_pop(irq, &r->events[i])) {
            break;
        }
        r->event_count++;
    }
    if (irq->overflow_marker_pending && r->event_count < q->max_events) {
        cinebridge_event *ev = &r->events[r->event_count];
        cinebridge_zero_mem((void *)ev, sizeof(*ev));
        ev->event_seq = irq->next_event_seq++;
        ev->timestamp_ns = cb_shim_clock_tick(&h->clock, CB_HOST_EVENT_DELTA_NS);
        ev->kind = (uint32_t)CINEBRIDGE_EVENT_QUEUE_OVERFLOW;
        r->event_count++;
        irq->overflow_flag = 0u;
        irq->overflow_marker_pending = 0u;
    }
    r->pending_events = irq->count;
    r->queue_depth = irq->depth;
    r->dropped_total = irq->dropped_total;
    r->overflow_flag = irq->overflow_flag;
    return CINEBRIDGE_OK;
}

/* ------------------------------------------------------------------------- */
/* Generic dispatcher                                                        */
/* ------------------------------------------------------------------------- */

static cinebridge_status host_call(void *context, uint32_t opcode,
                                   const void *req, uint32_t req_size,
                                   void *resp, uint32_t resp_size)
{
    cinebridge_host_t *h = (cinebridge_host_t *)context;
    const cinebridge_req_hdr *rh;
    uint32_t want_in = 0u;
    uint32_t want_out = 0u;
    cinebridge_status st;
    uint32_t seq = 0u;

    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        if (resp != NULL && resp_size >= (uint32_t)sizeof(cinebridge_resp_hdr)) {
            cinebridge_zero_mem(resp, (size_t)resp_size);
            (void)host_resp_header(NULL, resp, resp_size, opcode, 0u,
                                   CINEBRIDGE_ERR_INVALID_ARGUMENT,
                                   CINEBRIDGE_STAGE_VALIDATE);
        }
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (resp == NULL || resp_size < (uint32_t)sizeof(cinebridge_resp_hdr) ||
        req == NULL || req_size < (uint32_t)sizeof(cinebridge_req_hdr)) {
        if (resp != NULL && resp_size >= (uint32_t)sizeof(cinebridge_resp_hdr)) {
            cinebridge_zero_mem(resp, (size_t)resp_size);
            (void)host_resp_header(h, resp, resp_size, opcode, 0u,
                                   CINEBRIDGE_ERR_INVALID_ARGUMENT,
                                   CINEBRIDGE_STAGE_VALIDATE);
        }
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    rh = (const cinebridge_req_hdr *)req;
    seq = rh->seq;
    if (!cinebridge_op_io_sizes(opcode, &want_in, &want_out) ||
        req_size != want_in || resp_size != want_out) {
        if (resp != NULL && resp_size >= (uint32_t)sizeof(cinebridge_resp_hdr)) {
            cinebridge_zero_mem(resp, (size_t)resp_size);
            (void)host_resp_header(h, resp, resp_size, opcode, seq,
                                   CINEBRIDGE_ERR_BAD_STRUCT_SIZE,
                                   CINEBRIDGE_STAGE_VALIDATE);
        }
        return CINEBRIDGE_ERR_BAD_STRUCT_SIZE;
    }
    if (h->in_call != 0u) {
        return host_fail(h, resp, resp_size, opcode, seq,
                         CINEBRIDGE_ERR_INTERNAL, CINEBRIDGE_STAGE_INTERNAL);
    }
    h->in_call = 1u;
    cinebridge_zero_mem(resp, (size_t)resp_size);
    st = cinebridge_req_hdr_check(rh, opcode, req_size);
    if (st != CINEBRIDGE_OK) {
        st = host_fail(h, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_VALIDATE);
        h->in_call = 0u;
        return st;
    }
    switch (opcode) {
    case CINEBRIDGE_OP_CLIENT_OPEN:
        st = host_op_open(h, (const cinebridge_open_req *)req,
                          (cinebridge_open_resp *)resp);
        break;
    case CINEBRIDGE_OP_CLIENT_CLOSE:
        st = host_op_close(h, (const cinebridge_close_req *)req,
                           (cinebridge_close_resp *)resp);
        break;
    case CINEBRIDGE_OP_DEVICE_CONTROL:
        st = host_op_device(h, (const cinebridge_device_control_req *)req,
                            (cinebridge_device_control_resp *)resp);
        break;
    case CINEBRIDGE_OP_DMA_ALLOC:
        st = host_op_dma_alloc(h, (const cinebridge_dma_alloc_req *)req,
                               (cinebridge_dma_alloc_resp *)resp);
        break;
    case CINEBRIDGE_OP_DMA_MAP:
        st = host_op_dma_map(h, (const cinebridge_dma_map_req *)req,
                             (cinebridge_dma_map_resp *)resp);
        break;
    case CINEBRIDGE_OP_DMA_UNMAP:
        st = host_op_dma_unmap(h, (const cinebridge_dma_unmap_req *)req,
                               (cinebridge_dma_unmap_resp *)resp);
        break;
    case CINEBRIDGE_OP_DMA_FREE:
        st = host_op_dma_free(h, (const cinebridge_dma_free_req *)req,
                              (cinebridge_dma_free_resp *)resp);
        break;
    case CINEBRIDGE_OP_SURFACE_MAP:
        st = host_op_surface_map(h, (const cinebridge_surface_map_req *)req,
                                 (cinebridge_surface_map_resp *)resp);
        break;
    case CINEBRIDGE_OP_SURFACE_UNMAP:
        st = host_op_surface_unmap(h, (const cinebridge_surface_unmap_req *)req,
                                   (cinebridge_surface_unmap_resp *)resp);
        break;
    case CINEBRIDGE_OP_IRQ_ARM:
        st = host_op_irq_arm(h, (const cinebridge_irq_arm_req *)req,
                             (cinebridge_irq_arm_resp *)resp);
        break;
    case CINEBRIDGE_OP_IRQ_DISARM:
        st = host_op_irq_disarm(h, (const cinebridge_irq_disarm_req *)req,
                                (cinebridge_irq_disarm_resp *)resp);
        break;
    case CINEBRIDGE_OP_MTX_KICK:
        st = host_op_kick(h, (const cinebridge_mtx_kick_req *)req,
                          (cinebridge_mtx_kick_resp *)resp);
        break;
    case CINEBRIDGE_OP_EVENT_DEQUEUE:
        st = host_op_dequeue(h, (const cinebridge_event_dequeue_req *)req,
                             (cinebridge_event_dequeue_resp *)resp);
        break;
    default:
        st = host_fail(h, resp, resp_size, opcode, seq,
                       CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        break;
    }
    h->in_call = 0u;
    return st;
}

/* ------------------------------------------------------------------------- */
/* Public host API                                                           */
/* ------------------------------------------------------------------------- */

cinebridge_status cinebridge_host_create(const cinebridge_host_config *cfg,
                                         cinebridge_host_t **out_host)
{
    cinebridge_host_t *h;
    uint32_t caps = 0u;
    cinebridge_status st;
    if (out_host == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    *out_host = NULL;
    if (cfg == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    st = host_cfg_validate(cfg, &caps);
    if (st != CINEBRIDGE_OK) {
        return st;
    }
    h = (cinebridge_host_t *)calloc(1u, sizeof(*h));
    if (h == NULL) {
        return CINEBRIDGE_ERR_NO_MEMORY;
    }
    h->magic = CB_HOST_MAGIC;
    h->state = (uint32_t)CINEBRIDGE_DEVICE_DOWN;
    h->device_generation = 1u;
    h->reset_count = 0u;
    h->next_task_id = 1u;
    h->max_clients = (cfg->max_clients == 0u) ? CB_HOST_MAX_CLIENTS : cfg->max_clients;
    h->capability_flags = caps;
    h->flags = cfg->flags;
    h->sim_fault_mask = 0u;
    h->in_call = 0u;
    h->cfg = *cfg;
    h->cfg.capability_flags = caps;
    cb_shim_mmio_init(&h->mmio);
    cb_shim_irq_init(&h->shim_irq);
    cb_shim_clock_init(&h->clock, UINT64_C(1000000));
    cb_shim_dma_init(&h->dma, cfg->page_size);
    cb_shim_surfaces_init(&h->surfaces);
    h->ops.struct_size = (uint32_t)sizeof(h->ops);
    h->ops.abi_version = CINEBRIDGE_ABI_VERSION;
    h->ops.context = h;
    h->ops.call = host_call;
    *out_host = h;
    return CINEBRIDGE_OK;
}

const cinebridge_ops *cinebridge_host_ops(cinebridge_host_t *h)
{
    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        return NULL;
    }
    return &h->ops;
}

static uint32_t host_live_resource_count(const cinebridge_host_t *h)
{
    uint32_t i;
    uint32_t n = 0u;
    for (i = 0u; i < CB_HOST_MAX_CLIENTS; i++) {
        if (h->clients[i].active) {
            n++;
        }
    }
    for (i = 0u; i < CB_HOST_MAX_BUFFERS; i++) {
        if (h->buffers[i].active) {
            n++;
        }
    }
    for (i = 0u; i < CB_HOST_MAX_DMA_MAPS; i++) {
        if (h->dma_maps[i].active) {
            n++;
        }
    }
    for (i = 0u; i < CB_HOST_MAX_SURF_MAPS; i++) {
        if (h->surf_maps[i].active) {
            n++;
        }
    }
    for (i = 0u; i < CB_HOST_MAX_IRQS; i++) {
        if (h->irqs[i].active) {
            n++;
        }
    }
    n += cb_shim_dma_active_blocks(&h->dma);
    n += cb_shim_dma_active_iovas(&h->dma);
    n += cb_shim_surface_total_pins(&h->surfaces);
    return n;
}

cinebridge_status cinebridge_host_query_leaks(const cinebridge_host_t *h,
                                              cinebridge_host_leak_report *out)
{
    uint32_t i;
    if (out == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    cinebridge_zero_mem((void *)out, sizeof(*out));
    out->struct_size = (uint32_t)sizeof(*out);
    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    for (i = 0u; i < CB_HOST_MAX_CLIENTS; i++) {
        if (h->clients[i].active) {
            out->active_clients++;
        }
    }
    for (i = 0u; i < CB_HOST_MAX_BUFFERS; i++) {
        if (h->buffers[i].active) {
            out->active_dma_buffers++;
        }
    }
    for (i = 0u; i < CB_HOST_MAX_DMA_MAPS; i++) {
        if (h->dma_maps[i].active) {
            out->active_dma_maps++;
        }
    }
    for (i = 0u; i < CB_HOST_MAX_SURF_MAPS; i++) {
        if (h->surf_maps[i].active) {
            out->active_surface_maps++;
        }
    }
    for (i = 0u; i < CB_HOST_MAX_IRQS; i++) {
        if (h->irqs[i].active) {
            out->active_irqs++;
        }
    }
    out->shim_dma_blocks = cb_shim_dma_active_blocks(&h->dma);
    out->shim_iova_ranges = cb_shim_dma_active_iovas(&h->dma);
    out->shim_surface_pins = cb_shim_surface_total_pins(&h->surfaces);
    out->live_resource_count = host_live_resource_count(h);
    out->stale_completions_dropped = (uint32_t)h->stale_completions_dropped;
    out->overflow_drops = (uint32_t)h->overflow_drops;
    out->events_discarded = (uint32_t)h->events_discarded;
    out->dma_bytes_in_use = cb_shim_dma_active_bytes(&h->dma);
    out->iova_bytes_in_use = cb_shim_dma_active_iova_bytes(&h->dma);
    out->dma_alloc_calls = h->dma.alloc_calls;
    out->dma_free_calls = h->dma.free_calls;
    out->iova_alloc_calls = h->dma.iova_alloc_calls;
    out->iova_free_calls = h->dma.iova_free_calls;
    return CINEBRIDGE_OK;
}

cinebridge_status cinebridge_host_destroy(cinebridge_host_t *h,
                                          cinebridge_host_destroy_report *out_report)
{
    host_cleanup_counts counts;
    uint32_t i;
    uint32_t leaks;
    if (out_report != NULL) {
        cinebridge_zero_mem((void *)out_report, sizeof(*out_report));
        out_report->struct_size = (uint32_t)sizeof(*out_report);
    }
    if (h == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (h->magic != CB_HOST_MAGIC) {
        if (out_report != NULL) {
            out_report->leaks_detected = 1u;
        }
        return CINEBRIDGE_ERR_INTERNAL;
    }
    memset(&counts, 0, sizeof(counts));
    for (i = 0u; i < CB_HOST_MAX_CLIENTS; i++) {
        if (h->clients[i].active) {
            counts.clients_closed++;
        }
    }
    host_sweep_all(h, &counts);
    for (i = 0u; i < CB_HOST_MAX_CLIENTS; i++) {
        h->clients[i].active = 0;
        h->clients[i].gen = host_next_gen(h->clients[i].gen);
    }
    leaks = (uint32_t)(cb_shim_dma_active_blocks(&h->dma) +
                       cb_shim_dma_active_iovas(&h->dma) +
                       cb_shim_surface_total_pins(&h->surfaces));
    if (leaks == 0u) {
        leaks = host_live_resource_count(h);
    }
    if (out_report != NULL) {
        out_report->clients_closed = counts.clients_closed;
        out_report->dma_buffers_freed = counts.dma_buffers_freed;
        out_report->dma_maps_freed = counts.dma_maps_freed;
        out_report->surface_maps_freed = counts.surface_maps_freed;
        out_report->irqs_disarmed = counts.irqs_disarmed;
        out_report->events_discarded = counts.events_discarded;
        out_report->shim_dma_blocks_remaining = cb_shim_dma_active_blocks(&h->dma);
        out_report->shim_iova_ranges_remaining = cb_shim_dma_active_iovas(&h->dma);
        out_report->shim_surface_pins_remaining = cb_shim_surface_total_pins(&h->surfaces);
        out_report->leaks_detected = leaks;
        out_report->dma_bytes_freed = counts.dma_bytes_freed;
    }
    h->magic = 0u;
    free(h);
    return (leaks == 0u) ? CINEBRIDGE_OK : CINEBRIDGE_ERR_INTERNAL;
}

/* ------------------------------------------------------------------------- */
/* Simulation controls                                                       */
/* ------------------------------------------------------------------------- */

cinebridge_status cinebridge_host_sim_register_surface(cinebridge_host_t *h,
                                                       const cb_shim_surface_desc *desc)
{
    int rc;
    if (h == NULL || h->magic != CB_HOST_MAGIC || desc == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    rc = cb_shim_surface_add(&h->surfaces, desc);
    if (rc == CB_SHIM_SURFACE_OK) {
        return CINEBRIDGE_OK;
    }
    if (rc == CB_SHIM_SURFACE_FULL) {
        return CINEBRIDGE_ERR_QUOTA_EXCEEDED;
    }
    return CINEBRIDGE_ERR_INVALID_ARGUMENT;
}

cinebridge_status cinebridge_host_sim_remove_surface(cinebridge_host_t *h, uint32_t surface_id)
{
    int rc;
    if (h == NULL || h->magic != CB_HOST_MAGIC || surface_id == 0u) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    rc = cb_shim_surface_remove(&h->surfaces, surface_id);
    if (rc == CB_SHIM_SURFACE_OK) {
        return CINEBRIDGE_OK;
    }
    if (rc == CB_SHIM_SURFACE_NOT_FOUND) {
        return CINEBRIDGE_ERR_SURFACE_NOT_FOUND;
    }
    return CINEBRIDGE_ERR_MAP_IN_USE;
}

cinebridge_status cinebridge_host_sim_surface_pin_count(const cinebridge_host_t *h,
                                                        uint32_t surface_id,
                                                        uint32_t *out_pin_count)
{
    if (out_pin_count == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    *out_pin_count = cb_shim_surface_pin_count(&h->surfaces, surface_id);
    return CINEBRIDGE_OK;
}

cinebridge_status cinebridge_host_sim_client_task_id(const cinebridge_host_t *h,
                                                     uint64_t client_handle,
                                                     uint32_t *out_task_id)
{
    cinebridge_host_t *mh = (cinebridge_host_t *)h;
    cinebridge_status st = CINEBRIDGE_OK;
    uint32_t slot = 0u;
    host_client *c;
    if (out_task_id == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    c = host_find_client(mh, client_handle, &slot, &st);
    if (c == NULL) {
        return st;
    }
    *out_task_id = c->task_id;
    return CINEBRIDGE_OK;
}

cinebridge_status cinebridge_host_sim_set_fault(cinebridge_host_t *h, uint32_t fault_mask)
{
    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if ((fault_mask & ~CINEBRIDGE_SIM_FAULT_ALL_BITS) != 0u) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    h->sim_fault_mask |= fault_mask;
    return CINEBRIDGE_OK;
}

cinebridge_status cinebridge_host_sim_inject_fw_message(cinebridge_host_t *h,
                                                        uint64_t irq_handle,
                                                        uint64_t kick_seq,
                                                        uint32_t fw_msg_id,
                                                        uint32_t fw_flags,
                                                        uint32_t fw_result,
                                                        uint32_t irq_status_bits)
{
    host_irq *irq;
    uint32_t islot = 0u;
    cinebridge_status st = CINEBRIDGE_OK;
    cinebridge_event ev;
    uint64_t token = 0u;
    uint32_t kind = 0u;
    uint32_t result = 0u;
    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if ((irq_status_bits & CINEBRIDGE_IRQ_SUPPORTED_MASK) == 0u) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    irq = host_sim_find_irq(h, irq_handle, &islot, &st);
    if (irq == NULL) {
        h->stale_completions_dropped++;
        return st;
    }
    (void)islot;
    if (kick_seq != 0u) {
        if (!host_irq_consume_kick(irq, kick_seq, &token)) {
            h->stale_completions_dropped++;
            return CINEBRIDGE_ERR_SEQ_MISMATCH;
        }
    }
    host_classify_fw_message(fw_msg_id, &kind, &result);
    cinebridge_zero_mem((void *)&ev, sizeof(ev));
    ev.kick_seq = kick_seq;
    ev.job_token = (kick_seq != 0u) ? token : 0u;
    ev.kind = kind;
    ev.fw_msg_id = fw_msg_id;
    ev.fw_flags = fw_flags;
    ev.result_code = result;
    ev.fw_result = fw_result;
    if (fw_msg_id == 0xC7u) {
        h->state = (uint32_t)CINEBRIDGE_DEVICE_FAULTED;
    }
    host_sim_raise_locked(h, irq, &ev, irq_status_bits);
    return CINEBRIDGE_OK;
}

cinebridge_status cinebridge_host_sim_inject_irq_status(cinebridge_host_t *h,
                                                        uint64_t irq_handle,
                                                        uint32_t irq_status_bits)
{
    host_irq *irq;
    uint32_t islot = 0u;
    cinebridge_status st = CINEBRIDGE_OK;
    cinebridge_event ev;
    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if ((irq_status_bits & CINEBRIDGE_IRQ_SUPPORTED_MASK) == 0u) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    irq = host_sim_find_irq(h, irq_handle, &islot, &st);
    if (irq == NULL) {
        h->stale_completions_dropped++;
        return st;
    }
    (void)islot;
    cinebridge_zero_mem((void *)&ev, sizeof(ev));
    ev.kind = (uint32_t)CINEBRIDGE_EVENT_IRQ_STATUS;
    ev.fw_msg_id = 0u;
    ev.result_code = 0u;
    host_sim_raise_locked(h, irq, &ev, irq_status_bits);
    return CINEBRIDGE_OK;
}

cinebridge_status cinebridge_host_sim_read_mmio(const cinebridge_host_t *h,
                                                uint32_t offset, uint32_t *out_value)
{
    if (out_value == NULL) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (h == NULL || h->magic != CB_HOST_MAGIC) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    if (cb_shim_mmio_read32(&h->mmio, offset, out_value) != 0) {
        return CINEBRIDGE_ERR_INVALID_ARGUMENT;
    }
    return CINEBRIDGE_OK;
}
