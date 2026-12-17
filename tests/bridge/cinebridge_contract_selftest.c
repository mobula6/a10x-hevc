/* SPDX-License-Identifier: MIT */
/*
 * cinebridge_contract_selftest.c -- host-only contract conformance test.
 *
 * ============================================================================
 * HOST SIMULATION ONLY -- NOT HARDWARE, NOT A DRIVER, NOT A KEXT
 * ============================================================================
 * This file implements an in-process mock of the cinebridge_contract.h vtable
 * so the abstract contract (boundary validation, handles, ownership,
 * lifecycle, error rollback, state machine, event queue) can be exercised
 * deterministically with a host C compiler.  It performs no MMIO, no DMA, no
 * IOKit call, no syscall, no device access and no network access, and it
 * never decodes video.  Passing these checks proves only the contract and
 * mock behaviour; it does NOT prove any XNU/AppleD5500/hardware behaviour.
 */

#include "cinebridge/cinebridge_contract.h"

#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

#define CHECK_STATUS(expr, expected) do { \
    cinebridge_status s_ = (expr); \
    cinebridge_status e_ = (expected); \
    g_checks++; \
    if (s_ != e_) { \
        g_fails++; \
        printf("FAIL %s:%d: %s => %s (%d), expected %s (%d)\n", \
               __FILE__, __LINE__, #expr, cinebridge_status_name(s_), (int)s_, \
               cinebridge_status_name(e_), (int)e_); \
    } \
} while (0)

/* ------------------------------------------------------------------------- */
/* Mock configuration                                                        */
/* ------------------------------------------------------------------------- */

#define MOCK_MAX_CLIENTS    4
#define MOCK_MAX_BUFFERS    16
#define MOCK_MAX_DMA_MAPS   16
#define MOCK_MAX_SURF_MAPS  16
#define MOCK_MAX_IRQS       4
#define MOCK_EVENT_CAP      4096
#define MOCK_MAX_SURFACES   8

typedef struct mock_plane_desc {
    uint64_t size;
    uint64_t offset;
    uint32_t stride;
    uint32_t width;
    uint32_t height;
} mock_plane_desc;

typedef struct mock_surface_desc {
    int present;
    uint32_t id;
    uint32_t owner_task;
    uint32_t plane_count;
    uint64_t total_bytes;
    mock_plane_desc planes[CINEBRIDGE_SURFACE_MAX_PLANES];
    int fail_plane_index; /* -1 none */
} mock_surface_desc;

typedef struct mock_client {
    int active;
    uint16_t gen;
    uint32_t task_id;
    uint64_t dma_bytes;
    uint32_t dma_buffer_count;
    uint32_t surface_map_count;
    int irq_slot; /* -1 none */
} mock_client;

typedef struct mock_buffer {
    int active;
    uint16_t gen;
    int owner;
    uint64_t size;
    uint64_t alignment;
    uint64_t user_va;
    uint32_t page_size;
    uint32_t dma_flags;
    int map_slot; /* -1 unmapped */
} mock_buffer;

typedef struct mock_dma_map {
    int active;
    uint16_t gen;
    int owner;
    int buffer_slot;
    uint64_t iova;
    uint64_t length;
    uint32_t map_flags;
} mock_dma_map;

typedef struct mock_surf_map {
    int active;
    uint16_t gen;
    int owner;
    uint32_t surface_id;
    uint32_t map_flags;
    uint32_t plane_count;
    uint64_t total_bytes;
    cinebridge_plane planes[CINEBRIDGE_SURFACE_MAX_PLANES];
} mock_surf_map;

typedef struct mock_irq {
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
    uint64_t last_kick_seq;
    uint64_t last_job_token;
    int fault_pending;
} mock_irq;

typedef struct mock_dev {
    uint32_t state; /* cinebridge_device_state */
    uint16_t device_generation;
    uint32_t reset_count;
    uint32_t addr_kind;
    uint32_t device_type;
    uint32_t page_size;
    uint32_t iova_bits;
    uint32_t chip_id;
    uint32_t capability_flags;
    uint64_t next_iova;
    uint64_t next_client_seq;

    /* failure injection */
    int fail_next_alloc;
    int fail_next_map;
    int unsupported_phys_contiguous;
    int fail_next_kick_io;
    uint32_t mmio_writes;

    mock_client clients[MOCK_MAX_CLIENTS];
    mock_buffer buffers[MOCK_MAX_BUFFERS];
    mock_dma_map dma_maps[MOCK_MAX_DMA_MAPS];
    mock_surf_map surf_maps[MOCK_MAX_SURF_MAPS];
    mock_irq irqs[MOCK_MAX_IRQS];
    mock_surface_desc surfaces[MOCK_MAX_SURFACES];
    cinebridge_event events[MOCK_EVENT_CAP];
} mock_dev;

static mock_dev g_dev;
static cinebridge_ops g_ops;

/* ------------------------------------------------------------------------- */
/* Mock helpers                                                              */
/* ------------------------------------------------------------------------- */

static uint16_t next_gen(uint16_t g)
{
    g++;
    if (g == 0u) {
        g = 1u;
    }
    return g;
}

static void mock_fill_resp(cinebridge_resp_hdr *h, uint32_t size, uint32_t opcode,
                           uint32_t seq, cinebridge_status st,
                           cinebridge_failed_stage stage, uint16_t generation)
{
    h->struct_size = size;
    h->abi_major = (uint16_t)CINEBRIDGE_ABI_VERSION_MAJOR;
    h->abi_minor = (uint16_t)CINEBRIDGE_ABI_VERSION_MINOR;
    h->opcode = opcode;
    h->flags = 0u;
    h->seq = seq;
    h->status = (int32_t)st;
    h->failed_stage = (uint32_t)stage;
    h->reserved0 = 0u;
    h->reserved1 = 0u;
    h->device_generation = (uint64_t)generation;
}

static cinebridge_status mock_fail(mock_dev *m, void *resp, uint32_t resp_size,
                                   uint32_t opcode, uint32_t seq,
                                   cinebridge_status st, cinebridge_failed_stage stage)
{
    cinebridge_resp_hdr *h = (cinebridge_resp_hdr *)resp;
    cinebridge_zero_mem(resp, (size_t)resp_size);
    mock_fill_resp(h, resp_size, opcode, seq, st, stage, m->device_generation);
    return st;
}

static int mock_identity(const mock_dev *m, cinebridge_device_identity *id)
{
    cinebridge_zero_mem((void *)id, sizeof(*id));
    id->device_type = m->device_type;
    id->device_state = m->state;
    id->soc_chip_id = m->chip_id;
    id->core_id = 0x00000309u;  /* synthetic mock value, not hardware */
    id->core_rev = 0x0000000au; /* synthetic mock value, not hardware */
    id->pipe_count = 2u;
    id->fw_id = 0x111b4f77u;
    id->fw_size = 97556u;
    id->fw_min_mtx_mem = 0xa020u;
    id->mtx_memory_size = 0x0000a020u;
    id->page_size = m->page_size;
    id->iova_bits = m->iova_bits;
    id->addr_kind = m->addr_kind;
    id->capability_flags = m->capability_flags;
    id->irq_supported_mask = CINEBRIDGE_IRQ_SUPPORTED_MASK;
    id->reserved0 = 0u;
    return 0;
}

static void mock_add_surface(mock_dev *m, uint32_t id, uint32_t owner_task,
                             uint32_t plane_count, uint64_t total_bytes,
                             int fail_plane_index)
{
    uint32_t i;
    for (i = 0u; i < MOCK_MAX_SURFACES; i++) {
        if (!m->surfaces[i].present) {
            mock_surface_desc *s = &m->surfaces[i];
            memset(s, 0, sizeof(*s));
            s->present = 1;
            s->id = id;
            s->owner_task = owner_task;
            s->plane_count = plane_count;
            s->total_bytes = total_bytes;
            s->fail_plane_index = fail_plane_index;
            return;
        }
    }
}

static void mock_add_plane(mock_surface_desc *s, uint32_t index, uint64_t size,
                           uint64_t offset, uint32_t stride, uint32_t width,
                           uint32_t height)
{
    if (index < CINEBRIDGE_SURFACE_MAX_PLANES) {
        s->planes[index].size = size;
        s->planes[index].offset = offset;
        s->planes[index].stride = stride;
        s->planes[index].width = width;
        s->planes[index].height = height;
    }
}

static void mock_init(mock_dev *m)
{
    mock_surface_desc *s;
    memset(m, 0, sizeof(*m));
    m->state = (uint32_t)CINEBRIDGE_DEVICE_DOWN;
    m->device_generation = 1u;
    m->reset_count = 0u;
    m->addr_kind = (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA;
    m->device_type = 10u;
    m->page_size = 16384u; /* host mock simulates 16 KiB page policy; not device truth */
    m->iova_bits = 32u;
    m->chip_id = 0x8011u;
    m->capability_flags = CINEBRIDGE_CAP_DMA_BUFFERS |
                          CINEBRIDGE_CAP_SURFACE_MAPPING |
                          CINEBRIDGE_CAP_IRQ_BIT20 |
                          CINEBRIDGE_CAP_GART_TRANSLATION;
    m->next_iova = 0x10000000ULL;

    /* task 1 surfaces */
    mock_add_surface(m, 0x1001u, 1u, 2u, 3110400ULL, -1);
    s = &m->surfaces[0];
    mock_add_plane(s, 0u, 2073600ULL, 0ULL, 1920u, 1920u, 1080u);
    mock_add_plane(s, 1u, 1036800ULL, 2073600ULL, 1920u, 960u, 540u);

    mock_add_surface(m, 0x1002u, 1u, 1u, 65536ULL, -1);
    s = &m->surfaces[1];
    mock_add_plane(s, 0u, 65536ULL, 0ULL, 512u, 128u, 128u);

    /* task 2 surface (belongs to the second client opened in tests) */
    mock_add_surface(m, 0x1003u, 2u, 1u, 32768ULL, -1);
    s = &m->surfaces[2];
    mock_add_plane(s, 0u, 32768ULL, 0ULL, 256u, 128u, 128u);

    /* task 1 surface whose 2nd plane mapping fails to test rollback */
    mock_add_surface(m, 0x1005u, 1u, 2u, 131072ULL, 1);
    s = &m->surfaces[3];
    mock_add_plane(s, 0u, 65536ULL, 0ULL, 256u, 128u, 128u);
    mock_add_plane(s, 1u, 65536ULL, 65536ULL, 256u, 128u, 128u);
}

static mock_client *mock_find_client(mock_dev *m, uint64_t handle, cinebridge_status *st)
{
    uint32_t slot;
    mock_client *c;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_CLIENT)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= MOCK_MAX_CLIENTS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    c = &m->clients[slot];
    if (!c->active) {
        *st = (c->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != c->gen) {
        *st = CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    return c;
}

static mock_buffer *mock_find_buffer(mock_dev *m, uint64_t handle, int owner,
                                     cinebridge_status *st)
{
    uint32_t slot;
    mock_buffer *b;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_DMA)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= MOCK_MAX_BUFFERS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    b = &m->buffers[slot];
    if (!b->active) {
        *st = (b->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != b->gen || b->owner != owner) {
        *st = (b->owner != owner) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    return b;
}

static mock_dma_map *mock_find_dma_map(mock_dev *m, uint64_t handle, int owner,
                                       cinebridge_status *st)
{
    uint32_t slot;
    mock_dma_map *mp;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_DMA_MAP)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= MOCK_MAX_DMA_MAPS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    mp = &m->dma_maps[slot];
    if (!mp->active) {
        *st = (mp->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != mp->gen || mp->owner != owner) {
        *st = (mp->owner != owner) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    return mp;
}

static mock_surf_map *mock_find_surf_map(mock_dev *m, uint64_t handle, int owner,
                                         cinebridge_status *st)
{
    uint32_t slot;
    mock_surf_map *sm;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_SURF_MAP)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= MOCK_MAX_SURF_MAPS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    sm = &m->surf_maps[slot];
    if (!sm->active) {
        *st = (sm->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != sm->gen || sm->owner != owner) {
        *st = (sm->owner != owner) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    return sm;
}

static mock_irq *mock_find_irq(mock_dev *m, uint64_t handle, int owner,
                               cinebridge_status *st)
{
    uint32_t slot;
    mock_irq *irq;
    if (!cinebridge_handle_is_valid(handle, CINEBRIDGE_HANDLE_CLASS_IRQ)) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    slot = cinebridge_handle_slot(handle);
    if (slot >= MOCK_MAX_IRQS) {
        *st = CINEBRIDGE_ERR_INVALID_HANDLE;
        return NULL;
    }
    irq = &m->irqs[slot];
    if (!irq->active) {
        *st = (irq->gen == 0u) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    if (cinebridge_handle_generation(handle) != irq->gen || irq->owner != owner) {
        *st = (irq->owner != owner) ? CINEBRIDGE_ERR_INVALID_HANDLE : CINEBRIDGE_ERR_STALE_HANDLE;
        return NULL;
    }
    *st = CINEBRIDGE_OK;
    return irq;
}

static uint32_t mock_ring_pop(mock_irq *irq, mock_dev *m, cinebridge_event *out)
{
    if (irq->count == 0u) {
        return 0u;
    }
    *out = m->events[irq->head];
    irq->head = (irq->head + 1u) % CINEBRIDGE_IRQ_QUEUE_MAX;
    irq->count--;
    return 1u;
}

static void mock_ring_push(mock_dev *m, mock_irq *irq, const cinebridge_event *ev)
{
    if (irq->count >= irq->depth) {
        irq->dropped_total++;
        irq->overflow_flag = 1u;
        irq->overflow_marker_pending = 1u;
        return;
    }
    {
        uint32_t tail = (irq->head + irq->count) % CINEBRIDGE_IRQ_QUEUE_MAX;
        m->events[tail] = *ev;
        irq->count++;
    }
}

static void mock_emit_event(mock_dev *m, mock_irq *irq, uint32_t kind,
                            uint32_t irq_status, uint32_t irq_clear,
                            uint32_t fw_msg_id, uint32_t fw_flags,
                            uint32_t result_code, uint32_t fw_result,
                            int consume_kick)
{
    cinebridge_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.event_seq = irq->next_event_seq++;
    ev.timestamp_ns = 1000000ULL * ev.event_seq; /* synthetic monotonic timestamp */
    if (consume_kick) {
        ev.kick_seq = irq->last_kick_seq;
        ev.job_token = irq->last_job_token;
        if (irq->outstanding_kicks > 0u) {
            irq->outstanding_kicks--;
        }
    }
    ev.kind = kind;
    ev.irq_status = irq_status;
    ev.irq_clear = irq_clear;
    ev.fw_msg_id = fw_msg_id;
    ev.fw_flags = fw_flags;
    ev.result_code = result_code;
    ev.fw_result = fw_result;
    mock_ring_push(m, irq, &ev);
}

/* Sweep every resource on device reset/power-off; clients survive. */
static void mock_sweep_device(mock_dev *m)
{
    uint32_t i;
    for (i = 0u; i < MOCK_MAX_BUFFERS; i++) {
        if (m->buffers[i].active) {
            m->buffers[i].active = 0;
            m->buffers[i].gen = next_gen(m->buffers[i].gen);
            m->buffers[i].map_slot = -1;
        }
    }
    for (i = 0u; i < MOCK_MAX_DMA_MAPS; i++) {
        if (m->dma_maps[i].active) {
            m->dma_maps[i].active = 0;
            m->dma_maps[i].gen = next_gen(m->dma_maps[i].gen);
        }
    }
    for (i = 0u; i < MOCK_MAX_SURF_MAPS; i++) {
        if (m->surf_maps[i].active) {
            m->surf_maps[i].active = 0;
            m->surf_maps[i].gen = next_gen(m->surf_maps[i].gen);
        }
    }
    for (i = 0u; i < MOCK_MAX_IRQS; i++) {
        if (m->irqs[i].active) {
            m->irqs[i].active = 0;
            m->irqs[i].gen = next_gen(m->irqs[i].gen);
            m->irqs[i].count = 0u;
            m->irqs[i].head = 0u;
            m->irqs[i].overflow_flag = 0u;
            m->irqs[i].overflow_marker_pending = 0u;
            m->irqs[i].outstanding_kicks = 0u;
        }
    }
    for (i = 0u; i < MOCK_MAX_CLIENTS; i++) {
        if (m->clients[i].active) {
            m->clients[i].dma_bytes = 0u;
            m->clients[i].dma_buffer_count = 0u;
            m->clients[i].surface_map_count = 0u;
            m->clients[i].irq_slot = -1;
        }
    }
    m->next_iova = 0x10000000ULL;
}

/* Sweep one client's resources. */
static void mock_sweep_client(mock_dev *m, int client_index,
                              uint32_t *dma_freed, uint32_t *surf_unmapped,
                              uint32_t *irqs_disarmed, uint32_t *events_discarded)
{
    uint32_t i;
    for (i = 0u; i < MOCK_MAX_DMA_MAPS; i++) {
        if (m->dma_maps[i].active && m->dma_maps[i].owner == client_index) {
            int bs = m->dma_maps[i].buffer_slot;
            if (bs >= 0 && bs < MOCK_MAX_BUFFERS) {
                m->buffers[bs].map_slot = -1;
            }
            m->dma_maps[i].active = 0;
            m->dma_maps[i].gen = next_gen(m->dma_maps[i].gen);
        }
    }
    for (i = 0u; i < MOCK_MAX_BUFFERS; i++) {
        if (m->buffers[i].active && m->buffers[i].owner == client_index) {
            m->buffers[i].active = 0;
            m->buffers[i].gen = next_gen(m->buffers[i].gen);
            m->buffers[i].map_slot = -1;
            if (dma_freed != NULL) {
                (*dma_freed)++;
            }
        }
    }
    for (i = 0u; i < MOCK_MAX_SURF_MAPS; i++) {
        if (m->surf_maps[i].active && m->surf_maps[i].owner == client_index) {
            m->surf_maps[i].active = 0;
            m->surf_maps[i].gen = next_gen(m->surf_maps[i].gen);
            if (surf_unmapped != NULL) {
                (*surf_unmapped)++;
            }
        }
    }
    for (i = 0u; i < MOCK_MAX_IRQS; i++) {
        if (m->irqs[i].active && m->irqs[i].owner == client_index) {
            if (events_discarded != NULL) {
                (*events_discarded) += m->irqs[i].count +
                    m->irqs[i].overflow_marker_pending;
            }
            m->irqs[i].active = 0;
            m->irqs[i].gen = next_gen(m->irqs[i].gen);
            m->irqs[i].count = 0u;
            m->irqs[i].head = 0u;
            m->irqs[i].overflow_flag = 0u;
            m->irqs[i].overflow_marker_pending = 0u;
            m->irqs[i].outstanding_kicks = 0u;
            if (irqs_disarmed != NULL) {
                (*irqs_disarmed)++;
            }
        }
    }
    if (client_index >= 0 && client_index < MOCK_MAX_CLIENTS) {
        m->clients[client_index].dma_bytes = 0u;
        m->clients[client_index].dma_buffer_count = 0u;
        m->clients[client_index].surface_map_count = 0u;
        m->clients[client_index].irq_slot = -1;
    }
}

/* ------------------------------------------------------------------------- */
/* Mock dispatcher                                                           */
/* ------------------------------------------------------------------------- */

static cinebridge_status mock_call(void *context, uint32_t opcode,
                                   const void *req, uint32_t req_size,
                                   void *resp, uint32_t resp_size)
{
    mock_dev *m = (mock_dev *)context;
    const cinebridge_req_hdr *rh = (const cinebridge_req_hdr *)req;
    uint32_t seq = rh->seq;

    (void)req_size;
    switch (opcode) {
    case CINEBRIDGE_OP_CLIENT_OPEN: {
        const cinebridge_open_req *q = (const cinebridge_open_req *)req;
        cinebridge_open_resp *r = (cinebridge_open_resp *)resp;
        uint32_t i;
        int found = -1;
        if (q->client_flags != 0u || q->reserved0 != 0u ||
            q->reserved[0] != 0u || q->reserved[1] != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        for (i = 0u; i < MOCK_MAX_CLIENTS; i++) {
            if (!m->clients[i].active) {
                found = (int)i;
                break;
            }
        }
        if (found < 0) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUOTA_EXCEEDED, CINEBRIDGE_STAGE_ALLOC);
        }
        {
            mock_client *c = &m->clients[found];
            c->active = 1;
            c->gen = next_gen(c->gen);
            c->task_id = (uint32_t)found + 1u;
            c->dma_bytes = 0u;
            c->dma_buffer_count = 0u;
            c->surface_map_count = 0u;
            c->irq_slot = -1;
            mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                           CINEBRIDGE_STAGE_NONE, m->device_generation);
            r->client_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_CLIENT,
                                                      c->gen, (uint32_t)found);
            mock_identity(m, &r->identity);
            r->max_dma_alloc_bytes = (uint32_t)CINEBRIDGE_DMA_MAX_ALLOC_BYTES;
            r->max_surface_bytes = (uint32_t)CINEBRIDGE_SURFACE_MAX_BYTES;
            r->iova_bits = m->iova_bits;
            r->page_size = m->page_size;
            r->max_dma_buffers = MOCK_MAX_BUFFERS;
            r->max_surface_maps = MOCK_MAX_SURF_MAPS;
            r->max_outstanding_kicks = CINEBRIDGE_IRQ_QUEUE_MAX;
            r->max_queue_depth = CINEBRIDGE_IRQ_QUEUE_MAX;
        }
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_CLIENT_CLOSE: {
        const cinebridge_close_req *q = (const cinebridge_close_req *)req;
        cinebridge_close_resp *r = (cinebridge_close_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        uint32_t slot;
        if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        slot = cinebridge_handle_slot(q->client_handle);
        mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                       CINEBRIDGE_STAGE_NONE, m->device_generation);
        mock_sweep_client(m, (int)slot, &r->dma_buffers_freed,
                          &r->surface_maps_unmapped, &r->irqs_disarmed,
                          &r->events_discarded);
        c->active = 0;
        c->gen = next_gen(c->gen);
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_DEVICE_CONTROL: {
        const cinebridge_device_control_req *q = (const cinebridge_device_control_req *)req;
        cinebridge_device_control_resp *r = (cinebridge_device_control_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        if (q->control_flags != 0u || q->reserved0 != 0u ||
            q->reserved[0] != 0u || q->reserved[1] != 0u ||
            q->reserved[2] != 0u || q->reserved[3] != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        if (q->timeout_ms > CINEBRIDGE_DEVICE_TIMEOUT_MAX_MS) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        (void)c;
        switch (q->action) {
        case CINEBRIDGE_DEVICE_ACT_IDENTIFY:
            break;
        case CINEBRIDGE_DEVICE_ACT_POWER_ON:
            if (m->state == (uint32_t)CINEBRIDGE_DEVICE_READY) {
                break; /* idempotent */
            }
            if (m->state == (uint32_t)CINEBRIDGE_DEVICE_DOWN ||
                m->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
                if (m->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
                    mock_sweep_device(m);
                }
                m->state = (uint32_t)CINEBRIDGE_DEVICE_READY;
                m->device_generation = next_gen(m->device_generation);
            } else {
                return mock_fail(m, resp, resp_size, opcode, seq,
                                 CINEBRIDGE_ERR_BAD_STATE, CINEBRIDGE_STAGE_STATE);
            }
            break;
        case CINEBRIDGE_DEVICE_ACT_RESET:
            if (m->state != (uint32_t)CINEBRIDGE_DEVICE_READY &&
                m->state != (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
                return mock_fail(m, resp, resp_size, opcode, seq,
                                 CINEBRIDGE_ERR_BAD_STATE, CINEBRIDGE_STAGE_STATE);
            }
            mock_sweep_device(m);
            m->state = (uint32_t)CINEBRIDGE_DEVICE_READY;
            m->device_generation = next_gen(m->device_generation);
            m->reset_count++;
            break;
        case CINEBRIDGE_DEVICE_ACT_POWER_OFF:
            if (m->state == (uint32_t)CINEBRIDGE_DEVICE_DOWN) {
                break; /* idempotent */
            }
            mock_sweep_device(m);
            m->state = (uint32_t)CINEBRIDGE_DEVICE_DOWN;
            m->device_generation = next_gen(m->device_generation);
            break;
        default:
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                       CINEBRIDGE_STAGE_NONE, m->device_generation);
        mock_identity(m, &r->identity);
        r->power_domain_mask = (m->state == (uint32_t)CINEBRIDGE_DEVICE_READY) ? 1u : 0u;
        r->clock_mask = (m->state == (uint32_t)CINEBRIDGE_DEVICE_READY) ? 1u : 0u;
        r->reset_count = m->reset_count;
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_DMA_ALLOC: {
        const cinebridge_dma_alloc_req *q = (const cinebridge_dma_alloc_req *)req;
        cinebridge_dma_alloc_resp *r = (cinebridge_dma_alloc_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        int cidx;
        uint64_t alignment;
        uint64_t rounded = 0u;
        uint32_t i;
        int found = -1;
        if (q->reserved0 != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u ||
            (q->dma_flags & ~CINEBRIDGE_DMA_FLAG_ALLOWED_BITS) != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (m->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_FAULTED, CINEBRIDGE_STAGE_STATE);
        }
        if (m->state != (uint32_t)CINEBRIDGE_DEVICE_READY) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_NOT_POWERED, CINEBRIDGE_STAGE_STATE);
        }
        if ((q->dma_flags & CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS) != 0u &&
            m->unsupported_phys_contiguous) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_UNSUPPORTED, CINEBRIDGE_STAGE_VALIDATE);
        }
        alignment = q->alignment;
        if (alignment == 0u) {
            alignment = (uint64_t)m->page_size;
        }
        if (!cinebridge_is_power_of_two_u64(alignment) ||
            alignment < (uint64_t)m->page_size ||
            alignment > CINEBRIDGE_DMA_MAX_ALIGNMENT) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_ALIGNMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        if (q->size == 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE, CINEBRIDGE_STAGE_VALIDATE);
        }
        st = cinebridge_align_up_u64(q->size, (uint64_t)m->page_size, &rounded);
        if (st != CINEBRIDGE_OK || rounded == 0u ||
            rounded > CINEBRIDGE_DMA_MAX_ALLOC_BYTES) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             (st != CINEBRIDGE_OK) ? st : CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE,
                             CINEBRIDGE_STAGE_VALIDATE);
        }
        if (c->dma_bytes + rounded > CINEBRIDGE_DMA_MAX_CLIENT_BYTES ||
            c->dma_buffer_count >= MOCK_MAX_BUFFERS) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUOTA_EXCEEDED, CINEBRIDGE_STAGE_ALLOC);
        }
        if (m->fail_next_alloc) {
            m->fail_next_alloc = 0;
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_NO_MEMORY, CINEBRIDGE_STAGE_ALLOC);
        }
        for (i = 0u; i < MOCK_MAX_BUFFERS; i++) {
            if (!m->buffers[i].active) {
                found = (int)i;
                break;
            }
        }
        if (found < 0) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUOTA_EXCEEDED, CINEBRIDGE_STAGE_ALLOC);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        {
            mock_buffer *b = &m->buffers[found];
            b->active = 1;
            b->gen = next_gen(b->gen);
            b->owner = cidx;
            b->size = rounded;
            b->alignment = alignment;
            b->page_size = m->page_size;
            b->dma_flags = q->dma_flags & CINEBRIDGE_DMA_FLAG_ALLOWED_BITS;
            b->map_slot = -1;
            b->user_va = UINT64_C(0x00007f0000000000) |
                         ((uint64_t)(found + 1) << 16) |
                         (uint64_t)b->gen;
            c->dma_bytes += rounded;
            c->dma_buffer_count++;
            mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                           CINEBRIDGE_STAGE_NONE, m->device_generation);
            r->buffer_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA,
                                                      b->gen, (uint32_t)found);
            r->alloc_size = rounded;
            r->alignment = alignment;
            r->user_va = b->user_va;
            r->page_size = b->page_size;
            r->dma_flags = b->dma_flags;
        }
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_DMA_MAP: {
        const cinebridge_dma_map_req *q = (const cinebridge_dma_map_req *)req;
        cinebridge_dma_map_resp *r = (cinebridge_dma_map_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        mock_buffer *b;
        int cidx;
        uint64_t length = 0u;
        uint64_t span;
        uint64_t iova;
        uint32_t i;
        int found = -1;
        if (q->reserved0 != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u ||
            (q->map_flags & ~CINEBRIDGE_MAP_FLAG_ALLOWED_BITS) != 0u ||
            q->map_flags == 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (m->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_FAULTED, CINEBRIDGE_STAGE_STATE);
        }
        if (m->state != (uint32_t)CINEBRIDGE_DEVICE_READY) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_NOT_POWERED, CINEBRIDGE_STAGE_STATE);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        b = mock_find_buffer(m, q->buffer_handle, cidx, &st);
        if (b == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (b->map_slot >= 0) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_MAP_IN_USE, CINEBRIDGE_STAGE_STATE);
        }
        st = cinebridge_validate_subrange_u64(b->size, q->offset, q->length,
                                              (uint64_t)b->page_size, &length);
        if (st != CINEBRIDGE_OK) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_VALIDATE);
        }
        if (m->fail_next_map) {
            m->fail_next_map = 0;
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_IO, CINEBRIDGE_STAGE_MAP);
        }
        span = 0u;
        st = cinebridge_align_up_u64(length, (uint64_t)b->page_size, &span);
        if (st != CINEBRIDGE_OK || span == 0u || m->next_iova > UINT64_MAX - span) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE, CINEBRIDGE_STAGE_MAP);
        }
        iova = m->next_iova;
        if (!cinebridge_iova_is_valid(iova, m->iova_bits, b->page_size) ||
            !cinebridge_iova_is_valid(iova + span - (uint64_t)b->page_size,
                                      m->iova_bits, b->page_size)) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE, CINEBRIDGE_STAGE_MAP);
        }
        for (i = 0u; i < MOCK_MAX_DMA_MAPS; i++) {
            if (!m->dma_maps[i].active) {
                found = (int)i;
                break;
            }
        }
        if (found < 0) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUOTA_EXCEEDED, CINEBRIDGE_STAGE_ALLOC);
        }
        {
            mock_dma_map *mp = &m->dma_maps[found];
            mp->active = 1;
            mp->gen = next_gen(mp->gen);
            mp->owner = cidx;
            mp->buffer_slot = (int)cinebridge_handle_slot(q->buffer_handle);
            mp->iova = iova;
            mp->length = length;
            mp->map_flags = q->map_flags;
            b->map_slot = found;
            m->next_iova = iova + span;
            mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                           CINEBRIDGE_STAGE_NONE, m->device_generation);
            r->mapping_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA_MAP,
                                                       mp->gen, (uint32_t)found);
            r->buffer_handle = q->buffer_handle;
            r->iova = iova;
            r->length = length;
            r->phys_addr = 0u;
            r->addr_kind = m->addr_kind;
            r->segment_count = 1u;
        }
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_DMA_UNMAP: {
        const cinebridge_dma_unmap_req *q = (const cinebridge_dma_unmap_req *)req;
        cinebridge_dma_unmap_resp *r = (cinebridge_dma_unmap_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        mock_dma_map *mp;
        int cidx;
        uint32_t mslot;
        if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        mp = mock_find_dma_map(m, q->mapping_handle, cidx, &st);
        if (mp == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        mslot = cinebridge_handle_slot(q->mapping_handle);
        if (mp->buffer_slot >= 0 && mp->buffer_slot < MOCK_MAX_BUFFERS) {
            m->buffers[mp->buffer_slot].map_slot = -1;
        }
        mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                       CINEBRIDGE_STAGE_NONE, m->device_generation);
        r->mapping_handle = q->mapping_handle;
        r->buffer_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA,
                                                  m->buffers[mp->buffer_slot].gen,
                                                  (uint32_t)mp->buffer_slot);
        r->iova = mp->iova;
        r->length = mp->length;
        mp->active = 0;
        mp->gen = next_gen(mp->gen);
        (void)mslot;
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_DMA_FREE: {
        const cinebridge_dma_free_req *q = (const cinebridge_dma_free_req *)req;
        cinebridge_dma_free_resp *r = (cinebridge_dma_free_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        mock_buffer *b;
        int cidx;
        uint32_t bslot;
        if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        b = mock_find_buffer(m, q->buffer_handle, cidx, &st);
        if (b == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (b->map_slot >= 0) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_MAP_IN_USE, CINEBRIDGE_STAGE_STATE);
        }
        bslot = cinebridge_handle_slot(q->buffer_handle);
        mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                       CINEBRIDGE_STAGE_NONE, m->device_generation);
        r->buffer_handle = q->buffer_handle;
        r->released_bytes = b->size;
        if (c->dma_bytes >= b->size) {
            c->dma_bytes -= b->size;
        } else {
            c->dma_bytes = 0u;
        }
        if (c->dma_buffer_count > 0u) {
            c->dma_buffer_count--;
        }
        b->active = 0;
        b->gen = next_gen(b->gen);
        (void)bslot;
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_SURFACE_MAP: {
        const cinebridge_surface_map_req *q = (const cinebridge_surface_map_req *)req;
        cinebridge_surface_map_resp *r = (cinebridge_surface_map_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        const mock_surface_desc *sd = NULL;
        uint64_t saved_iova;
        uint64_t next_iova;
        uint32_t i;
        int found = -1;
        int cidx;
        if (q->reserved[0] != 0u || q->reserved[1] != 0u ||
            (q->map_flags & ~CINEBRIDGE_MAP_FLAG_ALLOWED_BITS) != 0u ||
            q->map_flags == 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        if (q->surface_id == 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (m->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_FAULTED, CINEBRIDGE_STAGE_STATE);
        }
        if (m->state != (uint32_t)CINEBRIDGE_DEVICE_READY) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_NOT_POWERED, CINEBRIDGE_STAGE_STATE);
        }
        for (i = 0u; i < MOCK_MAX_SURFACES; i++) {
            if (m->surfaces[i].present && m->surfaces[i].id == q->surface_id) {
                sd = &m->surfaces[i];
                break;
            }
        }
        if (sd == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_SURFACE_NOT_FOUND, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (sd->owner_task != c->task_id) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_SURFACE_NOT_OWNED, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (sd->plane_count == 0u || sd->plane_count > CINEBRIDGE_SURFACE_MAX_PLANES ||
            sd->total_bytes == 0u || sd->total_bytes > CINEBRIDGE_SURFACE_MAX_BYTES) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE, CINEBRIDGE_STAGE_VALIDATE);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        if (c->surface_map_count >= MOCK_MAX_SURF_MAPS) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUOTA_EXCEEDED, CINEBRIDGE_STAGE_ALLOC);
        }
        for (i = 0u; i < MOCK_MAX_SURF_MAPS; i++) {
            if (!m->surf_maps[i].active) {
                found = (int)i;
                break;
            }
        }
        if (found < 0) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUOTA_EXCEEDED, CINEBRIDGE_STAGE_ALLOC);
        }

        /* Two-phase mapping: build planes locally, commit only when all pass. */
        saved_iova = m->next_iova;
        next_iova = saved_iova;
        {
            cinebridge_plane tmp[CINEBRIDGE_SURFACE_MAX_PLANES];
            memset(tmp, 0, sizeof(tmp));
            for (i = 0u; i < sd->plane_count; i++) {
                const mock_plane_desc *pd = &sd->planes[i];
                uint64_t span = 0u;
                if (i == (uint32_t)sd->fail_plane_index) {
                    m->next_iova = saved_iova; /* rollback */
                    return mock_fail(m, resp, resp_size, opcode, seq,
                                     CINEBRIDGE_ERR_IO, CINEBRIDGE_STAGE_MAP);
                }
                if (pd->size == 0u || pd->offset > sd->total_bytes ||
                    pd->size > sd->total_bytes - pd->offset) {
                    m->next_iova = saved_iova;
                    return mock_fail(m, resp, resp_size, opcode, seq,
                                     CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE,
                                     CINEBRIDGE_STAGE_VALIDATE);
                }
                st = cinebridge_align_up_u64(pd->size, (uint64_t)m->page_size, &span);
                if (st != CINEBRIDGE_OK || span == 0u ||
                    next_iova > UINT64_MAX - span) {
                    m->next_iova = saved_iova;
                    return mock_fail(m, resp, resp_size, opcode, seq,
                                     CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE,
                                     CINEBRIDGE_STAGE_MAP);
                }
                if (!cinebridge_iova_is_valid(next_iova, m->iova_bits, m->page_size)) {
                    m->next_iova = saved_iova;
                    return mock_fail(m, resp, resp_size, opcode, seq,
                                     CINEBRIDGE_ERR_ADDRESS_OUT_OF_RANGE,
                                     CINEBRIDGE_STAGE_MAP);
                }
                tmp[i].iova = next_iova;
                tmp[i].size = pd->size;
                tmp[i].offset = pd->offset;
                tmp[i].stride = pd->stride;
                tmp[i].width = pd->width;
                tmp[i].height = pd->height;
                tmp[i].plane_index = i;
                next_iova += span;
            }
            {
                mock_surf_map *sm = &m->surf_maps[found];
                sm->active = 1;
                sm->gen = next_gen(sm->gen);
                sm->owner = cidx;
                sm->surface_id = q->surface_id;
                sm->map_flags = q->map_flags;
                sm->plane_count = sd->plane_count;
                sm->total_bytes = sd->total_bytes;
                memcpy(sm->planes, tmp, sizeof(tmp));
                m->next_iova = next_iova;
                c->surface_map_count++;
                mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                               CINEBRIDGE_STAGE_NONE, m->device_generation);
                r->mapping_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_SURF_MAP,
                                                           sm->gen, (uint32_t)found);
                r->surface_id = sm->surface_id;
                r->plane_count = sm->plane_count;
                r->addr_kind = m->addr_kind;
                r->map_flags = sm->map_flags;
                r->total_bytes = sm->total_bytes;
                memcpy(r->planes, sm->planes, sizeof(tmp));
            }
        }
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_SURFACE_UNMAP: {
        const cinebridge_surface_unmap_req *q = (const cinebridge_surface_unmap_req *)req;
        cinebridge_surface_unmap_resp *r = (cinebridge_surface_unmap_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        mock_surf_map *sm;
        int cidx;
        if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        sm = mock_find_surf_map(m, q->mapping_handle, cidx, &st);
        if (sm == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                       CINEBRIDGE_STAGE_NONE, m->device_generation);
        r->mapping_handle = q->mapping_handle;
        r->surface_id = sm->surface_id;
        r->total_bytes = sm->total_bytes;
        if (c->surface_map_count > 0u) {
            c->surface_map_count--;
        }
        sm->active = 0;
        sm->gen = next_gen(sm->gen);
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_IRQ_ARM: {
        const cinebridge_irq_arm_req *q = (const cinebridge_irq_arm_req *)req;
        cinebridge_irq_arm_resp *r = (cinebridge_irq_arm_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        uint32_t depth;
        uint32_t i;
        int found = -1;
        int cidx;
        if (q->arm_flags != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (m->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_FAULTED, CINEBRIDGE_STAGE_STATE);
        }
        if (m->state != (uint32_t)CINEBRIDGE_DEVICE_READY) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_NOT_POWERED, CINEBRIDGE_STAGE_STATE);
        }
        if (q->mode != CINEBRIDGE_IRQ_MODE_QUEUE_ONLY &&
            q->mode != CINEBRIDGE_IRQ_MODE_QUEUE_AND_NOTIFY) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        if (q->irq_mask == 0u ||
            (q->irq_mask & ~CINEBRIDGE_IRQ_SUPPORTED_MASK) != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        if (q->mode == CINEBRIDGE_IRQ_MODE_QUEUE_AND_NOTIFY &&
            (m->capability_flags & CINEBRIDGE_CAP_ASYNC_NOTIFY) == 0u) {
            /* mock advertises no async notify by default; accept mode but
             * document that real impl needs a Mach port/sendAsyncResult64. */
        }
        depth = q->queue_depth;
        if (depth == 0u) {
            depth = CINEBRIDGE_IRQ_QUEUE_DEFAULT;
        }
        if (!cinebridge_is_power_of_two_u64((uint64_t)depth) ||
            depth < CINEBRIDGE_IRQ_QUEUE_MIN || depth > CINEBRIDGE_IRQ_QUEUE_MAX) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        if (c->irq_slot >= 0) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_BAD_STATE, CINEBRIDGE_STAGE_STATE);
        }
        for (i = 0u; i < MOCK_MAX_IRQS; i++) {
            if (!m->irqs[i].active) {
                found = (int)i;
                break;
            }
        }
        if (found < 0) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUOTA_EXCEEDED, CINEBRIDGE_STAGE_ALLOC);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        {
            mock_irq *irq = &m->irqs[found];
            memset(irq, 0, sizeof(*irq));
            irq->active = 1;
            irq->gen = next_gen(irq->gen);
            irq->owner = cidx;
            irq->mode = q->mode;
            irq->mask = q->irq_mask;
            irq->depth = depth;
            irq->next_kick_seq = 1u;
            irq->next_event_seq = 1u;
            c->irq_slot = found;
            mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                           CINEBRIDGE_STAGE_NONE, m->device_generation);
            r->irq_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_IRQ,
                                                   irq->gen, (uint32_t)found);
            r->mode = irq->mode;
            r->armed_mask = irq->mask;
            r->queue_depth = irq->depth;
        }
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_IRQ_DISARM: {
        const cinebridge_irq_disarm_req *q = (const cinebridge_irq_disarm_req *)req;
        cinebridge_irq_disarm_resp *r = (cinebridge_irq_disarm_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        mock_irq *irq;
        int cidx;
        if (q->reserved[0] != 0u || q->reserved[1] != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        irq = mock_find_irq(m, q->irq_handle, cidx, &st);
        if (irq == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                       CINEBRIDGE_STAGE_NONE, m->device_generation);
        r->irq_handle = q->irq_handle;
        r->dropped_events = irq->count + irq->overflow_marker_pending;
        irq->active = 0;
        irq->gen = next_gen(irq->gen);
        irq->count = 0u;
        irq->head = 0u;
        irq->overflow_flag = 0u;
        irq->overflow_marker_pending = 0u;
        irq->outstanding_kicks = 0u;
        c->irq_slot = -1;
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_MTX_KICK: {
        const cinebridge_mtx_kick_req *q = (const cinebridge_mtx_kick_req *)req;
        cinebridge_mtx_kick_resp *r = (cinebridge_mtx_kick_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        mock_irq *irq;
        int cidx;
        uint32_t off = 0u;
        uint32_t val = 0u;
        if (q->reserved0 != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u ||
            (q->kick_flags & ~CINEBRIDGE_KICK_FLAG_ALLOWED_BITS) != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        if (!cinebridge_kick_resolve(q->kick_kind, &off, &val)) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_KICK_NOT_ALLOWED, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        irq = mock_find_irq(m, q->irq_handle, cidx, &st);
        if (irq == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_IRQ_NOT_ARMED, CINEBRIDGE_STAGE_LOOKUP);
        }
        if (m->state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_FAULTED, CINEBRIDGE_STAGE_STATE);
        }
        if (m->state != (uint32_t)CINEBRIDGE_DEVICE_READY) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_NOT_POWERED, CINEBRIDGE_STAGE_STATE);
        }
        if (irq->overflow_flag != 0u) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUEUE_OVERFLOW, CINEBRIDGE_STAGE_STATE);
        }
        if (q->expected_kick_seq != 0u &&
            (uint64_t)q->expected_kick_seq != irq->next_kick_seq) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_SEQ_MISMATCH, CINEBRIDGE_STAGE_STATE);
        }
        if (irq->outstanding_kicks >= (uint64_t)irq->depth) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_QUEUE_FULL, CINEBRIDGE_STAGE_STATE);
        }
        if (m->fail_next_kick_io) {
            m->fail_next_kick_io = 0;
            m->state = (uint32_t)CINEBRIDGE_DEVICE_FAULTED;
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_IO, CINEBRIDGE_STAGE_PROGRAM);
        }
        m->mmio_writes++;
        mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                       CINEBRIDGE_STAGE_NONE, m->device_generation);
        r->kick_seq = irq->next_kick_seq++;
        r->job_token = q->job_token;
        r->mmio_offset = off;
        r->mmio_value = val;
        irq->outstanding_kicks++;
        irq->last_kick_seq = r->kick_seq;
        irq->last_job_token = q->job_token;
        r->outstanding_kicks = (uint32_t)irq->outstanding_kicks;
        return CINEBRIDGE_OK;
    }

    case CINEBRIDGE_OP_EVENT_DEQUEUE: {
        const cinebridge_event_dequeue_req *q = (const cinebridge_event_dequeue_req *)req;
        cinebridge_event_dequeue_resp *r = (cinebridge_event_dequeue_resp *)resp;
        cinebridge_status st = CINEBRIDGE_OK;
        mock_client *c;
        mock_irq *irq;
        int cidx;
        uint32_t i;
        if (q->dequeue_flags != 0u || q->reserved[0] != 0u || q->reserved[1] != 0u ||
            q->max_events == 0u ||
            q->max_events > CINEBRIDGE_MAX_EVENTS_PER_DEQUEUE) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
        }
        c = mock_find_client(m, q->client_handle, &st);
        if (c == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq, st, CINEBRIDGE_STAGE_LOOKUP);
        }
        cidx = (int)cinebridge_handle_slot(q->client_handle);
        irq = mock_find_irq(m, q->irq_handle, cidx, &st);
        if (irq == NULL) {
            return mock_fail(m, resp, resp_size, opcode, seq,
                             CINEBRIDGE_ERR_IRQ_NOT_ARMED, CINEBRIDGE_STAGE_LOOKUP);
        }
        mock_fill_resp(&r->hdr, resp_size, opcode, seq, CINEBRIDGE_OK,
                       CINEBRIDGE_STAGE_NONE, m->device_generation);
        for (i = 0u; i < q->max_events; i++) {
            if (!mock_ring_pop(irq, m, &r->events[i])) {
                break;
            }
            r->event_count++;
        }
        if (irq->overflow_marker_pending && r->event_count < q->max_events) {
            cinebridge_event *ev = &r->events[r->event_count];
            memset(ev, 0, sizeof(*ev));
            ev->event_seq = irq->next_event_seq++;
            ev->kind = (uint32_t)CINEBRIDGE_EVENT_QUEUE_OVERFLOW;
            ev->result_code = 0u;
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

    default:
        return mock_fail(m, resp, resp_size, opcode, seq,
                         CINEBRIDGE_ERR_INVALID_ARGUMENT, CINEBRIDGE_STAGE_VALIDATE);
    }
}

/* ------------------------------------------------------------------------- */
/* Request builders                                                          */
/* ------------------------------------------------------------------------- */

static void req_init(cinebridge_req_hdr *h, uint32_t opcode, uint32_t size, uint32_t seq)
{
    memset(h, 0, sizeof(*h));
    h->struct_size = size;
    h->abi_major = (uint16_t)CINEBRIDGE_ABI_VERSION_MAJOR;
    h->abi_minor = (uint16_t)CINEBRIDGE_ABI_VERSION_MINOR;
    h->opcode = opcode;
    h->flags = 0u;
    h->seq = seq;
    h->reserved0 = 0u;
}

static cinebridge_status do_open(uint32_t seq, uint64_t *client_out,
                                 cinebridge_open_resp *resp_out)
{
    cinebridge_open_req q;
    cinebridge_open_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_CLIENT_OPEN, (uint32_t)sizeof(q), seq);
    st = cinebridge_client_open(&g_ops, &q, &r);
    if (client_out != NULL) {
        *client_out = r.client_handle;
    }
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_device(uint64_t client, uint32_t action, uint32_t timeout_ms,
                                   uint32_t seq, cinebridge_device_control_resp *resp_out)
{
    cinebridge_device_control_req q;
    cinebridge_device_control_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DEVICE_CONTROL, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.action = action;
    q.timeout_ms = timeout_ms;
    st = cinebridge_device_control(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_dma_alloc(uint64_t client, uint64_t size, uint64_t alignment,
                                      uint32_t flags, uint32_t seq,
                                      cinebridge_dma_alloc_resp *resp_out)
{
    cinebridge_dma_alloc_req q;
    cinebridge_dma_alloc_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DMA_ALLOC, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.size = size;
    q.alignment = alignment;
    q.dma_flags = flags;
    st = cinebridge_dma_alloc(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_dma_map(uint64_t client, uint64_t buffer, uint64_t offset,
                                    uint64_t length, uint32_t flags, uint32_t seq,
                                    cinebridge_dma_map_resp *resp_out)
{
    cinebridge_dma_map_req q;
    cinebridge_dma_map_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DMA_MAP, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.buffer_handle = buffer;
    q.offset = offset;
    q.length = length;
    q.map_flags = flags;
    st = cinebridge_dma_map(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_dma_unmap(uint64_t client, uint64_t map, uint32_t seq,
                                      cinebridge_dma_unmap_resp *resp_out)
{
    cinebridge_dma_unmap_req q;
    cinebridge_dma_unmap_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DMA_UNMAP, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.mapping_handle = map;
    st = cinebridge_dma_unmap(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_dma_free(uint64_t client, uint64_t buffer, uint32_t seq,
                                     cinebridge_dma_free_resp *resp_out)
{
    cinebridge_dma_free_req q;
    cinebridge_dma_free_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DMA_FREE, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.buffer_handle = buffer;
    st = cinebridge_dma_free(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_surface_map(uint64_t client, uint32_t surface_id,
                                        uint32_t flags, uint32_t seq,
                                        cinebridge_surface_map_resp *resp_out)
{
    cinebridge_surface_map_req q;
    cinebridge_surface_map_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_SURFACE_MAP, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.surface_id = surface_id;
    q.map_flags = flags;
    st = cinebridge_surface_map(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_surface_unmap(uint64_t client, uint64_t map, uint32_t seq,
                                          cinebridge_surface_unmap_resp *resp_out)
{
    cinebridge_surface_unmap_req q;
    cinebridge_surface_unmap_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_SURFACE_UNMAP, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.mapping_handle = map;
    st = cinebridge_surface_unmap(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_irq_arm(uint64_t client, uint32_t mode, uint32_t mask,
                                    uint32_t depth, uint32_t seq,
                                    cinebridge_irq_arm_resp *resp_out)
{
    cinebridge_irq_arm_req q;
    cinebridge_irq_arm_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_IRQ_ARM, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.mode = mode;
    q.irq_mask = mask;
    q.queue_depth = depth;
    st = cinebridge_irq_arm(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_irq_disarm(uint64_t client, uint64_t irq, uint32_t seq,
                                       cinebridge_irq_disarm_resp *resp_out)
{
    cinebridge_irq_disarm_req q;
    cinebridge_irq_disarm_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_IRQ_DISARM, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.irq_handle = irq;
    st = cinebridge_irq_disarm(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_kick(uint64_t client, uint64_t irq, uint64_t job_token,
                                 uint32_t kind, uint32_t flags, uint32_t expected_seq,
                                 uint32_t seq, cinebridge_mtx_kick_resp *resp_out)
{
    cinebridge_mtx_kick_req q;
    cinebridge_mtx_kick_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_MTX_KICK, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.irq_handle = irq;
    q.job_token = job_token;
    q.kick_kind = kind;
    q.kick_flags = flags;
    q.expected_kick_seq = expected_seq;
    st = cinebridge_mtx_kick(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_dequeue(uint64_t client, uint64_t irq, uint32_t max_events,
                                    uint32_t seq, cinebridge_event_dequeue_resp *resp_out)
{
    cinebridge_event_dequeue_req q;
    cinebridge_event_dequeue_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_EVENT_DEQUEUE, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    q.irq_handle = irq;
    q.max_events = max_events;
    st = cinebridge_event_dequeue(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status do_close(uint64_t client, uint32_t seq,
                                  cinebridge_close_resp *resp_out)
{
    cinebridge_close_req q;
    cinebridge_close_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_CLIENT_CLOSE, (uint32_t)sizeof(q), seq);
    q.client_handle = client;
    st = cinebridge_client_close(&g_ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static uint32_t next_seq = 100u;
#define SEQ (next_seq++)

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void test_pure_helpers(void)
{
    uint64_t out = 0u;
    uint32_t off = 0u;
    uint32_t val = 0u;
    uint32_t in_sz = 0u;
    uint32_t out_sz = 0u;
    int op;
    printf("[test] pure helpers\n");

    CHECK(CINEBRIDGE_ABI_VERSION == 0x00000100u);
    CHECK(cinebridge_status_name(CINEBRIDGE_OK) != NULL);
    CHECK(cinebridge_status_name(CINEBRIDGE_ERR_QUEUE_OVERFLOW) != NULL);
    CHECK(strcmp(cinebridge_status_name(CINEBRIDGE_ERR_KICK_NOT_ALLOWED),
                 "ERR_KICK_NOT_ALLOWED") == 0);

    CHECK(cinebridge_is_power_of_two_u64(1u));
    CHECK(cinebridge_is_power_of_two_u64(4096u));
    CHECK(!cinebridge_is_power_of_two_u64(0u));
    CHECK(!cinebridge_is_power_of_two_u64(3u));

    CHECK_STATUS(cinebridge_align_up_u64(1u, 4096u, &out), CINEBRIDGE_OK);
    CHECK(out == 4096u);
    CHECK_STATUS(cinebridge_align_up_u64(4096u, 4096u, &out), CINEBRIDGE_OK);
    CHECK(out == 4096u);
    CHECK_STATUS(cinebridge_align_up_u64(UINT64_MAX, 4096u, &out),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(cinebridge_align_up_u64(1u, 3u, &out), CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(cinebridge_align_up_u64(1u, 4096u, NULL), CINEBRIDGE_ERR_ALIGNMENT);

    CHECK_STATUS(cinebridge_validate_subrange_u64(65536u, 0u, 0u, 4096u, &out),
                 CINEBRIDGE_OK);
    CHECK(out == 65536u);
    CHECK_STATUS(cinebridge_validate_subrange_u64(65536u, 4096u, 0u, 4096u, &out),
                 CINEBRIDGE_OK);
    CHECK(out == 61440u);
    CHECK_STATUS(cinebridge_validate_subrange_u64(65536u, 4097u, 4096u, 4096u, &out),
                 CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(cinebridge_validate_subrange_u64(65536u, 0u, 1000u, 4096u, &out),
                 CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(cinebridge_validate_subrange_u64(65536u, 65536u, 4096u, 4096u, &out),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(cinebridge_validate_subrange_u64(65536u, 0u, 69632u, 4096u, &out),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(cinebridge_validate_subrange_u64(0u, 0u, 0u, 4096u, &out),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(cinebridge_validate_subrange_u64(65536u, 0u, 4096u, 4096u, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_validate_subrange_u64(65536u, 0u, 4096u, 3000u, &out),
                 CINEBRIDGE_ERR_ALIGNMENT);

    CHECK(cinebridge_iova_is_valid(0x10000000ULL, 32u, 4096u));
    CHECK(!cinebridge_iova_is_valid(0u, 32u, 4096u));
    CHECK(!cinebridge_iova_is_valid(0x10000001ULL, 32u, 4096u));
    CHECK(!cinebridge_iova_is_valid(0x100000000ULL, 32u, 4096u));
    CHECK(!cinebridge_iova_is_valid(0x10000000ULL, 33u, 4096u));
    CHECK(!cinebridge_iova_is_valid(0x10000000ULL, 32u, 1000u));

    CHECK(cinebridge_kick_resolve(CINEBRIDGE_KICK_MTX_DOORBELL, &off, &val));
    CHECK(off == 0x88u && val == 1u);
    CHECK(cinebridge_kick_resolve(CINEBRIDGE_KICK_FW_START, &off, &val));
    CHECK(off == 0x200u && val == 1u);
    CHECK(!cinebridge_kick_resolve(CINEBRIDGE_KICK_NONE, &off, &val));
    CHECK(!cinebridge_kick_resolve(0x440u, &off, &val));
    CHECK(!cinebridge_kick_resolve(CINEBRIDGE_KICK_MTX_DOORBELL, NULL, &val));
    CHECK(!cinebridge_kick_resolve(CINEBRIDGE_KICK_MTX_DOORBELL, &off, NULL));

    {
        uint64_t h = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA, 7u, 42u);
        CHECK(cinebridge_handle_class(h) == CINEBRIDGE_HANDLE_CLASS_DMA);
        CHECK(cinebridge_handle_generation(h) == 7u);
        CHECK(cinebridge_handle_slot(h) == 42u);
        CHECK(cinebridge_handle_is_valid(h, CINEBRIDGE_HANDLE_CLASS_DMA));
        CHECK(!cinebridge_handle_is_valid(h, CINEBRIDGE_HANDLE_CLASS_CLIENT));
        CHECK(!cinebridge_handle_is_valid(0u, CINEBRIDGE_HANDLE_CLASS_DMA));
        CHECK(!cinebridge_handle_is_valid(
            cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA, 0u, 1u),
            CINEBRIDGE_HANDLE_CLASS_DMA));
    }

    for (op = 1; op <= 13; op++) {
        uint32_t expect_in = 0u;
        uint32_t expect_out = 0u;
        CHECK(cinebridge_op_io_sizes((uint32_t)op, &in_sz, &out_sz));
        CHECK(in_sz > 0u && out_sz > 0u);
        switch (op) {
        case CINEBRIDGE_OP_CLIENT_OPEN: expect_in = (uint32_t)sizeof(cinebridge_open_req); expect_out = (uint32_t)sizeof(cinebridge_open_resp); break;
        case CINEBRIDGE_OP_CLIENT_CLOSE: expect_in = (uint32_t)sizeof(cinebridge_close_req); expect_out = (uint32_t)sizeof(cinebridge_close_resp); break;
        case CINEBRIDGE_OP_DEVICE_CONTROL: expect_in = (uint32_t)sizeof(cinebridge_device_control_req); expect_out = (uint32_t)sizeof(cinebridge_device_control_resp); break;
        case CINEBRIDGE_OP_DMA_ALLOC: expect_in = (uint32_t)sizeof(cinebridge_dma_alloc_req); expect_out = (uint32_t)sizeof(cinebridge_dma_alloc_resp); break;
        case CINEBRIDGE_OP_DMA_MAP: expect_in = (uint32_t)sizeof(cinebridge_dma_map_req); expect_out = (uint32_t)sizeof(cinebridge_dma_map_resp); break;
        case CINEBRIDGE_OP_DMA_UNMAP: expect_in = (uint32_t)sizeof(cinebridge_dma_unmap_req); expect_out = (uint32_t)sizeof(cinebridge_dma_unmap_resp); break;
        case CINEBRIDGE_OP_DMA_FREE: expect_in = (uint32_t)sizeof(cinebridge_dma_free_req); expect_out = (uint32_t)sizeof(cinebridge_dma_free_resp); break;
        case CINEBRIDGE_OP_SURFACE_MAP: expect_in = (uint32_t)sizeof(cinebridge_surface_map_req); expect_out = (uint32_t)sizeof(cinebridge_surface_map_resp); break;
        case CINEBRIDGE_OP_SURFACE_UNMAP: expect_in = (uint32_t)sizeof(cinebridge_surface_unmap_req); expect_out = (uint32_t)sizeof(cinebridge_surface_unmap_resp); break;
        case CINEBRIDGE_OP_IRQ_ARM: expect_in = (uint32_t)sizeof(cinebridge_irq_arm_req); expect_out = (uint32_t)sizeof(cinebridge_irq_arm_resp); break;
        case CINEBRIDGE_OP_IRQ_DISARM: expect_in = (uint32_t)sizeof(cinebridge_irq_disarm_req); expect_out = (uint32_t)sizeof(cinebridge_irq_disarm_resp); break;
        case CINEBRIDGE_OP_MTX_KICK: expect_in = (uint32_t)sizeof(cinebridge_mtx_kick_req); expect_out = (uint32_t)sizeof(cinebridge_mtx_kick_resp); break;
        case CINEBRIDGE_OP_EVENT_DEQUEUE: expect_in = (uint32_t)sizeof(cinebridge_event_dequeue_req); expect_out = (uint32_t)sizeof(cinebridge_event_dequeue_resp); break;
        default: break;
        }
        CHECK(in_sz == expect_in && out_sz == expect_out);
    }
    CHECK(!cinebridge_op_io_sizes(0u, &in_sz, &out_sz));
    CHECK(!cinebridge_op_io_sizes(99u, &in_sz, &out_sz));
    CHECK(cinebridge_op_io_sizes(CINEBRIDGE_OP_DMA_ALLOC, NULL, NULL));
}

static void test_open_and_header_validation(void)
{
    cinebridge_open_req q;
    cinebridge_open_resp r;
    cinebridge_status st;
    printf("[test] open / header validation\n");

    /* ops validation */
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_CLIENT_OPEN, (uint32_t)sizeof(q), SEQ);
    CHECK_STATUS(cinebridge_client_open(NULL, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(r.hdr.status == (int32_t)CINEBRIDGE_ERR_INVALID_ARGUMENT);

    {
        cinebridge_ops bad = g_ops;
        bad.call = NULL;
        CHECK_STATUS(cinebridge_client_open(&bad, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = g_ops;
        bad.struct_size = 0u;
        CHECK_STATUS(cinebridge_client_open(&bad, &q, &r), CINEBRIDGE_ERR_BAD_ABI);
        bad = g_ops;
        bad.abi_version = 0x00000200u;
        CHECK_STATUS(cinebridge_client_open(&bad, &q, &r), CINEBRIDGE_ERR_BAD_ABI);
    }

    /* header pre-validation (must not dispatch) */
    {
        uint32_t calls_before = (uint32_t)g_dev.mmio_writes;
        cinebridge_open_req q2 = q;
        q2.hdr.struct_size = (uint32_t)sizeof(q2) - 1u;
        CHECK_STATUS(cinebridge_client_open(&g_ops, &q2, &r), CINEBRIDGE_ERR_BAD_STRUCT_SIZE);
        CHECK(r.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
        q2 = q;
        q2.hdr.abi_major = 9u;
        CHECK_STATUS(cinebridge_client_open(&g_ops, &q2, &r), CINEBRIDGE_ERR_BAD_ABI);
        q2 = q;
        q2.hdr.abi_minor = (uint16_t)(CINEBRIDGE_ABI_VERSION_MINOR + 1u);
        CHECK_STATUS(cinebridge_client_open(&g_ops, &q2, &r), CINEBRIDGE_ERR_BAD_ABI);
        q2 = q;
        q2.hdr.opcode = CINEBRIDGE_OP_CLIENT_CLOSE;
        CHECK_STATUS(cinebridge_client_open(&g_ops, &q2, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q2 = q;
        q2.hdr.reserved0 = 1u;
        CHECK_STATUS(cinebridge_client_open(&g_ops, &q2, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK_STATUS(cinebridge_call_raw(&g_ops, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                                         (uint32_t)sizeof(q) - 4u, &r,
                                         (uint32_t)sizeof(r)),
                     CINEBRIDGE_ERR_BAD_STRUCT_SIZE);
        CHECK(r.hdr.struct_size == (uint32_t)sizeof(r));
        CHECK_STATUS(cinebridge_call_raw(&g_ops, 999u, &q, (uint32_t)sizeof(q),
                                         &r, (uint32_t)sizeof(r)),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        (void)calls_before;
    }

    /* open succeeds before device power; identity reports DOWN */
    {
        uint64_t c1 = 0u;
        cinebridge_open_resp or1;
        st = do_open(SEQ, &c1, &or1);
        CHECK_STATUS(st, CINEBRIDGE_OK);
        CHECK(or1.hdr.status == (int32_t)CINEBRIDGE_OK);
        CHECK(or1.hdr.device_generation == 1u);
        CHECK(cinebridge_handle_is_valid(c1, CINEBRIDGE_HANDLE_CLASS_CLIENT));
        CHECK(or1.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_DOWN);
        CHECK(or1.identity.device_type == 10u);
        CHECK(or1.identity.addr_kind == (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA);
        CHECK(or1.identity.iova_bits == 32u);
        CHECK(or1.identity.page_size == 16384u);
        CHECK(or1.max_dma_alloc_bytes == 0x06400000u);
        CHECK(or1.max_surface_bytes == 0x04000000u);
        CHECK(or1.max_queue_depth == CINEBRIDGE_IRQ_QUEUE_MAX);

        /* non-zero reserved in open req rejected by mock */
        {
            cinebridge_open_req q3;
            cinebridge_open_resp r3;
            memset(&q3, 0, sizeof(q3));
            req_init(&q3.hdr, CINEBRIDGE_OP_CLIENT_OPEN, (uint32_t)sizeof(q3), SEQ);
            q3.client_flags = 1u;
            CHECK_STATUS(cinebridge_client_open(&g_ops, &q3, &r3),
                         CINEBRIDGE_ERR_INVALID_ARGUMENT);
            CHECK(r3.hdr.status == (int32_t)CINEBRIDGE_ERR_INVALID_ARGUMENT);
            CHECK(r3.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
            CHECK(r3.client_handle == 0u);
        }
        /* close it to restore clean state */
        CHECK_STATUS(do_close(c1, SEQ, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(do_close(c1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    }
}

static void test_device_lifecycle(void)
{
    uint64_t c1 = 0u, c2 = 0u;
    cinebridge_device_control_resp dr;
    cinebridge_dma_alloc_resp a;
    cinebridge_dma_alloc_req dq;
    uint32_t seq = SEQ;
    (void)seq;
    printf("[test] device lifecycle (power/identify/reset/fault)\n");

    CHECK_STATUS(do_open(SEQ, &c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_open(SEQ, &c2, NULL), CINEBRIDGE_OK);
    CHECK(c1 != 0u && c2 != 0u && c1 != c2);

    /* identify while DOWN */
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_IDENTIFY, 0u, SEQ, &dr), CINEBRIDGE_OK);
    CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_DOWN);
    CHECK(dr.hdr.device_generation == 1u);

    /* DMA before power -> NOT_POWERED */
    CHECK_STATUS(do_dma_alloc(c1, 4096u, 0u, 0u, SEQ, NULL), CINEBRIDGE_ERR_NOT_POWERED);

    /* bad timeout / bad action / bad reserved */
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_IDENTIFY,
                           CINEBRIDGE_DEVICE_TIMEOUT_MAX_MS + 1u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_device(c1, 99u, 0u, SEQ, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_BAD_STATE);
    {
        cinebridge_device_control_req q;
        cinebridge_device_control_resp r;
        memset(&q, 0, sizeof(q));
        req_init(&q.hdr, CINEBRIDGE_OP_DEVICE_CONTROL, (uint32_t)sizeof(q), SEQ);
        q.client_handle = c1;
        q.action = CINEBRIDGE_DEVICE_ACT_POWER_ON;
        q.control_flags = 1u;
        CHECK_STATUS(cinebridge_device_control(&g_ops, &q, &r),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.control_flags = 0u;
        q.reserved[2] = 1u;
        CHECK_STATUS(cinebridge_device_control(&g_ops, &q, &r),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.reserved[2] = 0u;
        q.client_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_CLIENT, 1u, 3u);
        CHECK_STATUS(cinebridge_device_control(&g_ops, &q, &r),
                     CINEBRIDGE_ERR_INVALID_HANDLE);
        q.client_handle = c1;
        q.action = CINEBRIDGE_DEVICE_ACT_POWER_ON;
        CHECK_STATUS(cinebridge_device_control(&g_ops, &q, &r), CINEBRIDGE_OK);
        CHECK(r.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
        CHECK(r.hdr.device_generation == 2u);
        CHECK(r.power_domain_mask == 1u && r.clock_mask == 1u);
    }
    /* duplicate POWER_ON idempotent, no generation bump */
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, SEQ, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 2u);
    CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);

    /* IDENTIFY fields */
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_IDENTIFY, 2000u, SEQ, &dr), CINEBRIDGE_OK);
    CHECK(dr.identity.device_type == 10u);
    CHECK(dr.identity.soc_chip_id == 0x8011u);
    CHECK(dr.identity.fw_id == 0x111b4f77u);
    CHECK(dr.identity.fw_size == 97556u);
    CHECK(dr.identity.fw_min_mtx_mem == 0xa020u);
    CHECK(dr.identity.irq_supported_mask == CINEBRIDGE_IRQ_SUPPORTED_MASK);

    /* allocate resources on both clients */
    {
        uint64_t b1 = 0u, b2 = 0u;
        cinebridge_dma_map_resp m1, m2;
        cinebridge_surface_map_resp sm1, sm2;
        cinebridge_dma_alloc_resp ar1, ar2;
        CHECK_STATUS(do_dma_alloc(c1, 65536u, 0u, 0u, SEQ, &ar1), CINEBRIDGE_OK);
        CHECK_STATUS(do_dma_alloc(c2, 65536u, 0u, 0u, SEQ, &ar2), CINEBRIDGE_OK);
        b1 = ar1.buffer_handle;
        b2 = ar2.buffer_handle;
        CHECK(cinebridge_handle_is_valid(b1, CINEBRIDGE_HANDLE_CLASS_DMA));
        CHECK(cinebridge_handle_is_valid(b2, CINEBRIDGE_HANDLE_CLASS_DMA));
        CHECK_STATUS(do_dma_map(c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE, SEQ, &m1), CINEBRIDGE_OK);
        CHECK_STATUS(do_dma_map(c2, b2, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &m2), CINEBRIDGE_OK);
        CHECK_STATUS(do_surface_map(c1, 0x1001u, CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE, SEQ, &sm1), CINEBRIDGE_OK);
        CHECK_STATUS(do_surface_map(c2, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sm2), CINEBRIDGE_OK);

        /* RESET from client 1 sweeps every client's resources, keeps clients */
        CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, SEQ, &dr), CINEBRIDGE_OK);
        CHECK(dr.hdr.device_generation == 3u);
        CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
        CHECK(dr.reset_count == 1u);

        /* old handles are stale */
        CHECK_STATUS(do_dma_unmap(c1, m1.mapping_handle, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        CHECK_STATUS(do_dma_free(c1, b1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        CHECK_STATUS(do_surface_unmap(c1, sm1.mapping_handle, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        CHECK_STATUS(do_dma_unmap(c2, m2.mapping_handle, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        CHECK_STATUS(do_surface_unmap(c2, sm2.mapping_handle, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        /* client handles survive reset */
        CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_IDENTIFY, 0u, SEQ, &dr), CINEBRIDGE_OK);
        CHECK(dr.hdr.device_generation == 3u);
        /* quotas were released by sweep */
        CHECK(g_dev.clients[0].dma_bytes == 0u);
        CHECK(g_dev.clients[1].dma_bytes == 0u);
        CHECK(g_dev.clients[0].surface_map_count == 0u);

        /* POWER_OFF: same invalidation + state DOWN */
        CHECK_STATUS(do_dma_alloc(c1, 4096u, 0u, 0u, SEQ, &a), CINEBRIDGE_OK);
        CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_POWER_OFF, 0u, SEQ, &dr), CINEBRIDGE_OK);
        CHECK(dr.hdr.device_generation == 4u);
        CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_DOWN);
        CHECK_STATUS(do_dma_map(c1, a.buffer_handle, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                     CINEBRIDGE_ERR_NOT_POWERED);
        CHECK_STATUS(do_dma_alloc(c1, 4096u, 0u, 0u, SEQ, NULL), CINEBRIDGE_ERR_NOT_POWERED);
        /* duplicate POWER_OFF idempotent, no generation bump */
        CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_POWER_OFF, 0u, SEQ, &dr), CINEBRIDGE_OK);
        CHECK(dr.hdr.device_generation == 4u);
        /* POWER_ON again: swept buffer handle is now stale (state is READY) */
        CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, SEQ, &dr), CINEBRIDGE_OK);
        CHECK(dr.hdr.device_generation == 5u);
        CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
        CHECK_STATUS(do_dma_map(c1, a.buffer_handle, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                     CINEBRIDGE_ERR_STALE_HANDLE);
    }

    /* fault injection -> FAULTED -> reset recovers */
    {
        cinebridge_mtx_kick_resp kr;
        cinebridge_irq_arm_resp ir;
        CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY,
                                CINEBRIDGE_IRQ_BIT20, 0u, SEQ, &ir), CINEBRIDGE_OK);
        g_dev.fail_next_kick_io = 1;
        CHECK_STATUS(do_kick(c1, ir.irq_handle, 0x55u, CINEBRIDGE_KICK_MTX_DOORBELL,
                             CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION, 0u, SEQ, &kr),
                     CINEBRIDGE_ERR_IO);
        CHECK(kr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_PROGRAM);
        CHECK(g_dev.state == (uint32_t)CINEBRIDGE_DEVICE_FAULTED);
        CHECK_STATUS(do_dma_alloc(c1, 4096u, 0u, 0u, SEQ, NULL), CINEBRIDGE_ERR_FAULTED);
        CHECK_STATUS(do_kick(c1, ir.irq_handle, 0x55u, CINEBRIDGE_KICK_MTX_DOORBELL,
                             0u, 0u, SEQ, NULL), CINEBRIDGE_ERR_FAULTED);
        CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, SEQ, &dr), CINEBRIDGE_OK);
        CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
        CHECK_STATUS(do_dma_alloc(c1, 4096u, 0u, 0u, SEQ, &a), CINEBRIDGE_OK);
        CHECK_STATUS(do_dma_free(c1, a.buffer_handle, SEQ, NULL), CINEBRIDGE_OK);
        /* old irq handle was swept by reset */
        CHECK_STATUS(do_kick(c1, ir.irq_handle, 1u, CINEBRIDGE_KICK_MTX_DOORBELL,
                             0u, 0u, SEQ, NULL), CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    }

    CHECK_STATUS(do_close(c1, SEQ, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_close(c2, SEQ, NULL), CINEBRIDGE_OK);
    (void)dq;
    (void)a;
}

static void test_dma_boundaries_and_ownership(void)
{
    uint64_t c1 = 0u, c2 = 0u;
    cinebridge_device_control_resp dr;
    cinebridge_dma_alloc_resp ar, ar2;
    cinebridge_dma_map_resp mr, mr2;
    cinebridge_dma_unmap_resp ur;
    cinebridge_dma_free_resp fr;
    uint64_t b1;
    printf("[test] DMA alloc/map/unmap/free boundaries, ownership, rollback\n");

    mock_init(&g_dev);
    g_ops.context = &g_dev;
    CHECK_STATUS(do_open(SEQ, &c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_open(SEQ, &c2, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, SEQ, &dr), CINEBRIDGE_OK);

    /* size bounds: 0, max+1, overflow, max allowed */
    CHECK_STATUS(do_dma_alloc(c1, 0u, 0u, 0u, SEQ, &ar),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK(ar.hdr.status == (int32_t)CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK(ar.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
    CHECK(ar.buffer_handle == 0u && ar.alloc_size == 0u);
    CHECK_STATUS(do_dma_alloc(c1, CINEBRIDGE_DMA_MAX_ALLOC_BYTES + 1u, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(do_dma_alloc(c1, UINT64_MAX, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(do_dma_alloc(c1, CINEBRIDGE_DMA_MAX_ALLOC_BYTES, 0u,
                              CINEBRIDGE_DMA_FLAG_ZERO_ON_ALLOC, SEQ, &ar),
                 CINEBRIDGE_OK);
    CHECK(ar.alloc_size == CINEBRIDGE_DMA_MAX_ALLOC_BYTES);
    CHECK(ar.page_size == 16384u);
    CHECK(ar.dma_flags == CINEBRIDGE_DMA_FLAG_ZERO_ON_ALLOC);
    CHECK(ar.user_va != 0u);
    CHECK_STATUS(do_dma_free(c1, ar.buffer_handle, SEQ, NULL), CINEBRIDGE_OK);

    /* boundary at exactly 100 MiB + one page rounds over -> rejected */
    CHECK_STATUS(do_dma_alloc(c1, CINEBRIDGE_DMA_MAX_ALLOC_BYTES - 1u, 0u, 0u, SEQ, &ar),
                 CINEBRIDGE_OK);
    CHECK(ar.alloc_size == CINEBRIDGE_DMA_MAX_ALLOC_BYTES);
    CHECK_STATUS(do_dma_free(c1, ar.buffer_handle, SEQ, NULL), CINEBRIDGE_OK);

    /* alignment rules */
    CHECK_STATUS(do_dma_alloc(c1, 4096u, 1000u, 0u, SEQ, NULL), CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(do_dma_alloc(c1, 4096u, 4096u, 0u, SEQ, NULL), CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(do_dma_alloc(c1, 4096u, CINEBRIDGE_DMA_MAX_ALIGNMENT * 2u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(do_dma_alloc(c1, 4096u, 16384u, 0u, SEQ, &ar), CINEBRIDGE_OK);
    CHECK(ar.alloc_size == 16384u && ar.alignment == 16384u);
    b1 = ar.buffer_handle;
    CHECK_STATUS(do_dma_free(c1, b1, SEQ, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_dma_free(c1, b1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);

    /* flags / reserved / phys contig unsupported */
    CHECK_STATUS(do_dma_alloc(c1, 4096u, 0u, 0x80000000u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    g_dev.unsupported_phys_contiguous = 1;
    CHECK_STATUS(do_dma_alloc(c1, 4096u, 0u, CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS, SEQ, NULL),
                 CINEBRIDGE_ERR_UNSUPPORTED);
    g_dev.unsupported_phys_contiguous = 0;
    {
        cinebridge_dma_alloc_req q;
        cinebridge_dma_alloc_resp r;
        memset(&q, 0, sizeof(q));
        req_init(&q.hdr, CINEBRIDGE_OP_DMA_ALLOC, (uint32_t)sizeof(q), SEQ);
        q.client_handle = c1;
        q.size = 4096u;
        q.reserved[1] = 1u;
        CHECK_STATUS(cinebridge_dma_alloc(&g_ops, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.reserved[1] = 0u;
        q.client_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA, 1u, 0u);
        CHECK_STATUS(cinebridge_dma_alloc(&g_ops, &q, &r), CINEBRIDGE_ERR_INVALID_HANDLE);
    }

    /* alloc failure injection: no state change, quota intact */
    g_dev.fail_next_alloc = 1;
    CHECK_STATUS(do_dma_alloc(c1, 32768u, 0u, 0u, SEQ, &ar), CINEBRIDGE_ERR_NO_MEMORY);
    CHECK(ar.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_ALLOC);
    CHECK(ar.buffer_handle == 0u);
    CHECK(g_dev.clients[0].dma_bytes == 0u && g_dev.clients[0].dma_buffer_count == 0u);

    /* valid buffer for mapping tests */
    CHECK_STATUS(do_dma_alloc(c1, 65536u, 0u, 0u, SEQ, &ar), CINEBRIDGE_OK);
    b1 = ar.buffer_handle;
    CHECK(ar.alloc_size == 65536u);

    /* map boundary checks */
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 0u, 0u, SEQ, &mr),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(mr.hdr.status == (int32_t)CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 0u, 0x4u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_dma_map(c1, b1, 4097u, 4096u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 1000u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(do_dma_map(c1, b1, 65536u, 4096u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 81920u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(do_dma_map(c1, b1, UINT64_MAX - 100u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    /* wrong owner / foreign handles */
    CHECK_STATUS(do_dma_map(c2, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(do_dma_map(c1, cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA_MAP, 1u, 0u),
                            0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);

    /* map failure injection: no state change */
    g_dev.fail_next_map = 1;
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &mr),
                 CINEBRIDGE_ERR_IO);
    CHECK(mr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_MAP);
    CHECK(mr.mapping_handle == 0u && mr.iova == 0u);
    CHECK(g_dev.buffers[cinebridge_handle_slot(b1)].map_slot == -1);

    /* successful map */
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 0u,
                            CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE, SEQ, &mr),
                 CINEBRIDGE_OK);
    CHECK(mr.mapping_handle != 0u);
    CHECK(cinebridge_handle_is_valid(mr.mapping_handle, CINEBRIDGE_HANDLE_CLASS_DMA_MAP));
    CHECK(cinebridge_iova_is_valid(mr.iova, 32u, 16384u));
    CHECK(mr.iova == 0x10000000ULL);
    CHECK(mr.length == 65536u);
    CHECK(mr.segment_count == 1u);
    CHECK(mr.addr_kind == (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA);
    CHECK(mr.phys_addr == 0u);
    CHECK(mr.buffer_handle == b1);

    /* one active map per buffer; free while mapped rejected */
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_MAP_IN_USE);
    CHECK_STATUS(do_dma_free(c1, b1, SEQ, NULL), CINEBRIDGE_ERR_MAP_IN_USE);

    /* foreign unmap/free rejected, resource intact */
    CHECK_STATUS(do_dma_unmap(c2, mr.mapping_handle, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(do_dma_free(c2, b1, SEQ, NULL), CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(do_dma_unmap(c1, mr.mapping_handle, SEQ, &ur), CINEBRIDGE_OK);
    CHECK(ur.mapping_handle == mr.mapping_handle && ur.iova == mr.iova &&
          ur.length == mr.length && ur.buffer_handle == b1);
    CHECK(ur.hdr.status == (int32_t)CINEBRIDGE_OK);
    CHECK_STATUS(do_dma_unmap(c1, mr.mapping_handle, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);

    /* subrange mapping [16K, 32K) length 0 => rest 48K */
    CHECK_STATUS(do_dma_map(c1, b1, 16384u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &mr2),
                 CINEBRIDGE_OK);
    CHECK(mr2.iova == 0x10010000ULL);
    CHECK(mr2.length == 49152u);
    CHECK_STATUS(do_dma_unmap(c1, mr2.mapping_handle, SEQ, NULL), CINEBRIDGE_OK);

    /* free after unmap; double free stale; map freed buffer stale */
    CHECK_STATUS(do_dma_free(c1, b1, SEQ, &fr), CINEBRIDGE_OK);
    CHECK(fr.buffer_handle == b1 && fr.released_bytes == 65536u);
    CHECK_STATUS(do_dma_free(c1, b1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, NULL),
                 CINEBRIDGE_ERR_STALE_HANDLE);

    /* addr_kind DART configuration propagates */
    g_dev.addr_kind = (uint32_t)CINEBRIDGE_ADDR_DART_IOVA;
    g_dev.capability_flags = CINEBRIDGE_CAP_DMA_BUFFERS | CINEBRIDGE_CAP_DART_TRANSLATION;
    CHECK_STATUS(do_dma_alloc(c1, 8192u, 0u, 0u, SEQ, &ar2), CINEBRIDGE_OK);
    CHECK_STATUS(do_dma_map(c1, ar2.buffer_handle, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &mr),
                 CINEBRIDGE_OK);
    CHECK(mr.addr_kind == (uint32_t)CINEBRIDGE_ADDR_DART_IOVA);
    CHECK_STATUS(do_dma_unmap(c1, mr.mapping_handle, SEQ, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_dma_free(c1, ar2.buffer_handle, SEQ, NULL), CINEBRIDGE_OK);

    /* quota: per client total cap 256 MiB with 100 MiB blocks */
    {
        uint64_t handles[4];
        int i;
        int ok = 0;
        for (i = 0; i < 4; i++) {
            cinebridge_dma_alloc_resp qr;
            cinebridge_status qs = do_dma_alloc(c1, CINEBRIDGE_DMA_MAX_ALLOC_BYTES, 0u, 0u, SEQ, &qr);
            if (qs == CINEBRIDGE_OK) {
                handles[ok++] = qr.buffer_handle;
            } else {
                CHECK_STATUS(qs, CINEBRIDGE_ERR_QUOTA_EXCEEDED);
                break;
            }
        }
        CHECK(ok == 2);
        for (i = 0; i < ok; i++) {
            CHECK_STATUS(do_dma_free(c1, handles[i], SEQ, NULL), CINEBRIDGE_OK);
        }
    }

    CHECK_STATUS(do_close(c1, SEQ, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_close(c2, SEQ, NULL), CINEBRIDGE_OK);
}

static void test_surface_mapping(void)
{
    uint64_t c1 = 0u, c2 = 0u;
    cinebridge_device_control_resp dr;
    cinebridge_surface_map_resp sr, sr2;
    cinebridge_surface_unmap_resp ur;
    uint64_t m1 = 0u;
    printf("[test] IOSurface map/unmap boundaries, ownership, rollback\n");

    mock_init(&g_dev);
    g_ops.context = &g_dev;
    CHECK_STATUS(do_open(SEQ, &c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_open(SEQ, &c2, NULL), CINEBRIDGE_OK);

    /* before power */
    CHECK_STATUS(do_surface_map(c1, 0x1001u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr),
                 CINEBRIDGE_ERR_NOT_POWERED);
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, SEQ, &dr), CINEBRIDGE_OK);

    /* argument validation */
    CHECK_STATUS(do_surface_map(c1, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(sr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
    CHECK_STATUS(do_surface_map(c1, 0x1001u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_surface_map(c1, 0x1001u, 0x8u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_surface_map(c1, 0xdeadbeefu, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr),
                 CINEBRIDGE_ERR_SURFACE_NOT_FOUND);
    CHECK(sr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_LOOKUP);
    /* surface 0x1003 belongs to task 2 (client c2) */
    CHECK_STATUS(do_surface_map(c1, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr),
                 CINEBRIDGE_ERR_SURFACE_NOT_OWNED);
    CHECK(sr.hdr.status == (int32_t)CINEBRIDGE_ERR_SURFACE_NOT_OWNED);
    /* stale/foreign client handle */
    CHECK_STATUS(do_surface_map(cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_CLIENT, 1u, 3u),
                                0x1001u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr),
                 CINEBRIDGE_ERR_INVALID_HANDLE);

    /* two-plane map success */
    CHECK_STATUS(do_surface_map(c1, 0x1001u,
                                CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE, SEQ, &sr),
                 CINEBRIDGE_OK);
    CHECK(cinebridge_handle_is_valid(sr.mapping_handle, CINEBRIDGE_HANDLE_CLASS_SURF_MAP));
    CHECK(sr.surface_id == 0x1001u);
    CHECK(sr.plane_count == 2u);
    CHECK(sr.total_bytes == 3110400u);
    CHECK(sr.addr_kind == (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA);
    CHECK(sr.map_flags == (CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE));
    CHECK(sr.planes[0].plane_index == 0u);
    CHECK(sr.planes[1].plane_index == 1u);
    CHECK(sr.planes[0].iova == 0x10000000ULL);
    /* 2073600 rounded up to 16384 = 2080768 = 0x1FC000 */
    CHECK(sr.planes[1].iova == 0x10000000ULL + 0x1FC000ULL);
    CHECK(sr.planes[0].size == 2073600u && sr.planes[0].stride == 1920u);
    CHECK(sr.planes[0].width == 1920u && sr.planes[0].height == 1080u);
    CHECK(sr.planes[1].size == 1036800u && sr.planes[1].offset == 2073600u);
    CHECK(sr.planes[0].offset + sr.planes[0].size <= sr.total_bytes);
    CHECK(sr.planes[1].offset + sr.planes[1].size <= sr.total_bytes);
    CHECK(cinebridge_iova_is_valid(sr.planes[0].iova, 32u, 16384u));
    CHECK(cinebridge_iova_is_valid(sr.planes[1].iova, 32u, 16384u));
    m1 = sr.mapping_handle;

    /* second client maps its own surface */
    CHECK_STATUS(do_surface_map(c2, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr2),
                 CINEBRIDGE_OK);
    CHECK(sr2.plane_count == 1u && sr2.total_bytes == 32768u);

    /* cross-client unmap rejected */
    CHECK_STATUS(do_surface_unmap(c2, m1, SEQ, NULL), CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(do_surface_unmap(c1, sr2.mapping_handle, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);

    /* rollback: surface 0x1005 plane #1 fails; no slot/pin/iova leak, resp zeroed */
    {
        uint64_t iova_before = g_dev.next_iova;
        uint32_t maps_before = g_dev.clients[0].surface_map_count;
        uint32_t active_before = 0u;
        uint32_t active_after = 0u;
        uint32_t i;
        for (i = 0u; i < MOCK_MAX_SURF_MAPS; i++) {
            if (g_dev.surf_maps[i].active) active_before++;
        }
        CHECK_STATUS(do_surface_map(c1, 0x1005u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr),
                     CINEBRIDGE_ERR_IO);
        CHECK(sr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_MAP);
        CHECK(sr.mapping_handle == 0u);
        CHECK(sr.plane_count == 0u && sr.total_bytes == 0u);
        CHECK(sr.planes[0].iova == 0u && sr.planes[1].iova == 0u);
        CHECK(g_dev.next_iova == iova_before);
        CHECK(g_dev.clients[0].surface_map_count == maps_before);
        for (i = 0u; i < MOCK_MAX_SURF_MAPS; i++) {
            if (g_dev.surf_maps[i].active) active_after++;
        }
        CHECK(active_after == active_before);
        /* next map succeeds and reuses the rolled-back IOVA range */
        CHECK_STATUS(do_surface_map(c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr),
                     CINEBRIDGE_OK);
        CHECK(sr.planes[0].iova == iova_before);
        CHECK_STATUS(do_surface_unmap(c1, sr.mapping_handle, SEQ, NULL), CINEBRIDGE_OK);
    }

    /* unmap success / double unmap */
    CHECK_STATUS(do_surface_unmap(c1, m1, SEQ, &ur), CINEBRIDGE_OK);
    CHECK(ur.mapping_handle == m1 && ur.surface_id == 0x1001u &&
          ur.total_bytes == 3110400u);
    CHECK_STATUS(do_surface_unmap(c1, m1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(do_surface_unmap(c2, sr2.mapping_handle, SEQ, NULL), CINEBRIDGE_OK);

    /* reset invalidates surface map handles */
    CHECK_STATUS(do_surface_map(c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr), CINEBRIDGE_OK);
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, SEQ, &dr), CINEBRIDGE_OK);
    CHECK_STATUS(do_surface_unmap(c1, sr.mapping_handle, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);

    CHECK_STATUS(do_close(c1, SEQ, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_close(c2, SEQ, NULL), CINEBRIDGE_OK);
}

static void test_irq_kick_events(void)
{
    uint64_t c1 = 0u, c2 = 0u;
    cinebridge_device_control_resp dr;
    cinebridge_irq_arm_resp ir;
    cinebridge_irq_disarm_resp ird;
    cinebridge_mtx_kick_resp kr, kr2;
    cinebridge_event_dequeue_resp er;
    uint64_t irq1;
    int i;
    printf("[test] IRQ arm/disarm, MTX kick whitelist, events/overflow\n");

    mock_init(&g_dev);
    g_ops.context = &g_dev;
    CHECK_STATUS(do_open(SEQ, &c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_open(SEQ, &c2, NULL), CINEBRIDGE_OK);

    /* arm before power -> NOT_POWERED */
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            0u, SEQ, &ir), CINEBRIDGE_ERR_NOT_POWERED);
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, SEQ, &dr), CINEBRIDGE_OK);

    /* arm argument validation */
    CHECK_STATUS(do_irq_arm(c1, 2u, CINEBRIDGE_IRQ_BIT20, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, 0x00200000u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            24u, SEQ, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            8192u, SEQ, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);

    /* arm success, default depth */
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            0u, SEQ, &ir), CINEBRIDGE_OK);
    CHECK(cinebridge_handle_is_valid(ir.irq_handle, CINEBRIDGE_HANDLE_CLASS_IRQ));
    CHECK(ir.mode == CINEBRIDGE_IRQ_MODE_QUEUE_ONLY);
    CHECK(ir.armed_mask == CINEBRIDGE_IRQ_BIT20);
    CHECK(ir.queue_depth == CINEBRIDGE_IRQ_QUEUE_DEFAULT);
    irq1 = ir.irq_handle;

    /* second arm on same client rejected */
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            64u, SEQ, NULL), CINEBRIDGE_ERR_BAD_STATE);

    /* dequeue before any event: OK count 0 */
    CHECK_STATUS(do_dequeue(c1, irq1, 4u, SEQ, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 0u && er.pending_events == 0u && er.dropped_total == 0u);

    /* bad dequeue args */
    CHECK_STATUS(do_dequeue(c1, irq1, 0u, SEQ, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_dequeue(c1, irq1, 9u, SEQ, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_dequeue(c2, irq1, 1u, SEQ, NULL), CINEBRIDGE_ERR_IRQ_NOT_ARMED);

    /* kick validation */
    CHECK_STATUS(do_kick(c2, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(do_kick(c1, 0u, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(do_kick(c1, irq1, 1u, 0x440u, 0u, 0u, SEQ, &kr),
                 CINEBRIDGE_ERR_KICK_NOT_ALLOWED);
    CHECK(kr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
    CHECK_STATUS(do_kick(c1, irq1, 1u, CINEBRIDGE_KICK_NONE, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_KICK_NOT_ALLOWED);
    CHECK_STATUS(do_kick(c1, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0x2u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(do_kick(c1, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 99u, SEQ, NULL),
                 CINEBRIDGE_ERR_SEQ_MISMATCH);
    CHECK(g_dev.mmio_writes == 0u);

    /* successful doorbell kick */
    CHECK_STATUS(do_kick(c1, irq1, 0x1111ULL, CINEBRIDGE_KICK_MTX_DOORBELL,
                         CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION, 1u, SEQ, &kr),
                 CINEBRIDGE_OK);
    CHECK(kr.kick_seq == 1u && kr.job_token == 0x1111ULL);
    CHECK(kr.mmio_offset == 0x88u && kr.mmio_value == 1u);
    CHECK(kr.outstanding_kicks == 1u);
    CHECK(g_dev.mmio_writes == 1u);

    /* FW start kick */
    CHECK_STATUS(do_kick(c1, irq1, 0x2222ULL, CINEBRIDGE_KICK_FW_START, 0u, 2u, SEQ, &kr2),
                 CINEBRIDGE_OK);
    CHECK(kr2.kick_seq == 2u && kr2.job_token == 0x2222ULL);
    CHECK(kr2.mmio_offset == 0x200u && kr2.mmio_value == 1u);
    CHECK(kr2.outstanding_kicks == 2u);

    /* emit firmware completion for second kick (0xC0), then raw IRQ status */
    {
        mock_irq *miq = &g_dev.irqs[cinebridge_handle_slot(irq1)];
        mock_emit_event(&g_dev, miq, (uint32_t)CINEBRIDGE_EVENT_FW_COMPLETION,
                        0x00100000u, 0x00100000u, 0xC0u, 0x00000001u,
                        CINEBRIDGE_FW_RESULT_COMPLETION, 0x00000000u, 1);
        mock_emit_event(&g_dev, miq, (uint32_t)CINEBRIDGE_EVENT_IRQ_STATUS,
                        0x00100000u, 0x00100000u, 0u, 0u, 0u, 0u, 0);
    }
    CHECK_STATUS(do_dequeue(c1, irq1, 4u, SEQ, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 2u);
    CHECK(er.pending_events == 0u);
    CHECK(er.events[0].event_seq == 1u);
    CHECK(er.events[0].kind == (uint32_t)CINEBRIDGE_EVENT_FW_COMPLETION);
    CHECK(er.events[0].fw_msg_id == 0xC0u);
    CHECK(er.events[0].result_code == CINEBRIDGE_FW_RESULT_COMPLETION);
    CHECK(er.events[0].irq_status == 0x00100000u);
    CHECK(er.events[0].irq_clear == 0x00100000u);
    CHECK(er.events[0].kick_seq == 2u && er.events[0].job_token == 0x2222ULL);
    CHECK(er.events[1].event_seq == 2u);
    CHECK(er.events[1].kind == (uint32_t)CINEBRIDGE_EVENT_IRQ_STATUS);
    CHECK(er.events[1].kick_seq == 0u && er.events[1].job_token == 0u);
    CHECK(er.events[1].timestamp_ns > er.events[0].timestamp_ns);

    /* error / panic / unknown classification via mock injection */
    {
        mock_irq *miq = &g_dev.irqs[cinebridge_handle_slot(irq1)];
        CHECK_STATUS(do_kick(c1, irq1, 0x3333ULL, CINEBRIDGE_KICK_MTX_DOORBELL,
                             0u, 3u, SEQ, NULL), CINEBRIDGE_OK);
        mock_emit_event(&g_dev, miq, (uint32_t)CINEBRIDGE_EVENT_FW_ERROR,
                        0x00100000u, 0x00100000u, 0xD1u, 0u, 0x100u, 0u, 1);
        mock_emit_event(&g_dev, miq, (uint32_t)CINEBRIDGE_EVENT_FW_UNKNOWN,
                        0x00100000u, 0x00100000u, 0xE0u, 0u,
                        CINEBRIDGE_FW_RESULT_UNKNOWN, 0u, 0);
        mock_emit_event(&g_dev, miq, (uint32_t)CINEBRIDGE_EVENT_FW_PANIC,
                        0x00100000u, 0x00100000u, 0xC7u, 0u,
                        CINEBRIDGE_FW_RESULT_PANIC, 0u, 1);
        CHECK_STATUS(do_dequeue(c1, irq1, 8u, SEQ, &er), CINEBRIDGE_OK);
        CHECK(er.event_count == 3u);
        CHECK(er.events[0].kind == (uint32_t)CINEBRIDGE_EVENT_FW_ERROR);
        CHECK(er.events[0].fw_msg_id == 0xD1u);
        CHECK(er.events[0].result_code == 0x100u);
        CHECK(er.events[0].kick_seq == 3u && er.events[0].job_token == 0x3333ULL);
        CHECK(er.events[1].kind == (uint32_t)CINEBRIDGE_EVENT_FW_UNKNOWN);
        CHECK(er.events[1].fw_msg_id == 0xE0u);
        CHECK(er.events[1].result_code == CINEBRIDGE_FW_RESULT_UNKNOWN);
        CHECK(er.events[2].kind == (uint32_t)CINEBRIDGE_EVENT_FW_PANIC);
        CHECK(er.events[2].result_code == CINEBRIDGE_FW_RESULT_PANIC);
    }

    /* overflow behaviour with queue depth 16 */
    CHECK_STATUS(do_irq_disarm(c1, irq1, SEQ, &ird), CINEBRIDGE_OK);
    CHECK(cinebridge_handle_is_valid(irq1, CINEBRIDGE_HANDLE_CLASS_IRQ));
    CHECK(ird.dropped_events == 0u);
    CHECK_STATUS(do_kick(c1, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(do_dequeue(c1, irq1, 1u, SEQ, NULL), CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            16u, SEQ, &ir), CINEBRIDGE_OK);
    irq1 = ir.irq_handle;
    CHECK(ir.queue_depth == 16u);
    {
        mock_irq *miq = &g_dev.irqs[cinebridge_handle_slot(irq1)];
        for (i = 0; i < 17; i++) {
            mock_emit_event(&g_dev, miq, (uint32_t)CINEBRIDGE_EVENT_IRQ_STATUS,
                            0x00100000u, 0x00100000u, 0u, 0u, 0u, 0u, 0);
        }
    }
    /* sticky overflow blocks kicks until marker delivered */
    CHECK_STATUS(do_kick(c1, irq1, 7u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, SEQ, &kr),
                 CINEBRIDGE_ERR_QUEUE_OVERFLOW);
    CHECK(kr.hdr.status == (int32_t)CINEBRIDGE_ERR_QUEUE_OVERFLOW);
    CHECK(g_dev.mmio_writes == 3u);
    /* drain 8 + 8 + marker + 1 */
    CHECK_STATUS(do_dequeue(c1, irq1, 8u, SEQ, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 8u && er.pending_events == 8u);
    CHECK(er.overflow_flag == 1u && er.dropped_total == 1u);
    CHECK(er.events[0].event_seq == 1u); /* new IRQ instance restarts event seq */
    CHECK_STATUS(do_dequeue(c1, irq1, 8u, SEQ, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 8u && er.pending_events == 0u);
    CHECK(er.overflow_flag == 1u);
    CHECK_STATUS(do_dequeue(c1, irq1, 8u, SEQ, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 1u);
    CHECK(er.events[0].kind == (uint32_t)CINEBRIDGE_EVENT_QUEUE_OVERFLOW);
    CHECK(er.overflow_flag == 0u && er.dropped_total == 1u);
    CHECK_STATUS(do_kick(c1, irq1, 8u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, SEQ, &kr),
                 CINEBRIDGE_OK);
    CHECK(kr.kick_seq == 1u); /* new IRQ instance restarts kick seq at 1 */
    CHECK_STATUS(do_dequeue(c1, irq1, 1u, SEQ, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 0u);

    /* disarm drops queued events and invalidates handle */
    {
        mock_irq *miq = &g_dev.irqs[cinebridge_handle_slot(irq1)];
        mock_emit_event(&g_dev, miq, (uint32_t)CINEBRIDGE_EVENT_IRQ_STATUS,
                        0x00100000u, 0x00100000u, 0u, 0u, 0u, 0u, 0);
    }
    CHECK_STATUS(do_irq_disarm(c1, irq1, SEQ, &ird), CINEBRIDGE_OK);
    CHECK(ird.dropped_events == 1u);
    CHECK_STATUS(do_irq_disarm(c1, irq1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(do_kick(c1, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_IRQ_NOT_ARMED);

    /* queue-full on outstanding kicks: depth 16, no completions */
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_AND_NOTIFY, CINEBRIDGE_IRQ_BIT20,
                            16u, SEQ, &ir), CINEBRIDGE_OK);
    irq1 = ir.irq_handle;
    CHECK(ir.mode == CINEBRIDGE_IRQ_MODE_QUEUE_AND_NOTIFY);
    for (i = 0; i < 16; i++) {
        CHECK_STATUS(do_kick(c1, irq1, (uint64_t)(0x100 + i), CINEBRIDGE_KICK_MTX_DOORBELL,
                             0u, 0u, SEQ, &kr), CINEBRIDGE_OK);
        CHECK(kr.kick_seq == (uint64_t)(i + 1));
    }
    CHECK_STATUS(do_kick(c1, irq1, 0x999u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, SEQ, NULL),
                 CINEBRIDGE_ERR_QUEUE_FULL);
    CHECK_STATUS(do_irq_disarm(c1, irq1, SEQ, NULL), CINEBRIDGE_OK);

    CHECK_STATUS(do_close(c1, SEQ, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_close(c2, SEQ, NULL), CINEBRIDGE_OK);
}

static void test_close_teardown(void)
{
    uint64_t c1 = 0u, c2 = 0u;
    cinebridge_device_control_resp dr;
    cinebridge_dma_alloc_resp ar;
    cinebridge_dma_map_resp mr;
    cinebridge_surface_map_resp sr;
    cinebridge_irq_arm_resp ir;
    cinebridge_close_resp cr;
    cinebridge_mtx_kick_resp kr;
    uint64_t b1, m1, sm1, irq1;
    printf("[test] close teardown and isolation between clients\n");

    mock_init(&g_dev);
    g_ops.context = &g_dev;
    CHECK_STATUS(do_open(SEQ, &c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_open(SEQ, &c2, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(do_device(c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, SEQ, &dr), CINEBRIDGE_OK);

    CHECK_STATUS(do_dma_alloc(c1, 32768u, 0u, 0u, SEQ, &ar), CINEBRIDGE_OK);
    b1 = ar.buffer_handle;
    CHECK_STATUS(do_dma_map(c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &mr), CINEBRIDGE_OK);
    m1 = mr.mapping_handle;
    CHECK_STATUS(do_surface_map(c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr), CINEBRIDGE_OK);
    sm1 = sr.mapping_handle;
    CHECK_STATUS(do_irq_arm(c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            64u, SEQ, &ir), CINEBRIDGE_OK);
    irq1 = ir.irq_handle;
    CHECK_STATUS(do_kick(c1, irq1, 0xabcdefULL, CINEBRIDGE_KICK_MTX_DOORBELL,
                         CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION, 0u, SEQ, &kr), CINEBRIDGE_OK);
    {
        mock_irq *miq = &g_dev.irqs[cinebridge_handle_slot(irq1)];
        mock_emit_event(&g_dev, miq, (uint32_t)CINEBRIDGE_EVENT_FW_COMPLETION,
                        0x00100000u, 0x00100000u, 0xC0u, 0u, 0x100u, 0u, 1);
    }

    /* client 2 allocates its own buffer/surface */
    {
        cinebridge_dma_alloc_resp ar2;
        cinebridge_surface_map_resp sr2;
        CHECK_STATUS(do_dma_alloc(c2, 16384u, 0u, 0u, SEQ, &ar2), CINEBRIDGE_OK);
        CHECK_STATUS(do_surface_map(c2, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &sr2),
                     CINEBRIDGE_OK);
        /* close client 1 tears down only its resources */
        CHECK_STATUS(do_close(c1, SEQ, &cr), CINEBRIDGE_OK);
        CHECK(cr.dma_buffers_freed == 1u);
        CHECK(cr.surface_maps_unmapped == 1u);
        CHECK(cr.irqs_disarmed == 1u);
        CHECK(cr.events_discarded == 1u);
        CHECK(cr.hdr.status == (int32_t)CINEBRIDGE_OK);
        /* all c1 handles stale */
        CHECK_STATUS(do_dma_unmap(c1, m1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        CHECK_STATUS(do_surface_unmap(c1, sm1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        CHECK_STATUS(do_dequeue(c1, irq1, 1u, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        CHECK_STATUS(do_close(c1, SEQ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
        /* c2 resources still valid */
        CHECK_STATUS(do_dma_map(c2, ar2.buffer_handle, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, SEQ, &mr),
                     CINEBRIDGE_OK);
        CHECK_STATUS(do_dma_unmap(c2, mr.mapping_handle, SEQ, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(do_dma_free(c2, ar2.buffer_handle, SEQ, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(do_surface_unmap(c2, sr2.mapping_handle, SEQ, NULL), CINEBRIDGE_OK);
        /* device state unchanged */
        CHECK_STATUS(do_device(c2, CINEBRIDGE_DEVICE_ACT_IDENTIFY, 0u, SEQ, &dr), CINEBRIDGE_OK);
        CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
        CHECK_STATUS(do_close(c2, SEQ, NULL), CINEBRIDGE_OK);
    }
}

int main(void)
{
    memset(&g_ops, 0, sizeof(g_ops));
    g_ops.struct_size = (uint32_t)sizeof(g_ops);
    g_ops.abi_version = CINEBRIDGE_ABI_VERSION;
    g_ops.context = &g_dev;
    g_ops.call = mock_call;

    mock_init(&g_dev);

    test_pure_helpers();
    test_open_and_header_validation();
    mock_init(&g_dev);
    test_device_lifecycle();
    test_dma_boundaries_and_ownership();
    test_surface_mapping();
    test_irq_kick_events();
    test_close_teardown();

    printf("cinebridge contract host selftest: %d checks, %d failures -> %s\n",
           g_checks, g_fails, (g_fails == 0) ? "PASS" : "FAIL");
    return (g_fails == 0) ? 0 : 1;
}
