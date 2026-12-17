/* SPDX-License-Identifier: MIT */
/*
 * test_bridge.c -- host-only tests for the cinebridge host simulation.
 *
 * !!! HOST-ONLY SIMULATION -- NOT XNU, NOT IOKit, NOT A DRIVER, NOT HARDWARE !!!
 * Exercises src/bridge/cinebridge_host.c + host_shim.c through the public
 * contract wrappers and direct ops->call validation.  No device access, no
 * network, no audio, no kernel build.  Single-threaded by design: concurrency
 * is explicitly out of scope for this host prototype (see docs/10).
 */

#include "cinebridge/cinebridge_host.h"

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

static uint32_t g_seq = 100u;
#define SEQ (g_seq++)

/* ------------------------------------------------------------------------- */
/* Request builders / op shortcuts                                           */
/* ------------------------------------------------------------------------- */

static void req_init(cinebridge_req_hdr *h, uint32_t opcode, uint32_t size, uint32_t seq)
{
    memset(h, 0, sizeof(*h));
    h->struct_size = size;
    h->abi_major = (uint16_t)CINEBRIDGE_ABI_VERSION_MAJOR;
    h->abi_minor = (uint16_t)CINEBRIDGE_ABI_VERSION_MINOR;
    h->opcode = opcode;
    h->seq = seq;
}

static cinebridge_status op_open(const cinebridge_ops *ops, uint64_t *client_out,
                                 cinebridge_open_resp *resp_out)
{
    cinebridge_open_req q;
    cinebridge_open_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_CLIENT_OPEN, (uint32_t)sizeof(q), SEQ);
    st = cinebridge_client_open(ops, &q, &r);
    if (client_out != NULL) {
        *client_out = r.client_handle;
    }
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_close(const cinebridge_ops *ops, uint64_t client,
                                  cinebridge_close_resp *resp_out)
{
    cinebridge_close_req q;
    cinebridge_close_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_CLIENT_CLOSE, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    st = cinebridge_client_close(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_device(const cinebridge_ops *ops, uint64_t client,
                                   uint32_t action, uint32_t timeout_ms,
                                   cinebridge_device_control_resp *resp_out)
{
    cinebridge_device_control_req q;
    cinebridge_device_control_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DEVICE_CONTROL, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.action = action;
    q.timeout_ms = timeout_ms;
    st = cinebridge_device_control(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_dma_alloc(const cinebridge_ops *ops, uint64_t client,
                                      uint64_t size, uint64_t alignment, uint32_t flags,
                                      cinebridge_dma_alloc_resp *resp_out)
{
    cinebridge_dma_alloc_req q;
    cinebridge_dma_alloc_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DMA_ALLOC, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.size = size;
    q.alignment = alignment;
    q.dma_flags = flags;
    st = cinebridge_dma_alloc(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_dma_map(const cinebridge_ops *ops, uint64_t client,
                                    uint64_t buffer, uint64_t offset, uint64_t length,
                                    uint32_t flags, cinebridge_dma_map_resp *resp_out)
{
    cinebridge_dma_map_req q;
    cinebridge_dma_map_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DMA_MAP, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.buffer_handle = buffer;
    q.offset = offset;
    q.length = length;
    q.map_flags = flags;
    st = cinebridge_dma_map(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_dma_unmap(const cinebridge_ops *ops, uint64_t client,
                                      uint64_t map, cinebridge_dma_unmap_resp *resp_out)
{
    cinebridge_dma_unmap_req q;
    cinebridge_dma_unmap_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DMA_UNMAP, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.mapping_handle = map;
    st = cinebridge_dma_unmap(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_dma_free(const cinebridge_ops *ops, uint64_t client,
                                     uint64_t buffer, cinebridge_dma_free_resp *resp_out)
{
    cinebridge_dma_free_req q;
    cinebridge_dma_free_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_DMA_FREE, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.buffer_handle = buffer;
    st = cinebridge_dma_free(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_surface_map(const cinebridge_ops *ops, uint64_t client,
                                        uint32_t surface_id, uint32_t flags,
                                        cinebridge_surface_map_resp *resp_out)
{
    cinebridge_surface_map_req q;
    cinebridge_surface_map_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_SURFACE_MAP, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.surface_id = surface_id;
    q.map_flags = flags;
    st = cinebridge_surface_map(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_surface_unmap(const cinebridge_ops *ops, uint64_t client,
                                          uint64_t map, cinebridge_surface_unmap_resp *resp_out)
{
    cinebridge_surface_unmap_req q;
    cinebridge_surface_unmap_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_SURFACE_UNMAP, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.mapping_handle = map;
    st = cinebridge_surface_unmap(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_irq_arm(const cinebridge_ops *ops, uint64_t client,
                                    uint32_t mode, uint32_t mask, uint32_t depth,
                                    cinebridge_irq_arm_resp *resp_out)
{
    cinebridge_irq_arm_req q;
    cinebridge_irq_arm_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_IRQ_ARM, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.mode = mode;
    q.irq_mask = mask;
    q.queue_depth = depth;
    st = cinebridge_irq_arm(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_irq_disarm(const cinebridge_ops *ops, uint64_t client,
                                       uint64_t irq, cinebridge_irq_disarm_resp *resp_out)
{
    cinebridge_irq_disarm_req q;
    cinebridge_irq_disarm_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_IRQ_DISARM, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.irq_handle = irq;
    st = cinebridge_irq_disarm(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_kick(const cinebridge_ops *ops, uint64_t client,
                                 uint64_t irq, uint64_t job_token, uint32_t kind,
                                 uint32_t flags, uint32_t expected_seq,
                                 cinebridge_mtx_kick_resp *resp_out)
{
    cinebridge_mtx_kick_req q;
    cinebridge_mtx_kick_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_MTX_KICK, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.irq_handle = irq;
    q.job_token = job_token;
    q.kick_kind = kind;
    q.kick_flags = flags;
    q.expected_kick_seq = expected_seq;
    st = cinebridge_mtx_kick(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

static cinebridge_status op_dequeue(const cinebridge_ops *ops, uint64_t client,
                                    uint64_t irq, uint32_t max_events,
                                    cinebridge_event_dequeue_resp *resp_out)
{
    cinebridge_event_dequeue_req q;
    cinebridge_event_dequeue_resp r;
    cinebridge_status st;
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_EVENT_DEQUEUE, (uint32_t)sizeof(q), SEQ);
    q.client_handle = client;
    q.irq_handle = irq;
    q.max_events = max_events;
    st = cinebridge_event_dequeue(ops, &q, &r);
    if (resp_out != NULL) {
        *resp_out = r;
    }
    return st;
}

/* ------------------------------------------------------------------------- */
/* Surface helpers                                                           */
/* ------------------------------------------------------------------------- */

static void surf_desc_init(cb_shim_surface_desc *d, uint32_t id, uint32_t owner,
                           uint32_t plane_count, uint64_t total_bytes,
                           uint32_t fail_plane_index)
{
    memset(d, 0, sizeof(*d));
    d->surface_id = id;
    d->owner_task = owner;
    d->plane_count = plane_count;
    d->fail_plane_index = fail_plane_index;
    d->total_bytes = total_bytes;
}

static void surf_set_plane(cb_shim_surface_desc *d, uint32_t idx, uint64_t size,
                           uint64_t offset, uint32_t stride, uint32_t w, uint32_t h)
{
    d->planes[idx].size = size;
    d->planes[idx].offset = offset;
    d->planes[idx].stride = stride;
    d->planes[idx].width = w;
    d->planes[idx].height = h;
}

static cinebridge_status surface_add(cinebridge_host_t *h, uint32_t id, uint32_t owner,
                                     uint32_t plane_count, uint64_t total,
                                     uint32_t fail_idx)
{
    cb_shim_surface_desc d;
    surf_desc_init(&d, id, owner, plane_count, total, fail_idx);
    return cinebridge_host_sim_register_surface(h, &d);
}

/* Standard surface set for a pair of tasks. */
static void register_standard_surfaces(cinebridge_host_t *h, uint32_t task1, uint32_t task2)
{
    cb_shim_surface_desc d;
    surf_desc_init(&d, 0x1001u, task1, 2u, 3110400ULL, 0xFFFFFFFFu);
    surf_set_plane(&d, 0u, 2073600ULL, 0ULL, 1920u, 1920u, 1080u);
    surf_set_plane(&d, 1u, 1036800ULL, 2073600ULL, 1920u, 960u, 540u);
    CHECK_STATUS(cinebridge_host_sim_register_surface(h, &d), CINEBRIDGE_OK);

    surf_desc_init(&d, 0x1002u, task1, 1u, 65536ULL, 0xFFFFFFFFu);
    surf_set_plane(&d, 0u, 65536ULL, 0ULL, 512u, 128u, 128u);
    CHECK_STATUS(cinebridge_host_sim_register_surface(h, &d), CINEBRIDGE_OK);

    surf_desc_init(&d, 0x1003u, task2, 1u, 32768ULL, 0xFFFFFFFFu);
    surf_set_plane(&d, 0u, 32768ULL, 0ULL, 256u, 128u, 128u);
    CHECK_STATUS(cinebridge_host_sim_register_surface(h, &d), CINEBRIDGE_OK);

    surf_desc_init(&d, 0x1005u, task1, 2u, 131072ULL, 1u); /* plane #1 map fails */
    surf_set_plane(&d, 0u, 65536ULL, 0ULL, 256u, 128u, 128u);
    surf_set_plane(&d, 1u, 65536ULL, 65536ULL, 256u, 128u, 128u);
    CHECK_STATUS(cinebridge_host_sim_register_surface(h, &d), CINEBRIDGE_OK);
}

static void setup_powered(cinebridge_host_t **h_out, const cinebridge_ops **ops_out,
                          uint64_t *c1_out, uint64_t *c2_out, uint32_t *task1_out,
                          uint32_t *task2_out)
{
    cinebridge_host_config cfg;
    cinebridge_host_t *h = NULL;
    const cinebridge_ops *ops;
    uint64_t c1 = 0u, c2 = 0u;
    uint32_t t1 = 0u, t2 = 0u;
    cinebridge_device_control_resp dr;
    CHECK_STATUS(cinebridge_host_default_config(&cfg), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_create(&cfg, &h), CINEBRIDGE_OK);
    CHECK(h != NULL);
    ops = cinebridge_host_ops(h);
    CHECK(ops != NULL);
    CHECK_STATUS(op_open(ops, &c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_open(ops, &c2, NULL), CINEBRIDGE_OK);
    CHECK(c1 != 0u && c2 != 0u && c1 != c2);
    CHECK_STATUS(cinebridge_host_sim_client_task_id(h, c1, &t1), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_client_task_id(h, c2, &t2), CINEBRIDGE_OK);
    CHECK(t1 != 0u && t2 != 0u && t1 != t2);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
    register_standard_surfaces(h, t1, t2);
    *h_out = h;
    *ops_out = ops;
    if (c1_out != NULL) *c1_out = c1;
    if (c2_out != NULL) *c2_out = c2;
    if (task1_out != NULL) *task1_out = t1;
    if (task2_out != NULL) *task2_out = t2;
}

static void teardown_host(cinebridge_host_t *h)
{
    cinebridge_host_destroy_report rep;
    CHECK_STATUS(cinebridge_host_destroy(h, &rep), CINEBRIDGE_OK);
    CHECK(rep.leaks_detected == 0u);
    CHECK(rep.shim_dma_blocks_remaining == 0u);
    CHECK(rep.shim_iova_ranges_remaining == 0u);
    CHECK(rep.shim_surface_pins_remaining == 0u);
}

static uint32_t host_pins(cinebridge_host_t *h)
{
    cinebridge_host_leak_report r;
    if (cinebridge_host_query_leaks(h, &r) != CINEBRIDGE_OK) {
        return 0xFFFFFFFFu;
    }
    return r.shim_surface_pins;
}

static uint32_t host_iovas(cinebridge_host_t *h)
{
    cinebridge_host_leak_report r;
    if (cinebridge_host_query_leaks(h, &r) != CINEBRIDGE_OK) {
        return 0xFFFFFFFFu;
    }
    return r.shim_iova_ranges;
}

static uint32_t host_surface_pins(cinebridge_host_t *h, uint32_t surface_id)
{
    uint32_t p = 0xFFFFFFFFu;
    if (cinebridge_host_sim_surface_pin_count(h, surface_id, &p) != CINEBRIDGE_OK) {
        return 0xFFFFFFFFu;
    }
    return p;
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void test_config_and_create(void)
{
    cinebridge_host_config cfg;
    cinebridge_host_t *h = NULL;
    const cinebridge_ops *ops;
    cinebridge_host_destroy_report drep;
    cinebridge_host_leak_report lrep;
    printf("[test] config / create / destroy basics\n");

    CHECK_STATUS(cinebridge_host_default_config(NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_host_default_config(&cfg), CINEBRIDGE_OK);
    CHECK(cfg.struct_size == (uint32_t)sizeof(cfg));
    CHECK(cfg.abi_version == CINEBRIDGE_ABI_VERSION);
    CHECK(cfg.page_size == 16384u && cfg.iova_bits == 32u);
    CHECK(cfg.addr_kind == (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA);
    CHECK(cfg.device_type == 10u && cfg.chip_id == 0x8011u);
    CHECK(CINEBRIDGE_CONTRACT_INSUFFICIENT_FOR_REAL_BRIDGE == 1);
    CHECK(strcmp(CINEBRIDGE_CONTRACT_REAL_BRIDGE_STATUS, "INSUFFICIENT_FOR_REAL_BRIDGE") == 0);
    CHECK(strcmp(CINEBRIDGE_CONTRACT_FREEZE_SCOPE, "P2_OFFLINE_HOST_MOCK_SIMULATION_ONLY") == 0);
    CHECK(CINEBRIDGE_CONTRACT_REQUIRED_MINOR == 2u);
    /* Default firmware identity targets .14 (Gate 2 baseline); .10 is historical only. */
    CHECK(cfg.fw_id == 0x9c92d132u && cfg.fw_size == 97944u && cfg.fw_min_mtx_mem == 0xa1a0u &&
          cfg.mtx_memory_size == 0xa1a0u);
    CHECK(cfg.fw_id != 0x111b4f77u && cfg.fw_size != 97556u);
    CHECK((cfg.capability_flags & CINEBRIDGE_CAP_GART_TRANSLATION) != 0u);
    CHECK((cfg.capability_flags & CINEBRIDGE_CAP_DART_TRANSLATION) == 0u);
    CHECK(cfg.max_clients == CINEBRIDGE_HOST_MAX_CLIENTS);
    CHECK(cfg.reserved0 == 0u && cfg.reserved[0] == 0u && cfg.reserved[1] == 0u);

    CHECK_STATUS(cinebridge_host_create(NULL, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(h == NULL);
    CHECK_STATUS(cinebridge_host_create(&cfg, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(cinebridge_host_ops(NULL) == NULL);
    CHECK_STATUS(cinebridge_host_query_leaks(NULL, &lrep), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_host_query_leaks(NULL, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_host_destroy(NULL, &drep), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(drep.struct_size == (uint32_t)sizeof(drep) && drep.leaks_detected == 0u);

    /* Invalid configuration variants */
    {
        cinebridge_host_config bad = cfg;
        bad.struct_size = (uint32_t)sizeof(bad) - 4u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.abi_version = CINEBRIDGE_ABI_VERSION + 1u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_BAD_ABI);
        bad = cfg; bad.reserved0 = 1u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.reserved[1] = 1u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.page_size = 0u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.page_size = 1000u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.page_size = 4096u * 32u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.iova_bits = 0u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.iova_bits = 33u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.addr_kind = (uint32_t)CINEBRIDGE_ADDR_UNKNOWN;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.addr_kind = 99u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.capability_flags = UINT32_C(1) << 30;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.capability_flags = CINEBRIDGE_CAP_DART_TRANSLATION | CINEBRIDGE_CAP_GART_TRANSLATION;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.max_clients = CINEBRIDGE_HOST_MAX_CLIENTS + 1u;
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        bad = cfg; bad.flags = UINT32_C(0x80000000);
        CHECK_STATUS(cinebridge_host_create(&bad, &h), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK(h == NULL);
    }

    /* default config create + initial leak report + destroy */
    CHECK_STATUS(cinebridge_host_create(&cfg, &h), CINEBRIDGE_OK);
    CHECK(h != NULL);
    ops = cinebridge_host_ops(h);
    CHECK(ops != NULL);
    CHECK(ops->struct_size == (uint32_t)sizeof(cinebridge_ops));
    CHECK(ops->abi_version == CINEBRIDGE_ABI_VERSION);
    CHECK(ops->context != NULL && ops->call != NULL);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lrep), CINEBRIDGE_OK);
    CHECK(lrep.struct_size == (uint32_t)sizeof(lrep));
    CHECK(lrep.active_clients == 0u && lrep.active_dma_buffers == 0u &&
          lrep.active_dma_maps == 0u && lrep.active_surface_maps == 0u &&
          lrep.active_irqs == 0u && lrep.live_resource_count == 0u);
    CHECK(lrep.shim_dma_blocks == 0u && lrep.shim_iova_ranges == 0u &&
          lrep.shim_surface_pins == 0u);
    CHECK(lrep.stale_completions_dropped == 0u && lrep.overflow_drops == 0u &&
          lrep.events_discarded == 0u);
    CHECK_STATUS(cinebridge_host_query_leaks(h, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_host_destroy(h, &drep), CINEBRIDGE_OK);
    CHECK(drep.struct_size == (uint32_t)sizeof(drep));
    CHECK(drep.clients_closed == 0u && drep.dma_buffers_freed == 0u &&
          drep.leaks_detected == 0u);

    /* DART + 4 KiB page + explicit zero capability derivation + max_clients */
    cfg.page_size = 4096u;
    cfg.addr_kind = (uint32_t)CINEBRIDGE_ADDR_DART_IOVA;
    cfg.capability_flags = 0u;
    cfg.max_clients = 2u;
    CHECK_STATUS(cinebridge_host_create(&cfg, &h), CINEBRIDGE_OK);
    ops = cinebridge_host_ops(h);
    {
        uint64_t c1 = 0u, c2 = 0u, c3 = 0u;
        cinebridge_open_resp or1;
        CHECK_STATUS(op_open(ops, &c1, &or1), CINEBRIDGE_OK);
        CHECK(or1.identity.addr_kind == (uint32_t)CINEBRIDGE_ADDR_DART_IOVA);
        CHECK(or1.identity.page_size == 4096u);
        CHECK((or1.identity.capability_flags & CINEBRIDGE_CAP_DART_TRANSLATION) != 0u);
        CHECK((or1.identity.capability_flags & CINEBRIDGE_CAP_GART_TRANSLATION) == 0u);
        CHECK_STATUS(op_open(ops, &c2, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(op_open(ops, &c3, NULL), CINEBRIDGE_ERR_QUOTA_EXCEEDED);
    }
    teardown_host(h);
}

static void test_direct_call_and_pointer_validation(void)
{
    cinebridge_host_config cfg;
    cinebridge_host_t *h = NULL;
    const cinebridge_ops *ops;
    cinebridge_open_req q;
    cinebridge_open_resp r;
    cinebridge_ops badops;
    uint8_t guard[sizeof(cinebridge_open_resp) + 32u];
    printf("[test] NULL/size/ABI/unknown-op validation (direct ops->call)\n");

    CHECK_STATUS(cinebridge_host_default_config(&cfg), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_create(&cfg, &h), CINEBRIDGE_OK);
    ops = cinebridge_host_ops(h);
    memset(&q, 0, sizeof(q));
    req_init(&q.hdr, CINEBRIDGE_OP_CLIENT_OPEN, (uint32_t)sizeof(q), SEQ);

    /* NULL context / NULL call */
    badops = *ops;
    badops.context = NULL;
    CHECK_STATUS(badops.call(badops.context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                             (uint32_t)sizeof(q), &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(r.hdr.status == (int32_t)CINEBRIDGE_ERR_INVALID_ARGUMENT);
    badops = *ops;
    badops.call = NULL;
    CHECK_STATUS(cinebridge_client_open(&badops, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_client_open(NULL, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_client_open(ops, NULL, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_client_open(ops, &q, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);

    /* Direct call: NULL req/resp, short req/resp, bad opcode/size */
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, NULL,
                           (uint32_t)sizeof(q), &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(r.hdr.status == (int32_t)CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(r.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q), NULL, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q), &r, 4u),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q, 4u,
                           &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q, 4u,
                           &r, 4u),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(ops->call(ops->context, 999u, &q, (uint32_t)sizeof(q),
                           &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_BAD_STRUCT_SIZE);
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q) - 1u, &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_BAD_STRUCT_SIZE);
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q), &r, (uint32_t)sizeof(r) - 1u),
                 CINEBRIDGE_ERR_BAD_STRUCT_SIZE);
    /* direct call header fields are re-validated by the implementation */
    q.hdr.reserved0 = 1u;
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q), &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    q.hdr.reserved0 = 0u;
    q.hdr.abi_major = 9u;
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q), &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_BAD_ABI);
    q.hdr.abi_major = (uint16_t)CINEBRIDGE_ABI_VERSION_MAJOR;
    q.hdr.abi_minor = (uint16_t)(CINEBRIDGE_ABI_VERSION_MINOR + 1u);
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q), &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_BAD_ABI);
    q.hdr.abi_minor = (uint16_t)CINEBRIDGE_ABI_VERSION_MINOR;
    q.hdr.opcode = CINEBRIDGE_OP_CLIENT_CLOSE;
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q), &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    q.hdr.opcode = CINEBRIDGE_OP_CLIENT_OPEN;
    q.hdr.struct_size = (uint32_t)sizeof(q) - 4u;
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q,
                           (uint32_t)sizeof(q), &r, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_BAD_STRUCT_SIZE);
    q.hdr.struct_size = (uint32_t)sizeof(q);

    /* resp buffer guard bytes must not be overwritten when resp_size == hdr */
    memset(guard, 0xA5, sizeof(guard));
    CHECK_STATUS(ops->call(ops->context, CINEBRIDGE_OP_CLIENT_OPEN, &q, 4u,
                           guard, (uint32_t)sizeof(r)),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    {
        size_t i;
        int intact = 1;
        for (i = sizeof(r); i < sizeof(guard); i++) {
            if (guard[i] != 0xA5) {
                intact = 0;
            }
        }
        CHECK(intact);
    }

    /* malformed reserved arrays on each op via typed wrapper */
    {
        cinebridge_device_control_req dq;
        cinebridge_device_control_resp dr;
        cinebridge_dma_alloc_req aq;
        cinebridge_dma_alloc_resp ar;
        cinebridge_open_req oq;
        cinebridge_open_resp orr;
        memset(&dq, 0, sizeof(dq));
        req_init(&dq.hdr, CINEBRIDGE_OP_DEVICE_CONTROL, (uint32_t)sizeof(dq), SEQ);
        dq.client_handle = 1u;
        dq.action = CINEBRIDGE_DEVICE_ACT_IDENTIFY;
        dq.reserved[3] = 1u;
        CHECK_STATUS(cinebridge_device_control(ops, &dq, &dr),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        dq.client_handle = 0u;
        dq.reserved[3] = 0u;
        CHECK_STATUS(cinebridge_device_control(ops, &dq, &dr),
                     CINEBRIDGE_ERR_INVALID_HANDLE);
        dq.control_flags = 1u;
        CHECK_STATUS(cinebridge_device_control(ops, &dq, &dr),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK(dr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);

        memset(&aq, 0, sizeof(aq));
        req_init(&aq.hdr, CINEBRIDGE_OP_DMA_ALLOC, (uint32_t)sizeof(aq), SEQ);
        aq.client_handle = 0u; aq.size = 4096u;
        aq.reserved[0] = 1u;
        CHECK_STATUS(cinebridge_dma_alloc(ops, &aq, &ar),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK(ar.hdr.status == (int32_t)CINEBRIDGE_ERR_INVALID_ARGUMENT);

        memset(&oq, 0, sizeof(oq));
        req_init(&oq.hdr, CINEBRIDGE_OP_CLIENT_OPEN, (uint32_t)sizeof(oq), SEQ);
        oq.client_flags = 1u;
        CHECK_STATUS(cinebridge_client_open(ops, &oq, &orr),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK(orr.client_handle == 0u);
        oq.client_flags = 0u; oq.reserved[0] = 1u;
        CHECK_STATUS(cinebridge_client_open(ops, &oq, &orr),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
    }

    /* reentrancy guard: second simultaneous call on same host is rejected */
    /* (triggered by calling ops->call from inside a copied ops? not possible
     * without a callback; single-threaded model is documented instead.) */
    teardown_host(h);
}

static void test_device_lifecycle(void)
{
    cinebridge_host_config cfg;
    cinebridge_host_t *h = NULL;
    const cinebridge_ops *ops;
    uint64_t c1 = 0u, c2 = 0u;
    uint32_t t1 = 0u, t2 = 0u;
    cinebridge_device_control_resp dr;
    cinebridge_dma_alloc_resp ar1, ar2;
    cinebridge_dma_map_resp mr1, mr2;
    cinebridge_surface_map_resp sr1, sr2;
    cinebridge_irq_arm_resp ir1;
    cinebridge_mtx_kick_resp kr;
    cinebridge_event_dequeue_resp er;
    cinebridge_host_leak_report lr;
    uint64_t irq1;
    printf("[test] device power/reset/identify lifecycle and sweep\n");

    CHECK_STATUS(cinebridge_host_default_config(&cfg), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_create(&cfg, &h), CINEBRIDGE_OK);
    ops = cinebridge_host_ops(h);
    CHECK_STATUS(op_open(ops, &c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_open(ops, &c2, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_client_task_id(h, c1, &t1), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_client_task_id(h, c2, &t2), CINEBRIDGE_OK);
    register_standard_surfaces(h, t1, t2);

    /* task id lookup errors */
    {
        uint32_t tmp = 0u;
        CHECK_STATUS(cinebridge_host_sim_client_task_id(h, 0u, &tmp),
                     CINEBRIDGE_ERR_INVALID_HANDLE);
        CHECK_STATUS(cinebridge_host_sim_client_task_id(h, c1, NULL),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK_STATUS(cinebridge_host_sim_client_task_id(NULL, c1, &tmp),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
    }

    /* identify while DOWN */
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_IDENTIFY, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 1u);
    CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_DOWN);
    CHECK(dr.identity.device_type == 10u);
    CHECK(dr.identity.soc_chip_id == 0x8011u);
    CHECK(dr.identity.core_id == 0x309u && dr.identity.core_rev == 0xau);
    CHECK(dr.identity.pipe_count == 2u);
    CHECK(dr.identity.fw_id == 0x9c92d132u && dr.identity.fw_size == 97944u &&
          dr.identity.fw_min_mtx_mem == 0xa1a0u && dr.identity.mtx_memory_size == 0xa1a0u);
    CHECK(dr.identity.page_size == 16384u && dr.identity.iova_bits == 32u);
    CHECK(dr.identity.addr_kind == (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA);
    CHECK(dr.identity.irq_supported_mask == CINEBRIDGE_IRQ_SUPPORTED_MASK);
    CHECK(dr.power_domain_mask == 0u && dr.clock_mask == 0u && dr.reset_count == 0u);

    /* operations before power */
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 0u, 0u, NULL), CINEBRIDGE_ERR_NOT_POWERED);
    CHECK_STATUS(op_surface_map(ops, c1, 0x1001u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_NOT_POWERED);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY,
                            CINEBRIDGE_IRQ_BIT20, 0u, NULL), CINEBRIDGE_ERR_NOT_POWERED);

    /* invalid args */
    CHECK_STATUS(op_device(ops, c1, 99u, 0u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_IDENTIFY,
                           CINEBRIDGE_DEVICE_TIMEOUT_MAX_MS + 1u, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, NULL),
                 CINEBRIDGE_ERR_BAD_STATE);
    CHECK_STATUS(op_device(ops, 0u, CINEBRIDGE_DEVICE_ACT_IDENTIFY, 0u, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0xFFFFFFFFu, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    {
        cinebridge_device_control_req q;
        cinebridge_device_control_resp r;
        memset(&q, 0, sizeof(q));
        req_init(&q.hdr, CINEBRIDGE_OP_DEVICE_CONTROL, (uint32_t)sizeof(q), SEQ);
        q.client_handle = c1;
        q.action = CINEBRIDGE_DEVICE_ACT_POWER_ON;
        q.control_flags = 1u;
        CHECK_STATUS(cinebridge_device_control(ops, &q, &r),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.control_flags = 0u;
        q.reserved[2] = 1u;
        CHECK_STATUS(cinebridge_device_control(ops, &q, &r),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.reserved[2] = 0u;
        q.client_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_CLIENT, 1u, 7u);
        CHECK_STATUS(cinebridge_device_control(ops, &q, &r),
                     CINEBRIDGE_ERR_INVALID_HANDLE);
        q.client_handle = c1;
        CHECK_STATUS(cinebridge_device_control(ops, &q, &r), CINEBRIDGE_OK);
        CHECK(r.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
        CHECK(r.hdr.device_generation == 2u);
        CHECK(r.power_domain_mask == 1u && r.clock_mask == 1u);
    }
    /* idempotent POWER_ON */
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 2u);

    /* create resources on both clients */
    CHECK_STATUS(op_dma_alloc(ops, c1, 65536u, 0u, 0u, &ar1), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_alloc(ops, c2, 32768u, 0u, 0u, &ar2), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_map(ops, c1, ar1.buffer_handle, 0u, 0u,
                            CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE, &mr1),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_map(ops, c2, ar2.buffer_handle, 0u, 0u,
                            CINEBRIDGE_MAP_FLAG_READ, &mr2), CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_map(ops, c1, 0x1001u,
                                CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE, &sr1),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_map(ops, c2, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, &sr2),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY,
                            CINEBRIDGE_IRQ_BIT20, 0u, &ir1), CINEBRIDGE_OK);
    irq1 = ir1.irq_handle;
    CHECK_STATUS(op_kick(ops, c1, irq1, 0xabcULL, CINEBRIDGE_KICK_MTX_DOORBELL,
                         CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION, 1u, &kr), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, kr.kick_seq, 0xC0u,
                                                       0u, 0u, CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_clients == 2u && lr.active_dma_buffers == 2u &&
          lr.active_dma_maps == 2u && lr.active_surface_maps == 2u &&
          lr.active_irqs == 1u && lr.shim_dma_blocks == 2u &&
          lr.shim_iova_ranges == 5u && lr.shim_surface_pins == 2u);

    /* RESET triggered by client 1: generation 3, all resources swept */
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 3u);
    CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
    CHECK(dr.reset_count == 1u);
    CHECK_STATUS(op_dma_unmap(ops, c1, mr1.mapping_handle, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_dma_free(ops, c1, ar1.buffer_handle, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_dma_unmap(ops, c2, mr2.mapping_handle, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_surface_unmap(ops, c1, sr1.mapping_handle, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_surface_unmap(ops, c2, sr2.mapping_handle, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_irq_disarm(ops, c1, irq1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_kick(ops, c1, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    /* clients survive reset */
    CHECK_STATUS(op_device(ops, c2, CINEBRIDGE_DEVICE_ACT_IDENTIFY, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 3u);
    CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_READY);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_clients == 2u && lr.active_dma_buffers == 0u &&
          lr.active_dma_maps == 0u && lr.active_surface_maps == 0u &&
          lr.active_irqs == 0u && lr.shim_dma_blocks == 0u &&
          lr.shim_iova_ranges == 0u && lr.shim_surface_pins == 0u);
    CHECK(lr.live_resource_count == 2u); /* only the two client handles */
    CHECK(lr.events_discarded == 1u);
    CHECK(lr.dma_alloc_calls == lr.dma_free_calls &&
          lr.iova_alloc_calls == lr.iova_free_calls);

    /* reset again increments reset_count and generation */
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 4u && dr.reset_count == 2u);

    /* POWER_OFF -> DOWN; stale handle distinguishable after re-power */
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 0u, 0u, &ar1), CINEBRIDGE_OK);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_POWER_OFF, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 5u);
    CHECK(dr.identity.device_state == (uint32_t)CINEBRIDGE_DEVICE_DOWN);
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 0u, 0u, NULL), CINEBRIDGE_ERR_NOT_POWERED);
    CHECK_STATUS(op_dma_map(ops, c1, ar1.buffer_handle, 0u, 0u,
                            CINEBRIDGE_MAP_FLAG_READ, NULL), CINEBRIDGE_ERR_NOT_POWERED);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_POWER_OFF, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 5u); /* idempotent */
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, NULL),
                 CINEBRIDGE_ERR_BAD_STATE);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, &dr), CINEBRIDGE_OK);
    CHECK(dr.hdr.device_generation == 6u);
    CHECK_STATUS(op_dma_map(ops, c1, ar1.buffer_handle, 0u, 0u,
                            CINEBRIDGE_MAP_FLAG_READ, NULL), CINEBRIDGE_ERR_STALE_HANDLE);

    /* queue an event before close, ensure close discards and cleans */
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY,
                            CINEBRIDGE_IRQ_BIT20, 0u, &ir1), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, ir1.irq_handle, CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_dequeue(ops, c1, ir1.irq_handle, 1u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 1u && er.events[0].kind == (uint32_t)CINEBRIDGE_EVENT_IRQ_STATUS);
    CHECK_STATUS(op_close(ops, c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_close(ops, c1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    teardown_host(h);
}

static void test_dma_boundaries_and_errors(void)
{
    cinebridge_host_config cfg;
    cinebridge_host_t *h = NULL;
    const cinebridge_ops *ops;
    uint64_t c1 = 0u, c2 = 0u;
    cinebridge_dma_alloc_resp ar, ar2;
    cinebridge_dma_map_resp mr, mr2;
    cinebridge_dma_unmap_resp ur;
    cinebridge_dma_free_resp fr;
    cinebridge_host_leak_report lr;
    uint64_t b1;
    printf("[test] DMA alloc/map/unmap/free boundaries, rollback, ownership\n");

    CHECK_STATUS(cinebridge_host_default_config(&cfg), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_create(&cfg, &h), CINEBRIDGE_OK);
    ops = cinebridge_host_ops(h);
    CHECK_STATUS(op_open(ops, &c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_open(ops, &c2, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, NULL), CINEBRIDGE_OK);

    /* size boundaries */
    CHECK_STATUS(op_dma_alloc(ops, c1, 0u, 0u, 0u, &ar), CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK(ar.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
    CHECK(ar.buffer_handle == 0u && ar.alloc_size == 0u && ar.user_va == 0u);
    CHECK_STATUS(op_dma_alloc(ops, c1, CINEBRIDGE_DMA_MAX_ALLOC_BYTES + 1u, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(op_dma_alloc(ops, c1, UINT64_MAX, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(op_dma_alloc(ops, c1, UINT64_MAX - 100u, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(op_dma_alloc(ops, c1, CINEBRIDGE_DMA_MAX_ALLOC_BYTES, 0u, 0u, &ar),
                 CINEBRIDGE_OK);
    CHECK(ar.alloc_size == CINEBRIDGE_DMA_MAX_ALLOC_BYTES && ar.page_size == 16384u);
    CHECK(ar.user_va != 0u);
    CHECK(ar.buffer_handle != 0u);
    CHECK_STATUS(op_dma_free(ops, c1, ar.buffer_handle, NULL), CINEBRIDGE_OK);
    /* max-1 rounds up to max and is accepted (exact boundary) */
    CHECK_STATUS(op_dma_alloc(ops, c1, CINEBRIDGE_DMA_MAX_ALLOC_BYTES - 1u, 0u, 0u, &ar),
                 CINEBRIDGE_OK);
    CHECK(ar.alloc_size == CINEBRIDGE_DMA_MAX_ALLOC_BYTES);
    CHECK_STATUS(op_dma_free(ops, c1, ar.buffer_handle, NULL), CINEBRIDGE_OK);
    /* 16385 rounds to 32768 */
    CHECK_STATUS(op_dma_alloc(ops, c1, 16385u, 0u, 0u, &ar), CINEBRIDGE_OK);
    CHECK(ar.alloc_size == 32768u);
    CHECK_STATUS(op_dma_free(ops, c1, ar.buffer_handle, NULL), CINEBRIDGE_OK);

    /* alignment boundaries */
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 1000u, 0u, NULL), CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 4096u, 0u, NULL), CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 8192u, 0u, NULL), CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, CINEBRIDGE_DMA_MAX_ALIGNMENT * 2u, 0u, NULL),
                 CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 16384u, 0u, &ar), CINEBRIDGE_OK);
    CHECK(ar.alloc_size == 16384u && ar.alignment == 16384u);
    CHECK_STATUS(op_dma_free(ops, c1, ar.buffer_handle, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_alloc(ops, c1, 16384u, 1048576u, 0u, &ar), CINEBRIDGE_OK);
    CHECK(ar.alignment == 1048576u);
    CHECK_STATUS(op_dma_free(ops, c1, ar.buffer_handle, NULL), CINEBRIDGE_OK);

    /* flags / reserved / phys contiguous unsupported */
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 0u, 0x80000000u, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 0u, CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS, NULL),
                 CINEBRIDGE_ERR_UNSUPPORTED);
    {
        cinebridge_dma_alloc_req q;
        cinebridge_dma_alloc_resp r;
        memset(&q, 0, sizeof(q));
        req_init(&q.hdr, CINEBRIDGE_OP_DMA_ALLOC, (uint32_t)sizeof(q), SEQ);
        q.client_handle = c1; q.size = 4096u;
        q.reserved[0] = 1u;
        CHECK_STATUS(cinebridge_dma_alloc(ops, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK(r.hdr.status == (int32_t)CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.reserved[0] = 0u;
        q.reserved[1] = 1u;
        CHECK_STATUS(cinebridge_dma_alloc(ops, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.reserved[1] = 0u;
        q.client_handle = cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA, 1u, 0u);
        CHECK_STATUS(cinebridge_dma_alloc(ops, &q, &r), CINEBRIDGE_ERR_INVALID_HANDLE);
    }
    /* zero-on-alloc flag is granted and echoed */
    CHECK_STATUS(op_dma_alloc(ops, c1, 4096u, 0u, CINEBRIDGE_DMA_FLAG_ZERO_ON_ALLOC, &ar),
                 CINEBRIDGE_OK);
    CHECK(ar.dma_flags == CINEBRIDGE_DMA_FLAG_ZERO_ON_ALLOC);
    CHECK_STATUS(op_dma_free(ops, c1, ar.buffer_handle, NULL), CINEBRIDGE_OK);

    /* alloc fault injection: no state/quota/slot leak */
    CHECK_STATUS(cinebridge_host_sim_set_fault(h, CINEBRIDGE_SIM_FAULT_DMA_ALLOC), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_alloc(ops, c1, 32768u, 0u, 0u, &ar), CINEBRIDGE_ERR_NO_MEMORY);
    CHECK(ar.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_ALLOC);
    CHECK(ar.buffer_handle == 0u && ar.alloc_size == 0u);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_dma_buffers == 0u && lr.shim_dma_blocks == 0u && lr.dma_bytes_in_use == 0u);
    /* next alloc succeeds (fault was one-shot) */
    CHECK_STATUS(op_dma_alloc(ops, c1, 65536u, 0u, 0u, &ar), CINEBRIDGE_OK);
    b1 = ar.buffer_handle;
    CHECK(b1 != 0u && ar.alloc_size == 65536u);

    /* map validation */
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 0u, 0u, &mr), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(mr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 0u, 0x4u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_dma_map(ops, c1, b1, 4097u, 4096u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 1000u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_ALIGNMENT);
    CHECK_STATUS(op_dma_map(ops, c1, b1, 65536u, 4096u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 81920u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(op_dma_map(ops, c1, b1, UINT64_MAX - 10u, 0u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
    CHECK_STATUS(op_dma_map(ops, c1, 0u, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_dma_map(ops, c1,
                            cinebridge_handle_make(CINEBRIDGE_HANDLE_CLASS_DMA_MAP, 1u, 0u),
                            0u, 0u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_dma_map(ops, c2, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_dma_map(ops, 0u, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);

    /* map fault injection: no iova/map leak */
    CHECK_STATUS(cinebridge_host_sim_set_fault(h, CINEBRIDGE_SIM_FAULT_DMA_MAP), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, &mr),
                 CINEBRIDGE_ERR_IO);
    CHECK(mr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_MAP);
    CHECK(mr.mapping_handle == 0u && mr.iova == 0u && mr.length == 0u);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_dma_maps == 0u && lr.shim_iova_ranges == 0u && lr.iova_bytes_in_use == 0u);

    /* successful map */
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 0u,
                            CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE, &mr),
                 CINEBRIDGE_OK);
    CHECK(cinebridge_handle_is_valid(mr.mapping_handle, CINEBRIDGE_HANDLE_CLASS_DMA_MAP));
    CHECK(mr.buffer_handle == b1 && mr.length == 65536u && mr.segment_count == 1u);
    CHECK(mr.iova == CB_SHIM_IOVA_BASE);
    CHECK(cinebridge_iova_is_valid(mr.iova, 32u, 16384u));
    CHECK(mr.addr_kind == (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA);
    CHECK(mr.phys_addr == 0u);
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_MAP_IN_USE);
    CHECK_STATUS(op_dma_free(ops, c1, b1, NULL), CINEBRIDGE_ERR_MAP_IN_USE);
    /* foreign unmap/free rejected, resource intact */
    CHECK_STATUS(op_dma_unmap(ops, c2, mr.mapping_handle, NULL), CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_dma_free(ops, c2, b1, NULL), CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_dma_unmap(ops, c1, 0u, NULL), CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_dma_unmap(ops, c1, mr.mapping_handle, &ur), CINEBRIDGE_OK);
    CHECK(ur.mapping_handle == mr.mapping_handle && ur.buffer_handle == b1 &&
          ur.iova == mr.iova && ur.length == mr.length);
    CHECK_STATUS(op_dma_unmap(ops, c1, mr.mapping_handle, NULL), CINEBRIDGE_ERR_STALE_HANDLE);

    /* subrange map [16K, 64K) with length 0 -> 48K */
    CHECK_STATUS(op_dma_map(ops, c1, b1, 16384u, 0u, CINEBRIDGE_MAP_FLAG_READ, &mr2),
                 CINEBRIDGE_OK);
    CHECK(mr2.iova == CB_SHIM_IOVA_BASE + 65536u);
    CHECK(mr2.length == 49152u);
    CHECK_STATUS(op_dma_unmap(ops, c1, mr2.mapping_handle, NULL), CINEBRIDGE_OK);
    /* explicit length */
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 16384u, CINEBRIDGE_MAP_FLAG_READ, &mr2),
                 CINEBRIDGE_OK);
    CHECK(mr2.length == 16384u);
    CHECK_STATUS(op_dma_unmap(ops, c1, mr2.mapping_handle, NULL), CINEBRIDGE_OK);

    /* free, double free, map after free */
    CHECK_STATUS(op_dma_free(ops, c1, b1, &fr), CINEBRIDGE_OK);
    CHECK(fr.buffer_handle == b1 && fr.released_bytes == 65536u);
    CHECK_STATUS(op_dma_free(ops, c1, b1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_dma_buffers == 0u && lr.active_dma_maps == 0u &&
          lr.shim_dma_blocks == 0u && lr.shim_iova_ranges == 0u);
    CHECK(lr.dma_alloc_calls == lr.dma_free_calls &&
          lr.iova_alloc_calls == lr.iova_free_calls);

    /* DART addr_kind propagation and quota */
    {
        cinebridge_host_config dcfg;
        cinebridge_host_t *dh = NULL;
        const cinebridge_ops *dops;
        uint64_t dc = 0u;
        cinebridge_device_control_resp ddr;
        CHECK_STATUS(cinebridge_host_default_config(&dcfg), CINEBRIDGE_OK);
        dcfg.addr_kind = (uint32_t)CINEBRIDGE_ADDR_DART_IOVA;
        dcfg.capability_flags = 0u;
        CHECK_STATUS(cinebridge_host_create(&dcfg, &dh), CINEBRIDGE_OK);
        dops = cinebridge_host_ops(dh);
        CHECK_STATUS(op_open(dops, &dc, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(op_device(dops, dc, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, &ddr),
                     CINEBRIDGE_OK);
        CHECK_STATUS(op_dma_alloc(dops, dc, 8192u, 0u, 0u, &ar2), CINEBRIDGE_OK);
        CHECK_STATUS(op_dma_map(dops, dc, ar2.buffer_handle, 0u, 0u,
                                CINEBRIDGE_MAP_FLAG_READ, &mr), CINEBRIDGE_OK);
        CHECK(mr.addr_kind == (uint32_t)CINEBRIDGE_ADDR_DART_IOVA);
        CHECK_STATUS(op_dma_unmap(dops, dc, mr.mapping_handle, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(op_dma_free(dops, dc, ar2.buffer_handle, NULL), CINEBRIDGE_OK);
        teardown_host(dh);
    }
    /* quota: 2 x 100 MiB accepted, 3rd quota exceeded; release & repeat */
    {
        uint64_t handles[4];
        int i;
        int ok = 0;
        for (i = 0; i < 4; i++) {
            cinebridge_dma_alloc_resp qr;
            cinebridge_status qs = op_dma_alloc(ops, c1, CINEBRIDGE_DMA_MAX_ALLOC_BYTES,
                                                0u, 0u, &qr);
            if (qs == CINEBRIDGE_OK) {
                handles[ok++] = qr.buffer_handle;
            } else {
                CHECK_STATUS(qs, CINEBRIDGE_ERR_QUOTA_EXCEEDED);
                break;
            }
        }
        CHECK(ok == 2);
        for (i = 0; i < ok; i++) {
            CHECK_STATUS(op_dma_free(ops, c1, handles[i], NULL), CINEBRIDGE_OK);
        }
    }
    /* buffer table quota: 64 x 16 KiB buffers then 65th quota exceeded */
    {
        uint64_t handles[CB_SHIM_MAX_DMA_BLOCKS];
        uint32_t i;
        for (i = 0u; i < CB_SHIM_MAX_DMA_BLOCKS; i++) {
            cinebridge_dma_alloc_resp qr;
            CHECK_STATUS(op_dma_alloc(ops, c1, 16384u, 0u, 0u, &qr), CINEBRIDGE_OK);
            handles[i] = qr.buffer_handle;
        }
        CHECK_STATUS(op_dma_alloc(ops, c1, 16384u, 0u, 0u, NULL),
                     CINEBRIDGE_ERR_QUOTA_EXCEEDED);
        for (i = 0u; i < CB_SHIM_MAX_DMA_BLOCKS; i++) {
            CHECK_STATUS(op_dma_free(ops, c1, handles[i], NULL), CINEBRIDGE_OK);
        }
    }
    /* allow phys contiguous config: flag granted + phys_addr non-zero */
    {
        cinebridge_host_config pcfg;
        cinebridge_host_t *ph = NULL;
        const cinebridge_ops *pops;
        uint64_t pc = 0u;
        cinebridge_dma_alloc_resp par;
        cinebridge_dma_map_resp pmr;
        CHECK_STATUS(cinebridge_host_default_config(&pcfg), CINEBRIDGE_OK);
        pcfg.flags = CINEBRIDGE_HOST_CFG_ALLOW_PHYS_CONTIGUOUS;
        pcfg.capability_flags = 0u;
        CHECK_STATUS(cinebridge_host_create(&pcfg, &ph), CINEBRIDGE_OK);
        pops = cinebridge_host_ops(ph);
        CHECK_STATUS(op_open(pops, &pc, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(op_device(pops, pc, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, NULL),
                     CINEBRIDGE_OK);
        CHECK_STATUS(op_dma_alloc(pops, pc, 16384u, 0u,
                                  CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS, &par), CINEBRIDGE_OK);
        CHECK((par.dma_flags & CINEBRIDGE_DMA_FLAG_PHYS_CONTIGUOUS) != 0u);
        CHECK_STATUS(op_dma_map(pops, pc, par.buffer_handle, 0u, 0u,
                                CINEBRIDGE_MAP_FLAG_READ, &pmr), CINEBRIDGE_OK);
        CHECK(pmr.phys_addr != 0u);
        CHECK_STATUS(op_dma_unmap(pops, pc, pmr.mapping_handle, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(op_dma_free(pops, pc, par.buffer_handle, NULL), CINEBRIDGE_OK);
        teardown_host(ph);
    }
    /* 4 KiB page config: 4096 alignment allowed, 16384 also allowed */
    {
        cinebridge_host_config scfg;
        cinebridge_host_t *sh = NULL;
        const cinebridge_ops *sops;
        uint64_t sc = 0u;
        cinebridge_dma_alloc_resp sar;
        CHECK_STATUS(cinebridge_host_default_config(&scfg), CINEBRIDGE_OK);
        scfg.page_size = 4096u;
        CHECK_STATUS(cinebridge_host_create(&scfg, &sh), CINEBRIDGE_OK);
        sops = cinebridge_host_ops(sh);
        CHECK_STATUS(op_open(sops, &sc, NULL), CINEBRIDGE_OK);
        CHECK_STATUS(op_device(sops, sc, CINEBRIDGE_DEVICE_ACT_POWER_ON, 0u, NULL),
                     CINEBRIDGE_OK);
        CHECK_STATUS(op_dma_alloc(sops, sc, 1000u, 4096u, 0u, &sar), CINEBRIDGE_OK);
        CHECK(sar.alloc_size == 4096u && sar.page_size == 4096u);
        CHECK_STATUS(op_dma_free(sops, sc, sar.buffer_handle, NULL), CINEBRIDGE_OK);
        teardown_host(sh);
    }
    CHECK_STATUS(op_close(ops, c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_close(ops, c2, NULL), CINEBRIDGE_OK);
    teardown_host(h);
}

static void test_surface_lifecycle_and_rollback(void)
{
    cinebridge_host_t *h = NULL;
    const cinebridge_ops *ops = NULL;
    uint64_t c1 = 0u, c2 = 0u;
    uint32_t t1 = 0u, t2 = 0u;
    cinebridge_surface_map_resp sr, sr2;
    cinebridge_surface_unmap_resp ur;
    cinebridge_host_leak_report lr;
    cb_shim_surface_desc d;
    uint64_t m1 = 0u;
    uint32_t i;
    printf("[test] IOSurface map/unmap boundaries, ownership, rollback, pins\n");

    setup_powered(&h, &ops, &c1, &c2, &t1, &t2);

    /* registration errors */
    {
        cb_shim_surface_desc dup;
        surf_desc_init(&dup, 0x1001u, t1, 1u, 16384u, 0xFFFFFFFFu);
        surf_set_plane(&dup, 0u, 16384u, 0u, 128u, 64u, 64u);
        CHECK_STATUS(cinebridge_host_sim_register_surface(h, &dup),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK_STATUS(cinebridge_host_sim_register_surface(h, NULL),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        surf_desc_init(&dup, 0u, t1, 1u, 16384u, 0xFFFFFFFFu);
        CHECK_STATUS(cinebridge_host_sim_register_surface(h, &dup),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK_STATUS(cinebridge_host_sim_remove_surface(h, 0u),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK_STATUS(cinebridge_host_sim_remove_surface(h, 0xdeadbeefu),
                     CINEBRIDGE_ERR_SURFACE_NOT_FOUND);
    }
    /* invalid geometry surfaces (registered but rejected at map time) */
    CHECK_STATUS(surface_add(h, 0x1010u, t1, 0u, 65536u, 0xFFFFFFFFu), CINEBRIDGE_OK);
    CHECK_STATUS(surface_add(h, 0x1011u, t1, 5u, 65536u, 0xFFFFFFFFu), CINEBRIDGE_OK);
    CHECK_STATUS(surface_add(h, 0x1012u, t1, 1u, 0u, 0xFFFFFFFFu), CINEBRIDGE_OK);
    CHECK_STATUS(surface_add(h, 0x1013u, t1, 1u, CINEBRIDGE_SURFACE_MAX_BYTES + 1u,
                             0xFFFFFFFFu), CINEBRIDGE_OK);
    {
        surf_desc_init(&d, 0x1014u, t1, 1u, 65536u, 0xFFFFFFFFu);
        surf_set_plane(&d, 0u, 0u, 0u, 0u, 0u, 0u);
        CHECK_STATUS(cinebridge_host_sim_register_surface(h, &d), CINEBRIDGE_OK);
        surf_desc_init(&d, 0x1015u, t1, 1u, 65536u, 0xFFFFFFFFu);
        surf_set_plane(&d, 0u, 100u, 65500u, 0u, 0u, 0u); /* offset+size > total */
        CHECK_STATUS(cinebridge_host_sim_register_surface(h, &d), CINEBRIDGE_OK);
        surf_desc_init(&d, 0x1016u, t1, 1u, 65536u, 0xFFFFFFFFu);
        surf_set_plane(&d, 0u, 100u, UINT64_MAX - 10u, 0u, 0u, 0u); /* overflow */
        CHECK_STATUS(cinebridge_host_sim_register_surface(h, &d), CINEBRIDGE_OK);
    }

    /* argument validation */
    CHECK_STATUS(op_surface_map(ops, c1, 0u, CINEBRIDGE_MAP_FLAG_READ, &sr),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK(sr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
    CHECK_STATUS(op_surface_map(ops, c1, 0x1001u, 0u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_surface_map(ops, c1, 0x1001u, 0x8u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_surface_map(ops, c1, 0xdeadbeefu, CINEBRIDGE_MAP_FLAG_READ, &sr),
                 CINEBRIDGE_ERR_SURFACE_NOT_FOUND);
    CHECK(sr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_LOOKUP);
    CHECK_STATUS(op_surface_map(ops, c1, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, &sr),
                 CINEBRIDGE_ERR_SURFACE_NOT_OWNED);
    CHECK(sr.hdr.status == (int32_t)CINEBRIDGE_ERR_SURFACE_NOT_OWNED);
    CHECK_STATUS(op_surface_map(ops, c2, 0x1001u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_SURFACE_NOT_OWNED);
    CHECK_STATUS(op_surface_map(ops, 0u, 0x1001u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    /* invalid geometry */
    for (i = 0u; i < 7u; i++) {
        uint32_t ids[7] = {0x1010u, 0x1011u, 0x1012u, 0x1013u, 0x1014u, 0x1015u, 0x1016u};
        CHECK_STATUS(op_surface_map(ops, c1, ids[i], CINEBRIDGE_MAP_FLAG_READ, &sr),
                     CINEBRIDGE_ERR_SIZE_OUT_OF_RANGE);
        CHECK(sr.mapping_handle == 0u && sr.plane_count == 0u && sr.total_bytes == 0u);
    }
    CHECK(host_pins(h) == 0u);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_surface_maps == 0u && lr.shim_iova_ranges == 0u && lr.shim_surface_pins == 0u);

    /* success: two-plane surface */
    CHECK_STATUS(op_surface_map(ops, c1, 0x1001u,
                                CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE, &sr),
                 CINEBRIDGE_OK);
    CHECK(cinebridge_handle_is_valid(sr.mapping_handle, CINEBRIDGE_HANDLE_CLASS_SURF_MAP));
    CHECK(sr.surface_id == 0x1001u && sr.plane_count == 2u && sr.total_bytes == 3110400u);
    CHECK(sr.addr_kind == (uint32_t)CINEBRIDGE_ADDR_GART_DEVICE_VA);
    CHECK(sr.map_flags == (CINEBRIDGE_MAP_FLAG_READ | CINEBRIDGE_MAP_FLAG_WRITE));
    CHECK(sr.planes[0].plane_index == 0u && sr.planes[1].plane_index == 1u);
    CHECK(sr.planes[0].iova == CB_SHIM_IOVA_BASE);
    CHECK(sr.planes[1].iova == CB_SHIM_IOVA_BASE + 0x1FC000ULL);
    CHECK(sr.planes[0].size == 2073600u && sr.planes[0].stride == 1920u);
    CHECK(sr.planes[0].width == 1920u && sr.planes[0].height == 1080u);
    CHECK(sr.planes[1].size == 1036800u && sr.planes[1].offset == 2073600u);
    CHECK(sr.planes[0].offset + sr.planes[0].size <= sr.total_bytes);
    CHECK(sr.planes[1].offset + sr.planes[1].size <= sr.total_bytes);
    CHECK(cinebridge_iova_is_valid(sr.planes[0].iova, 32u, 16384u));
    CHECK(cinebridge_iova_is_valid(sr.planes[1].iova, 32u, 16384u));
    m1 = sr.mapping_handle;
    CHECK(host_pins(h) == 1u);
    CHECK(host_surface_pins(h, 0x1001u) == 1u);
    CHECK_STATUS(cinebridge_host_sim_remove_surface(h, 0x1001u), CINEBRIDGE_ERR_MAP_IN_USE);

    /* second client maps its own surface */
    CHECK_STATUS(op_surface_map(ops, c2, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, &sr2),
                 CINEBRIDGE_OK);
    CHECK(sr2.plane_count == 1u && sr2.total_bytes == 32768u);
    CHECK(sr2.planes[0].iova == CB_SHIM_IOVA_BASE + 0x1FC000ULL + 0x100000ULL);
    CHECK(host_pins(h) == 2u);

    /* cross-client unmap rejected */
    CHECK_STATUS(op_surface_unmap(ops, c2, m1, NULL), CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_surface_unmap(ops, c1, sr2.mapping_handle, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(op_surface_unmap(ops, c1, 0u, NULL), CINEBRIDGE_ERR_INVALID_HANDLE);

    /* rollback: second plane fails; no pin/iova/slot leak; response zeroed */
    {
        cinebridge_host_leak_report before, after;
        CHECK_STATUS(cinebridge_host_query_leaks(h, &before), CINEBRIDGE_OK);
        CHECK_STATUS(op_surface_map(ops, c1, 0x1005u, CINEBRIDGE_MAP_FLAG_READ, &sr),
                     CINEBRIDGE_ERR_IO);
        CHECK(sr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_MAP);
        CHECK(sr.mapping_handle == 0u && sr.plane_count == 0u && sr.total_bytes == 0u);
        CHECK(sr.planes[0].iova == 0u && sr.planes[1].iova == 0u);
        CHECK(host_surface_pins(h, 0x1005u) == 0u);
        CHECK_STATUS(cinebridge_host_query_leaks(h, &after), CINEBRIDGE_OK);
        CHECK(after.shim_iova_ranges == before.shim_iova_ranges);
        CHECK(after.iova_bytes_in_use == before.iova_bytes_in_use);
        CHECK(after.iova_alloc_calls == before.iova_alloc_calls + 1u); /* plane0 alloc rolled back */
        CHECK(after.iova_free_calls == before.iova_free_calls + 1u);
        CHECK(after.active_surface_maps == before.active_surface_maps);
    }
    /* surface-map fault after pin: no pin/iova leak, next map succeeds */
    {
        uint32_t iova_active_before = host_iovas(h);
        CHECK_STATUS(cinebridge_host_sim_set_fault(h, CINEBRIDGE_SIM_FAULT_SURFACE_MAP),
                     CINEBRIDGE_OK);
        CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, &sr),
                     CINEBRIDGE_ERR_IO);
        CHECK(sr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_MAP);
        CHECK(sr.mapping_handle == 0u && sr.planes[0].iova == 0u);
        CHECK(host_surface_pins(h, 0x1002u) == 0u);
        CHECK(host_iovas(h) == iova_active_before);
        CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, &sr),
                     CINEBRIDGE_OK);
        /* cursor advanced by failed 0x1005 plane0 (0x10000) and 0x1003 (0x8000) */
        CHECK(sr.planes[0].iova == CB_SHIM_IOVA_BASE + 0x2FC000ULL + 0x8000ULL + 0x10000ULL);
        CHECK_STATUS(op_surface_unmap(ops, c1, sr.mapping_handle, NULL), CINEBRIDGE_OK);
        CHECK(host_surface_pins(h, 0x1002u) == 0u);
    }
    /* unmap success / double unmap stale / pin release */
    CHECK_STATUS(op_surface_unmap(ops, c1, m1, &ur), CINEBRIDGE_OK);
    CHECK(ur.mapping_handle == m1 && ur.surface_id == 0x1001u && ur.total_bytes == 3110400u);
    CHECK(host_surface_pins(h, 0x1001u) == 0u);
    CHECK_STATUS(op_surface_unmap(ops, c1, m1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_surface_unmap(ops, c2, sr2.mapping_handle, NULL), CINEBRIDGE_OK);
    CHECK(host_pins(h) == 0u);
    /* remove surface now succeeds and subsequent map is NOT_FOUND */
    CHECK_STATUS(cinebridge_host_sim_remove_surface(h, 0x1001u), CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_map(ops, c1, 0x1001u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                 CINEBRIDGE_ERR_SURFACE_NOT_FOUND);

    /* duplicate map of same surface pins twice */
    CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, &sr),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_WRITE, &sr2),
                 CINEBRIDGE_OK);
    CHECK(host_surface_pins(h, 0x1002u) == 2u);
    CHECK_STATUS(op_surface_unmap(ops, c1, sr.mapping_handle, NULL), CINEBRIDGE_OK);
    CHECK(host_surface_pins(h, 0x1002u) == 1u);
    CHECK_STATUS(op_surface_unmap(ops, c1, sr2.mapping_handle, NULL), CINEBRIDGE_OK);
    CHECK(host_surface_pins(h, 0x1002u) == 0u);

    /* client surface-map quota (64 active maps then quota error) */
    {
        uint64_t handles[64];
        for (i = 0u; i < 64u; i++) {
            cinebridge_surface_map_resp qsr;
            CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, &qsr),
                         CINEBRIDGE_OK);
            handles[i] = qsr.mapping_handle;
        }
        CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, NULL),
                     CINEBRIDGE_ERR_QUOTA_EXCEEDED);
        for (i = 0u; i < 64u; i++) {
            CHECK_STATUS(op_surface_unmap(ops, c1, handles[i], NULL), CINEBRIDGE_OK);
        }
        CHECK(host_pins(h) == 0u);
    }
    /* reset invalidates surface map handles and releases pins */
    CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, &sr), CINEBRIDGE_OK);
    CHECK(host_surface_pins(h, 0x1002u) == 1u);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_unmap(ops, c1, sr.mapping_handle, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK(host_pins(h) == 0u);
    CHECK_STATUS(op_close(ops, c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_close(ops, c2, NULL), CINEBRIDGE_OK);
    teardown_host(h);
}

static void test_irq_kick_events_overflow_stale(void)
{
    cinebridge_host_t *h = NULL;
    const cinebridge_ops *ops = NULL;
    uint64_t c1 = 0u, c2 = 0u;
    uint32_t t1 = 0u, t2 = 0u;
    cinebridge_irq_arm_resp ir, ir2;
    cinebridge_irq_disarm_resp ird;
    cinebridge_mtx_kick_resp kr, kr2;
    cinebridge_event_dequeue_resp er;
    cinebridge_host_leak_report lr;
    uint64_t irq1;
    uint32_t v = 0u;
    int i;
    printf("[test] IRQ arm/disarm, kick whitelist, firmware events, overflow, stale/cancel/reset\n");

    setup_powered(&h, &ops, &c1, &c2, &t1, &t2);
    (void)t2;

    /* arm validation */
    CHECK_STATUS(op_irq_arm(ops, c1, 2u, CINEBRIDGE_IRQ_BIT20, 0u, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, 0x00200000u, 0u, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            24u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            8u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            8192u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_irq_arm(ops, 0u, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            0u, NULL), CINEBRIDGE_ERR_INVALID_HANDLE);
    {
        cinebridge_irq_arm_req q;
        cinebridge_irq_arm_resp r;
        memset(&q, 0, sizeof(q));
        req_init(&q.hdr, CINEBRIDGE_OP_IRQ_ARM, (uint32_t)sizeof(q), SEQ);
        q.client_handle = c1;
        q.mode = CINEBRIDGE_IRQ_MODE_QUEUE_ONLY;
        q.irq_mask = CINEBRIDGE_IRQ_BIT20;
        q.arm_flags = 1u;
        CHECK_STATUS(cinebridge_irq_arm(ops, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.arm_flags = 0u; q.reserved[0] = 1u;
        CHECK_STATUS(cinebridge_irq_arm(ops, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    }

    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            0u, &ir), CINEBRIDGE_OK);
    irq1 = ir.irq_handle;
    CHECK(cinebridge_handle_is_valid(irq1, CINEBRIDGE_HANDLE_CLASS_IRQ));
    CHECK(ir.mode == CINEBRIDGE_IRQ_MODE_QUEUE_ONLY && ir.armed_mask == CINEBRIDGE_IRQ_BIT20);
    CHECK(ir.queue_depth == CINEBRIDGE_IRQ_QUEUE_DEFAULT);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            64u, NULL), CINEBRIDGE_ERR_BAD_STATE);
    CHECK_STATUS(op_irq_arm(ops, c2, CINEBRIDGE_IRQ_MODE_QUEUE_AND_NOTIFY, CINEBRIDGE_IRQ_BIT20,
                            64u, &ir2), CINEBRIDGE_OK);
    CHECK(ir2.mode == CINEBRIDGE_IRQ_MODE_QUEUE_AND_NOTIFY && ir2.queue_depth == 64u);

    /* empty dequeue and argument validation */
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 4u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 0u && er.pending_events == 0u && er.dropped_total == 0u);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 0u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 9u, NULL), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_dequeue(ops, c1, 0u, 1u, NULL), CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(op_dequeue(ops, c2, irq1, 1u, NULL), CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    {
        cinebridge_event_dequeue_req q;
        cinebridge_event_dequeue_resp r;
        memset(&q, 0, sizeof(q));
        req_init(&q.hdr, CINEBRIDGE_OP_EVENT_DEQUEUE, (uint32_t)sizeof(q), SEQ);
        q.client_handle = c1; q.irq_handle = irq1; q.max_events = 1u;
        q.dequeue_flags = 1u;
        CHECK_STATUS(cinebridge_event_dequeue(ops, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
        q.dequeue_flags = 0u; q.reserved[0] = 1u;
        CHECK_STATUS(cinebridge_event_dequeue(ops, &q, &r), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    }

    /* kick validation: all rejected before any MMIO write */
    CHECK_STATUS(op_kick(ops, c2, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(op_kick(ops, c1, 0u, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(op_kick(ops, c1, irq1, 1u, 0x440u, 0u, 0u, &kr),
                 CINEBRIDGE_ERR_KICK_NOT_ALLOWED);
    CHECK(kr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_VALIDATE);
    CHECK_STATUS(op_kick(ops, c1, irq1, 1u, CINEBRIDGE_KICK_NONE, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_KICK_NOT_ALLOWED);
    CHECK_STATUS(op_kick(ops, c1, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0x2u, 0u, NULL),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(op_kick(ops, c1, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 9u, NULL),
                 CINEBRIDGE_ERR_SEQ_MISMATCH);
    CHECK_STATUS(op_kick(ops, 0u, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x88u, &v), CINEBRIDGE_OK);
    CHECK(v == 0u);
    CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x200u, &v), CINEBRIDGE_OK);
    CHECK(v == 0u);

    /* successful doorbell + FW start kicks */
    CHECK_STATUS(op_kick(ops, c1, irq1, 0x1111ULL, CINEBRIDGE_KICK_MTX_DOORBELL,
                         CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION, 1u, &kr), CINEBRIDGE_OK);
    CHECK(kr.kick_seq == 1u && kr.job_token == 0x1111ULL && kr.outstanding_kicks == 1u);
    CHECK(kr.mmio_offset == 0x88u && kr.mmio_value == 1u);
    CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x88u, &v), CINEBRIDGE_OK);
    CHECK(v == 1u);
    CHECK_STATUS(op_kick(ops, c1, irq1, 0x2222ULL, CINEBRIDGE_KICK_FW_START, 0u, 2u, &kr2),
                 CINEBRIDGE_OK);
    CHECK(kr2.kick_seq == 2u && kr2.job_token == 0x2222ULL && kr2.outstanding_kicks == 2u);
    CHECK(kr2.mmio_offset == 0x200u && kr2.mmio_value == 1u);
    CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x200u, &v), CINEBRIDGE_OK);
    CHECK(v == 1u);

    /* stale completion: unknown kick_seq is dropped and counted */
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 99u, 0xC0u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_ERR_SEQ_MISMATCH);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.stale_completions_dropped == 1u);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 4u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 0u);

    /* valid completion for kick 1 (out-of-order allowed), event fields verified */
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 1u, 0xC0u, 0x1u, 0x77u,
                                                       CINEBRIDGE_IRQ_BIT20), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x410u, &v), CINEBRIDGE_OK);
    CHECK(v == 0u); /* observed and cleared by simulated ISR */
    CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x414u, &v), CINEBRIDGE_OK);
    CHECK(v == CINEBRIDGE_IRQ_BIT20);
    /* duplicate completion for same kick_seq is stale */
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 1u, 0xC0u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_ERR_SEQ_MISMATCH);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.stale_completions_dropped == 2u);
    /* error / unknown / panic / contiguity classifications */
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 2u, 0xD1u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 0u, 0xE0u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 0u, 0xE1u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 0u, 0xC6u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, irq1, CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 8u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 6u && er.pending_events == 0u);
    CHECK(er.events[0].event_seq == 1u && er.events[0].kind == (uint32_t)CINEBRIDGE_EVENT_FW_COMPLETION);
    CHECK(er.events[0].kick_seq == 1u && er.events[0].job_token == 0x1111ULL);
    CHECK(er.events[0].fw_msg_id == 0xC0u && er.events[0].fw_flags == 0x1u &&
          er.events[0].fw_result == 0x77u);
    CHECK(er.events[0].result_code == CINEBRIDGE_FW_RESULT_COMPLETION);
    CHECK(er.events[0].irq_status == CINEBRIDGE_IRQ_BIT20 &&
          er.events[0].irq_clear == CINEBRIDGE_IRQ_BIT20);
    CHECK(er.events[1].event_seq == 2u && er.events[1].kind == (uint32_t)CINEBRIDGE_EVENT_FW_ERROR);
    CHECK(er.events[1].kick_seq == 2u && er.events[1].job_token == 0x2222ULL);
    CHECK(er.events[1].fw_msg_id == 0xD1u && er.events[1].result_code == 0x100u);
    CHECK(er.events[2].event_seq == 3u && er.events[2].kind == (uint32_t)CINEBRIDGE_EVENT_FW_UNKNOWN);
    CHECK(er.events[2].fw_msg_id == 0xE0u && er.events[2].kick_seq == 0u &&
          er.events[2].job_token == 0u);
    CHECK(er.events[2].result_code == CINEBRIDGE_FW_RESULT_UNKNOWN);
    CHECK(er.events[3].kind == (uint32_t)CINEBRIDGE_EVENT_FW_ERROR && er.events[3].fw_msg_id == 0xE1u);
    CHECK(er.events[4].kind == (uint32_t)CINEBRIDGE_EVENT_FW_ERROR && er.events[4].fw_msg_id == 0xC6u);
    CHECK(er.events[5].kind == (uint32_t)CINEBRIDGE_EVENT_IRQ_STATUS);
    CHECK(er.events[5].irq_status == CINEBRIDGE_IRQ_BIT20 && er.events[5].kick_seq == 0u);
    for (i = 1; i < 6; i++) {
        CHECK(er.events[i].timestamp_ns > er.events[i - 1].timestamp_ns);
    }
    /* raw IRQ injection without BIT20 rejected and not counted as stale */
    CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, irq1, 0x00200000u),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 0u, 0xC0u, 0u, 0u, 0u),
                 CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, 0xdeadbeefULL, CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_ERR_INVALID_HANDLE);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.stale_completions_dropped == 3u);

    /* partial dequeue and panic -> device FAULTED, queue still readable */
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 0u, 0xC7u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20), CINEBRIDGE_OK);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_IDENTIFY, 0u, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_kick(ops, c1, irq1, 0x3333ULL, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_FAULTED);
    CHECK_STATUS(op_dma_alloc(ops, c1, 16384u, 0u, 0u, NULL), CINEBRIDGE_ERR_FAULTED);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 1u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 1u && er.pending_events == 0u);
    CHECK(er.events[0].kind == (uint32_t)CINEBRIDGE_EVENT_FW_PANIC);
    CHECK(er.events[0].result_code == CINEBRIDGE_FW_RESULT_PANIC);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 1u, NULL), CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 0u, 0xC0u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.stale_completions_dropped == 4u);

    /* disarm cancels queued events and invalidates handle */
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            32u, &ir), CINEBRIDGE_OK);
    irq1 = ir.irq_handle;
    CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, irq1, CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, irq1, CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_irq_disarm(ops, c1, irq1, &ird), CINEBRIDGE_OK);
    CHECK(ird.dropped_events == 2u);
    CHECK_STATUS(op_irq_disarm(ops, c1, irq1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_kick(ops, c1, irq1, 1u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 1u, NULL), CINEBRIDGE_ERR_IRQ_NOT_ARMED);
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, 0u, 0xC0u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, irq1, CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.stale_completions_dropped == 6u && lr.events_discarded == 2u);

    /* overflow: depth 16, inject 17 -> drop 1, sticky overflow blocks kick */
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            16u, &ir), CINEBRIDGE_OK);
    irq1 = ir.irq_handle;
    CHECK(ir.queue_depth == 16u);
    for (i = 0; i < 17; i++) {
        CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, irq1, CINEBRIDGE_IRQ_BIT20),
                     CINEBRIDGE_OK);
    }
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.overflow_drops == 1u);
    CHECK_STATUS(op_kick(ops, c1, irq1, 7u, CINEBRIDGE_KICK_MTX_DOORBELL,
                         CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION, 0u, &kr),
                 CINEBRIDGE_ERR_QUEUE_OVERFLOW);
    CHECK(kr.hdr.status == (int32_t)CINEBRIDGE_ERR_QUEUE_OVERFLOW);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 8u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 8u && er.pending_events == 8u && er.overflow_flag == 1u);
    CHECK(er.dropped_total == 1u && er.queue_depth == 16u);
    CHECK(er.events[0].event_seq == 1u && er.events[7].event_seq == 8u);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 8u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 8u && er.pending_events == 0u && er.overflow_flag == 1u);
    CHECK(er.events[0].event_seq == 9u && er.events[7].event_seq == 16u);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 8u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 1u && er.pending_events == 0u && er.overflow_flag == 0u);
    CHECK(er.events[0].kind == (uint32_t)CINEBRIDGE_EVENT_QUEUE_OVERFLOW);
    /* dropped 17th event consumed seq 17; synthetic overflow marker is seq 18 */
    CHECK(er.events[0].event_seq == 18u);
    /* recovery: kick works again, kick_seq starts at 1 for this IRQ instance */
    CHECK_STATUS(op_kick(ops, c1, irq1, 8u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, &kr),
                 CINEBRIDGE_OK);
    CHECK(kr.kick_seq == 1u && kr.outstanding_kicks == 1u);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 1u, &er), CINEBRIDGE_OK);
    CHECK(er.event_count == 0u);

    /* queue-full on outstanding kicks, then disarm cleanup */
    for (i = 0; i < 15; i++) {
        CHECK_STATUS(op_kick(ops, c1, irq1, (uint64_t)(0x100 + i), CINEBRIDGE_KICK_MTX_DOORBELL,
                             0u, 0u, NULL), CINEBRIDGE_OK);
    }
    CHECK_STATUS(op_kick(ops, c1, irq1, 0x999u, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, NULL),
                 CINEBRIDGE_ERR_QUEUE_FULL);
    CHECK_STATUS(op_irq_disarm(ops, c1, irq1, &ird), CINEBRIDGE_OK);
    CHECK(ird.dropped_events == 0u);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_irqs == 0u); /* c2 irq was swept by the panic reset above */

    /* kick IO fault -> FAULTED, then reset recovers */
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            64u, &ir), CINEBRIDGE_OK);
    irq1 = ir.irq_handle;
    CHECK_STATUS(cinebridge_host_sim_set_fault(h, CINEBRIDGE_SIM_FAULT_KICK_IO), CINEBRIDGE_OK);
    CHECK_STATUS(op_kick(ops, c1, irq1, 0x4444ULL, CINEBRIDGE_KICK_MTX_DOORBELL, 0u, 0u, &kr),
                 CINEBRIDGE_ERR_IO);
    CHECK(kr.hdr.failed_stage == (uint32_t)CINEBRIDGE_STAGE_PROGRAM);
    CHECK(kr.kick_seq == 0u);
    CHECK_STATUS(op_dma_alloc(ops, c1, 16384u, 0u, 0u, NULL), CINEBRIDGE_ERR_FAULTED);
    CHECK_STATUS(op_device(ops, c1, CINEBRIDGE_DEVICE_ACT_RESET, 0u, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            64u, &ir), CINEBRIDGE_OK);
    CHECK_STATUS(op_kick(ops, c1, ir.irq_handle, 0x5555ULL, CINEBRIDGE_KICK_MTX_DOORBELL,
                         0u, 1u, &kr), CINEBRIDGE_OK);
    CHECK(kr.kick_seq == 1u);
    CHECK_STATUS(op_close(ops, c1, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_close(ops, c2, NULL), CINEBRIDGE_OK);
    teardown_host(h);
}

static void test_close_destroy_and_leaks(void)
{
    cinebridge_host_t *h = NULL;
    const cinebridge_ops *ops = NULL;
    uint64_t c1 = 0u, c2 = 0u;
    uint32_t t1 = 0u, t2 = 0u;
    cinebridge_dma_alloc_resp a1, a2;
    cinebridge_dma_map_resp m1, m2;
    cinebridge_surface_map_resp s1, s2;
    cinebridge_irq_arm_resp ir;
    cinebridge_mtx_kick_resp kr;
    cinebridge_close_resp cr;
    cinebridge_host_leak_report lr;
    cinebridge_host_destroy_report dr;
    uint64_t b1, b2, dm1, dm2, sm1, sm2, irq1;
    printf("[test] close teardown, isolation, destroy auto-cleanup, leak detection\n");

    setup_powered(&h, &ops, &c1, &c2, &t1, &t2);
    (void)t1; (void)t2;
    CHECK_STATUS(op_dma_alloc(ops, c1, 32768u, 0u, 0u, &a1), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_alloc(ops, c2, 16384u, 0u, 0u, &a2), CINEBRIDGE_OK);
    b1 = a1.buffer_handle; b2 = a2.buffer_handle;
    CHECK_STATUS(op_dma_map(ops, c1, b1, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, &m1), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_map(ops, c2, b2, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, &m2), CINEBRIDGE_OK);
    dm1 = m1.mapping_handle; dm2 = m2.mapping_handle;
    CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, &s1), CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_map(ops, c2, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, &s2), CINEBRIDGE_OK);
    sm1 = s1.mapping_handle; sm2 = s2.mapping_handle;
    CHECK_STATUS(op_irq_arm(ops, c1, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            64u, &ir), CINEBRIDGE_OK);
    irq1 = ir.irq_handle;
    CHECK_STATUS(op_kick(ops, c1, irq1, 0xabcdefULL, CINEBRIDGE_KICK_MTX_DOORBELL,
                         CINEBRIDGE_KICK_FLAG_EXPECT_COMPLETION, 0u, &kr), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_fw_message(h, irq1, kr.kick_seq, 0xC0u, 0u, 0u,
                                                       CINEBRIDGE_IRQ_BIT20), CINEBRIDGE_OK);

    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_clients == 2u && lr.active_dma_buffers == 2u &&
          lr.active_dma_maps == 2u && lr.active_surface_maps == 2u &&
          lr.active_irqs == 1u);
    CHECK(lr.shim_dma_blocks == 2u && lr.shim_iova_ranges == 4u &&
          lr.shim_surface_pins == 2u);
    CHECK(lr.dma_bytes_in_use == 49152u && lr.iova_bytes_in_use == 81920u + 65536u);
    CHECK(lr.live_resource_count == 17u);

    /* close c1 tears down only c1 */
    CHECK_STATUS(op_close(ops, c1, &cr), CINEBRIDGE_OK);
    CHECK(cr.dma_buffers_freed == 1u && cr.surface_maps_unmapped == 1u);
    CHECK(cr.irqs_disarmed == 1u && cr.events_discarded == 1u);
    CHECK_STATUS(op_close(ops, c1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_dma_unmap(ops, c1, dm1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_dma_free(ops, c1, b1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_surface_unmap(ops, c1, sm1, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(op_dequeue(ops, c1, irq1, 1u, NULL), CINEBRIDGE_ERR_STALE_HANDLE);
    CHECK_STATUS(cinebridge_host_query_leaks(h, &lr), CINEBRIDGE_OK);
    CHECK(lr.active_clients == 1u && lr.active_dma_buffers == 1u &&
          lr.active_dma_maps == 1u && lr.active_surface_maps == 1u &&
          lr.active_irqs == 0u && lr.shim_dma_blocks == 1u &&
          lr.shim_iova_ranges == 2u && lr.shim_surface_pins == 1u);
    /* c2 resources remain valid */
    CHECK_STATUS(op_dma_unmap(ops, c2, dm2, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_free(ops, c2, b2, NULL), CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_unmap(ops, c2, sm2, NULL), CINEBRIDGE_OK);

    /* create more resources for c2 and destroy without closing -> auto cleanup */
    CHECK_STATUS(op_dma_alloc(ops, c2, 16384u, 0u, 0u, &a2), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_map(ops, c2, a2.buffer_handle, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, &m2),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_map(ops, c2, 0x1003u, CINEBRIDGE_MAP_FLAG_READ, &s2), CINEBRIDGE_OK);
    CHECK_STATUS(op_irq_arm(ops, c2, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            64u, &ir), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_sim_inject_irq_status(h, ir.irq_handle, CINEBRIDGE_IRQ_BIT20),
                 CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_destroy(h, &dr), CINEBRIDGE_OK);
    CHECK(dr.clients_closed == 1u);
    CHECK(dr.dma_buffers_freed == 1u && dr.dma_maps_freed == 1u);
    CHECK(dr.surface_maps_freed == 1u && dr.irqs_disarmed == 1u);
    CHECK(dr.events_discarded == 1u);
    CHECK(dr.dma_bytes_freed == 16384u);
    CHECK(dr.shim_dma_blocks_remaining == 0u && dr.shim_iova_ranges_remaining == 0u &&
          dr.shim_surface_pins_remaining == 0u && dr.leaks_detected == 0u);

    /* destroy with two dirty clients: all freed, leak counters zero */
    setup_powered(&h, &ops, &c1, &c2, &t1, &t2);
    CHECK_STATUS(op_dma_alloc(ops, c1, 32768u, 0u, 0u, &a1), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_map(ops, c1, a1.buffer_handle, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, &m1),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_alloc(ops, c2, 16384u, 0u, 0u, &a2), CINEBRIDGE_OK);
    CHECK_STATUS(op_dma_map(ops, c2, a2.buffer_handle, 0u, 0u, CINEBRIDGE_MAP_FLAG_READ, &m2),
                 CINEBRIDGE_OK);
    CHECK_STATUS(op_surface_map(ops, c1, 0x1002u, CINEBRIDGE_MAP_FLAG_READ, &s1), CINEBRIDGE_OK);
    CHECK_STATUS(op_irq_arm(ops, c2, CINEBRIDGE_IRQ_MODE_QUEUE_ONLY, CINEBRIDGE_IRQ_BIT20,
                            32u, &ir), CINEBRIDGE_OK);
    CHECK_STATUS(op_kick(ops, c2, ir.irq_handle, 0x99ULL, CINEBRIDGE_KICK_FW_START,
                         0u, 0u, &kr), CINEBRIDGE_OK);
    CHECK_STATUS(cinebridge_host_destroy(h, &dr), CINEBRIDGE_OK);
    CHECK(dr.clients_closed == 2u && dr.dma_buffers_freed == 2u && dr.dma_maps_freed == 2u);
    CHECK(dr.surface_maps_freed == 1u && dr.irqs_disarmed == 1u && dr.events_discarded == 0u);
    CHECK(dr.dma_bytes_freed == 49152u && dr.leaks_detected == 0u);
    CHECK(dr.shim_dma_blocks_remaining == 0u && dr.shim_iova_ranges_remaining == 0u &&
          dr.shim_surface_pins_remaining == 0u);

    /* misc sim APIs: fault mask validation, mmio read errors */
    setup_powered(&h, &ops, &c1, &c2, &t1, &t2);
    CHECK_STATUS(cinebridge_host_sim_set_fault(h, 0x80000000u), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    CHECK_STATUS(cinebridge_host_sim_set_fault(NULL, 0u), CINEBRIDGE_ERR_INVALID_ARGUMENT);
    {
        uint32_t tmp = 0u;
        CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x88u, NULL),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK_STATUS(cinebridge_host_sim_read_mmio(NULL, 0x88u, &tmp),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x89u, &tmp),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
        CHECK_STATUS(cinebridge_host_sim_read_mmio(h, 0x4000u, &tmp),
                     CINEBRIDGE_ERR_INVALID_ARGUMENT);
    }
    teardown_host(h);
}

int main(void)
{
    printf("cinebridge host bridge test (HOST-ONLY SIMULATION; single-threaded)\n");
    test_config_and_create();
    test_direct_call_and_pointer_validation();
    test_device_lifecycle();
    test_dma_boundaries_and_errors();
    test_surface_lifecycle_and_rollback();
    test_irq_kick_events_overflow_stale();
    test_close_destroy_and_leaks();
    printf("concurrency: single-threaded host simulation only; no concurrent access is supported or tested\n");
    printf("cinebridge host bridge test: %d checks, %d failures -> %s\n",
           g_checks, g_fails, (g_fails == 0) ? "PASS" : "FAIL");
    return (g_fails == 0) ? 0 : 1;
}
