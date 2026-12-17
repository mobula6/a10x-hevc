/* SPDX-License-Identifier: MIT */
/*
 * test_dpb.c -- Host DPB / RPS state machine unit tests (standalone,
 * backend-agnostic).  Expected orders follow H.265 C.5.2 bumping and the
 * documented phase-1 contract.
 */
#include "test_util.h"

static chevc_status dpb_begin_full(chevc_dpb *dpb, uint32_t sid, int32_t poc, int is_idr,
                                   int is_irap, int is_bla, int no_out, int is_ref, int output_flag,
                                   uint32_t *slot)
{
    chevc_dpb_picture_req req;
    memset(&req, 0, sizeof(req));
    req.struct_size = (uint32_t)sizeof(req);
    req.surface_id = sid;
    req.task_id = sid;
    req.poc = poc;
    req.nal_unit_type = is_idr ? 20u : (is_bla ? 16u : 1u);
    req.is_idr = (uint8_t)(is_idr ? 1 : 0);
    req.is_irap = (uint8_t)((is_idr || is_irap || is_bla) ? 1 : 0);
    req.is_bla = (uint8_t)(is_bla ? 1 : 0);
    req.is_cra = 0;
    req.no_output_of_prior_pics_flag = (uint8_t)(no_out ? 1 : 0);
    req.is_reference = (uint8_t)(is_ref ? 1 : 0);
    req.needed_for_output = (uint8_t)(output_flag ? 1 : 0);
    req.output_flag = (uint8_t)(output_flag ? 1 : 0);
    return chevc_dpb_begin_picture(dpb, &req, slot);
}

static void test_dpb_output_order_and_bump(void)
{
    chevc_dpb_config cfg;
    chevc_dpb *dpb = NULL;
    chevc_dpb_output o;
    chevc_dpb_state st;
    uint32_t slot = 0;
    int cycle;
    /* decode order: 0(IDR,ref), 2(ref), 1(nonref), 5(ref), 4(ref), 3(nonref) */
    const int32_t decode_pocs[6] = {0, 2, 1, 5, 4, 3};
    const int is_ref[6] = {1, 1, 0, 1, 1, 0};
    const int32_t decode_order_output[6] = {0, 1, 2, 3, 4, 5};
    int out_idx = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.max_dpb_pictures = 5;
    cfg.max_surfaces = 5;
    cfg.max_num_reorder_pics = 2;
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_OK);
    CHECK(dpb != NULL);
    for (cycle = 0; cycle < 6; cycle++) {
        CHECK_ST(dpb_begin_full(dpb, (uint32_t)(cycle + 1), decode_pocs[cycle], cycle == 0,
                                cycle == 0, 0, 0, is_ref[cycle], 1, &slot), CHEVC_OK);
        CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
        CHECK_ST(chevc_dpb_apply_rps(dpb, decode_pocs[cycle], &(chevc_rps){0}), CHEVC_OK);
        /* bump as many as available */
        for (;;) {
            chevc_status bs = chevc_dpb_next_output(dpb, 0, &o);
            if (bs == CHEVC_AGAIN)
                break;
            CHECK_ST(bs, CHEVC_OK);
            CHECK(out_idx < 6);
            if (out_idx < 6)
                CHECK_EQ_I(o.poc, decode_order_output[out_idx]);
            CHECK_EQ_U(o.flags, 0);
            out_idx++;
            CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
        }
    }
    /* After 3rd decode, poc 0 must have been emitted; after 4th, poc 1, etc.
     * Check exact expected count emitted so far by simulating with trace:
     * here just finish with flush and verify the total order and remaining. */
    for (;;) {
        chevc_status bs = chevc_dpb_next_output(dpb, 1, &o);
        if (bs == CHEVC_END_OF_STREAM)
            break;
        CHECK_ST(bs, CHEVC_OK);
        CHECK(out_idx < 6);
        if (out_idx < 6)
            CHECK_EQ_I(o.poc, decode_order_output[out_idx]);
        CHECK((o.flags & CHEVC_DPB_OUTPUT_FLAG_EOS_FLUSH) != 0u);
        out_idx++;
        CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    }
    CHECK_EQ_U(out_idx, 6);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.capacity_slots, 5);
    CHECK_EQ_U(st.max_dpb_pictures, 5);
    CHECK_EQ_U(st.max_num_reorder_pics, 2);
    chevc_dpb_destroy(dpb);
}

static void test_dpb_exact_bumping_steps(void)
{
    chevc_dpb_config cfg;
    chevc_dpb *dpb = NULL;
    chevc_dpb_output o;
    chevc_dpb_state st;
    uint32_t slot = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.max_dpb_pictures = 6;
    cfg.max_surfaces = 6;
    cfg.max_num_reorder_pics = 2;
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_OK);

    /* decode 0(ref IDR), 2(ref), 1(nonref) */
    CHECK_ST(dpb_begin_full(dpb, 1, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_AGAIN); /* 1 ready <= 2 */
    CHECK_ST(dpb_begin_full(dpb, 2, 2, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_AGAIN); /* 2 ready <= 2 */
    CHECK_ST(dpb_begin_full(dpb, 3, 1, 0, 0, 0, 0, 0, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    /* 3 ready > reorder 2 -> smallest POC (0) emitted */
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 0);
    CHECK_EQ_U(o.surface_id, 1);
    CHECK_EQ_U(o.task_id, 1);
    CHECK_EQ_U(o.flags, 0);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_AGAIN);
    CHECK_ST(chevc_dpb_release_output(dpb, 0), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 3); /* IDR still a reference */
    CHECK_EQ_U(st.num_references, 2);

    /* decode 5(ref): ready {2,1,5} -> emit 1 (non-ref) */
    CHECK_ST(dpb_begin_full(dpb, 4, 5, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 1);
    CHECK_EQ_U(o.surface_id, 3);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 3); /* non-ref emitted/released -> slot freed */
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_AGAIN); /* {2,5} == 2 */

    /* decode 4(ref): ready {2,5,4} -> emit 2 */
    CHECK_ST(dpb_begin_full(dpb, 5, 4, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 2);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_AGAIN);

    /* decode 3(nonref): ready {5,4,3} -> emit 3 */
    CHECK_ST(dpb_begin_full(dpb, 6, 3, 0, 0, 0, 0, 0, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 3);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_AGAIN);

    /* flush emits 4 then 5 in POC order with EOS flag */
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 4);
    CHECK((o.flags & CHEVC_DPB_OUTPUT_FLAG_EOS_FLUSH) != 0u);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 5);
    CHECK((o.flags & CHEVC_DPB_OUTPUT_FLAG_EOS_FLUSH) != 0u);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_END_OF_STREAM);
    chevc_dpb_destroy(dpb);
}

static void test_dpb_rps_marking(void)
{
    chevc_dpb_config cfg;
    chevc_dpb *dpb = NULL, *dpb2 = NULL;
    chevc_dpb_output o;
    chevc_dpb_state st;
    uint32_t slot = 0;
    chevc_rps rps;

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.max_dpb_pictures = 4;
    cfg.max_surfaces = 4;
    cfg.max_num_reorder_pics = 0; /* emit immediately once decoded */
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_OK);

    /* p0 IDR ref, p2 ref, p1 non-ref (B) referencing p0 and p2 */
    CHECK_ST(dpb_begin_full(dpb, 1, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 0);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 2, 2, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 1;
    rps.num_delta_pocs = 1;
    rps.negative[0].delta_poc = -2;
    rps.negative[0].used_by_curr_pic = 1;
    CHECK_ST(chevc_dpb_apply_rps(dpb, 2, &rps), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 2);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);

    CHECK_ST(dpb_begin_full(dpb, 3, 1, 0, 0, 0, 0, 0, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 1;
    rps.num_positive_pics = 1;
    rps.num_delta_pocs = 2;
    rps.negative[0].delta_poc = -1;
    rps.negative[0].used_by_curr_pic = 1;
    rps.positive[0].delta_poc = 1;
    rps.positive[0].used_by_curr_pic = 1;
    CHECK_ST(chevc_dpb_apply_rps(dpb, 1, &rps), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 1);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 2); /* p0, p2 remain references */

    /* p3: RPS { -3 used_by_curr_pic=0 (follow) -> p0, -1 used=1 -> p2 }.
     * Standard H.265 RPS marking: both listed pictures stay references; p0 is
     * a "follow" reference (not used by p3, kept for later pictures). */
    CHECK_ST(dpb_begin_full(dpb, 4, 3, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 2;
    rps.num_delta_pocs = 2;
    rps.negative[0].delta_poc = -3;
    rps.negative[0].used_by_curr_pic = 0; /* p0 follow reference */
    rps.negative[1].delta_poc = -1;
    rps.negative[1].used_by_curr_pic = 1; /* p2 used by p3 */
    CHECK_ST(chevc_dpb_apply_rps(dpb, 3, &rps), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 3);      /* p0, p2, p3 all references */
    CHECK_EQ_U(st.num_references, 3);
    CHECK_EQ_U(st.slots[0].in_use, 1);
    CHECK_EQ_U(st.slots[0].is_reference, 1); /* follow ref kept, NOT cleared */
    CHECK_EQ_U(st.slots[1].in_use, 1);
    CHECK_EQ_U(st.slots[1].is_reference, 1);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 3);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);

    /* p4: RPS { -1 used=1 -> p3 } omits p0 and p2.  Pictures not listed in
     * the current RPS are marked unused for reference (H.265 RPS marking);
     * both are already output_done so their slots are freed. */
    CHECK_ST(dpb_begin_full(dpb, 5, 4, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 1;
    rps.num_delta_pocs = 1;
    rps.negative[0].delta_poc = -1;
    rps.negative[0].used_by_curr_pic = 1; /* p3 */
    CHECK_ST(chevc_dpb_apply_rps(dpb, 4, &rps), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 2); /* p3, p4 */
    CHECK_EQ_U(st.num_references, 2);
    CHECK_EQ_U(st.slots[0].in_use, 0); /* p0 slot freed */
    CHECK_EQ_U(st.slots[1].in_use, 0); /* p2 slot freed */
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 4);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_END_OF_STREAM);

    /* missing used reference -> STATE (before any marking side effects);
     * missing used_by_curr_pic=0 reference is tolerated. */
    CHECK_ST(chevc_dpb_create(&cfg, &dpb2), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb2, 1, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb2, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 1;
    rps.num_delta_pocs = 1;
    rps.negative[0].delta_poc = -3;
    rps.negative[0].used_by_curr_pic = 1; /* target poc 2 missing */
    CHECK_ST(chevc_dpb_apply_rps(dpb2, 5, &rps), CHEVC_ERR_STATE);
    CHECK_ST(chevc_dpb_get_state(dpb2, &st), CHEVC_OK);
    CHECK_EQ_U(st.slots[0].is_reference, 1); /* rejected call changed nothing */
    rps.negative[0].used_by_curr_pic = 0; /* missing follow reference tolerated */
    CHECK_ST(chevc_dpb_apply_rps(dpb2, 5, &rps), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb2, &st), CHEVC_OK);
    CHECK_EQ_U(st.slots[0].is_reference, 0); /* p0 not in RPS -> unused for ref */
    CHECK_EQ_U(st.slots[0].in_use, 1);       /* still needed for output */
    /* invalid RPS argument checks */
    rps.num_delta_pocs = 5; /* inconsistent */
    CHECK_ST(chevc_dpb_apply_rps(dpb2, 5, &rps), CHEVC_ERR_INVALID_ARGUMENT);
    rps.num_negative_pics = 17;
    rps.num_delta_pocs = 17;
    CHECK_ST(chevc_dpb_apply_rps(dpb2, 5, &rps), CHEVC_ERR_LIMIT_EXCEEDED);
    CHECK_ST(chevc_dpb_apply_rps(NULL, 0, &rps), CHEVC_ERR_INVALID_ARGUMENT);
    chevc_dpb_destroy(dpb);
    chevc_dpb_destroy(dpb2);
}

static void test_dpb_idr_bla_reset_and_skip(void)
{
    chevc_dpb_config cfg;
    chevc_dpb *dpb = NULL;
    chevc_dpb_output o;
    chevc_dpb_state st;
    uint32_t slot = 0;
    int got;
    int32_t emitted_poc[8];
    uint32_t emitted_surface[8];

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.max_dpb_pictures = 4;
    cfg.max_surfaces = 4;
    cfg.max_num_reorder_pics = 2;
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_OK);

    /* old epoch: p0 (IDR ref) and p5 (ref), not yet output */
    CHECK_ST(dpb_begin_full(dpb, 1, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 2, 5, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    /* new IDR with no_output_of_prior_pics_flag = 0: old pictures must still
     * be output before the new IDR in display order */
    CHECK_ST(dpb_begin_full(dpb, 3, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    got = 0;
    for (;;) {
        chevc_status bs = chevc_dpb_next_output(dpb, 1, &o);
        if (bs == CHEVC_END_OF_STREAM)
            break;
        CHECK_ST(bs, CHEVC_OK);
        CHECK(got < 8);
        if (got < 8) {
            emitted_poc[got] = o.poc;
            emitted_surface[got] = o.surface_id;
        }
        got++;
        CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    }
    CHECK_EQ_U(got, 3);
    if (got == 3) {
        CHECK_EQ_I(emitted_poc[0], 0);
        CHECK_EQ_U(emitted_surface[0], 1); /* old p0 first */
        CHECK_EQ_I(emitted_poc[1], 5);
        CHECK_EQ_U(emitted_surface[1], 2); /* old p5 second */
        CHECK_EQ_I(emitted_poc[2], 0);
        CHECK_EQ_U(emitted_surface[2], 3); /* new IDR last */
    }
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 1); /* only new IDR (reference) remains */
    CHECK_EQ_U(st.num_references, 1);

    /* IDR with no_output_of_prior_pics_flag = 1 skips old pending outputs */
    CHECK_ST(chevc_dpb_reset(dpb), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 10, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 11, 8, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 12, 0, 1, 1, 0, 1, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 1); /* old refs cleared + skipped + freed */
    CHECK_EQ_U(st.slots[1].in_use, 0); /* old p5 slot freed; slot 0 reused by new IDR */
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 0);
    CHECK_EQ_U(o.surface_id, 12);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_END_OF_STREAM);

    /* BLA clears references like IDR (nal type 16) */
    CHECK_ST(chevc_dpb_reset(dpb), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 20, 0, 0, 1, 1, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 21, 4, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_references, 2);
    CHECK_ST(dpb_begin_full(dpb, 22, 0, 0, 1, 1, 1, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 1); /* old refs cleared by BLA and skipped */
    CHECK_EQ_U(st.num_references, 1);
    chevc_dpb_destroy(dpb);
}

static void test_dpb_capacity_and_errors(void)
{
    chevc_dpb_config cfg;
    chevc_dpb *dpb = NULL;
    chevc_dpb_output o;
    chevc_dpb_state st;
    uint32_t slot = 0;
    chevc_dpb_picture_req req;
    chevc_rps rps;

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.max_dpb_pictures = 3;
    cfg.max_surfaces = 2; /* dpb > surfaces -> INVALID_ARGUMENT */
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_ERR_INVALID_ARGUMENT);
    CHECK(dpb == NULL);
    cfg.max_dpb_pictures = 2;
    cfg.max_surfaces = 2;
    cfg.max_num_reorder_pics = 0;
    cfg.flags = 1;
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_ERR_INVALID_ARGUMENT);
    cfg.flags = 0;
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_OK);
    /* default config (all zero) works */
    {
        chevc_dpb *d2 = NULL;
        chevc_dpb_config z;
        memset(&z, 0, sizeof(z));
        CHECK_ST(chevc_dpb_create(&z, &d2), CHEVC_OK);
        CHECK_ST(chevc_dpb_get_state(d2, &st), CHEVC_OK);
        CHECK_EQ_U(st.capacity_slots, CHEVC_MAX_SURFACES);
        CHECK_EQ_U(st.max_dpb_pictures, CHEVC_MAX_DPB_PICTURES);
        chevc_dpb_destroy(d2);
        CHECK_ST(chevc_dpb_create(NULL, &d2), CHEVC_OK);
        chevc_dpb_destroy(d2);
    }

    CHECK_ST(dpb_begin_full(dpb, 1, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 2, 1, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    /* capacity 2 reached */
    CHECK_ST(dpb_begin_full(dpb, 3, 2, 0, 0, 0, 0, 1, 1, &slot), CHEVC_ERR_LIMIT_EXCEEDED);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 0);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    /* slot still a reference -> still full */
    CHECK_ST(dpb_begin_full(dpb, 3, 2, 0, 0, 0, 0, 1, 1, &slot), CHEVC_ERR_LIMIT_EXCEEDED);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 1;
    rps.num_delta_pocs = 1;
    rps.negative[0].delta_poc = -1;
    rps.negative[0].used_by_curr_pic = 1; /* keep p1; p0 omitted -> unused for ref */
    CHECK_ST(chevc_dpb_apply_rps(dpb, 2, &rps), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 3, 2, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);

    /* invalid arguments */
    memset(&req, 0, sizeof(req));
    req.struct_size = (uint32_t)sizeof(req);
    req.surface_id = 0;
    CHECK_ST(chevc_dpb_begin_picture(dpb, &req, &slot), CHEVC_ERR_INVALID_ARGUMENT);
    req.surface_id = 9;
    req.struct_size = 4;
    CHECK_ST(chevc_dpb_begin_picture(dpb, &req, &slot), CHEVC_ERR_INVALID_ARGUMENT);
    CHECK_ST(chevc_dpb_begin_picture(dpb, NULL, &slot), CHEVC_ERR_INVALID_ARGUMENT);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, 99), CHEVC_ERR_NOT_FOUND);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, 2), CHEVC_ERR_NOT_FOUND); /* index >= max_surfaces */
    CHECK_ST(chevc_dpb_release_output(dpb, 99), CHEVC_ERR_NOT_FOUND);
    /* slot index 0 was freed above; slot 1 is ref p1 never emitted */
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.slots[1].in_use, 1);
    CHECK_EQ_U(st.slots[1].output_done, 0);
    CHECK_ST(chevc_dpb_release_output(dpb, 1), CHEVC_ERR_STATE); /* not emitted */

    /* reset clears everything and bumps epoch */
    {
        uint32_t ep = st.epoch;
        CHECK_ST(chevc_dpb_reset(dpb), CHEVC_OK);
        CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
        CHECK_EQ_U(st.num_in_use, 0);
        CHECK_EQ_U(st.epoch, ep + 1u);
        CHECK_ST(dpb_begin_full(dpb, 7, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
        CHECK_EQ_U(slot, 0);
    }
    chevc_dpb_destroy(dpb);
}

/* H.265 RPS marking with 4 "follow" references like the VideoToolbox 1080p
 * samples (dpb_size = 5, reorder = 0): each picture only lists the previous
 * four pictures; RPS marking before painting the current slot frees the
 * stale reference so a 5-picture DPB never overflows. */
static void test_dpb_rps_sliding_and_capacity(void)
{
    chevc_dpb_config cfg;
    chevc_dpb *dpb = NULL, *dpb2 = NULL;
    chevc_dpb_output o;
    chevc_dpb_state st;
    chevc_rps rps;
    uint32_t slot = 0;
    int k;

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.max_dpb_pictures = 5;
    cfg.max_surfaces = 5;
    cfg.max_num_reorder_pics = 0;
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_OK);
    for (k = 0; k < 8; k++) {
        memset(&rps, 0, sizeof(rps));
        if (k > 0) {
            int n = (k < 4) ? k : 4;
            int i;
            rps.num_negative_pics = (uint32_t)n;
            rps.num_delta_pocs = (uint32_t)n;
            for (i = 0; i < n; i++) {
                rps.negative[i].delta_poc = -(i + 1);
                rps.negative[i].used_by_curr_pic = 1;
            }
        }
        /* RPS marking precedes the current picture's slot reservation */
        CHECK_ST(chevc_dpb_apply_rps(dpb, k, &rps), CHEVC_OK);
        CHECK_ST(dpb_begin_full(dpb, (uint32_t)(k + 1), k, k == 0, k == 0, 0, 0, 1, 1, &slot),
                 CHEVC_OK);
        CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
        CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
        CHECK_EQ_I(o.poc, k);
        CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    }
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 5);      /* last 4 RPS refs + current = dpb_size 5 */
    CHECK_EQ_U(st.num_references, 5);

    /* Without pre-begin RPS marking the same 5-picture DPB is full at the
     * 6th picture; apply_rps releases the stale reference first. */
    CHECK_ST(chevc_dpb_create(&cfg, &dpb2), CHEVC_OK);
    for (k = 0; k < 5; k++) {
        CHECK_ST(dpb_begin_full(dpb2, (uint32_t)(k + 1), k, k == 0, k == 0, 0, 0, 1, 1, &slot),
                 CHEVC_OK);
        CHECK_ST(chevc_dpb_mark_decoded(dpb2, slot), CHEVC_OK);
        CHECK_ST(chevc_dpb_next_output(dpb2, 0, &o), CHEVC_OK);
        CHECK_EQ_I(o.poc, k);
        CHECK_ST(chevc_dpb_release_output(dpb2, o.slot_index), CHEVC_OK);
    }
    CHECK_ST(dpb_begin_full(dpb2, 6, 5, 0, 0, 0, 0, 1, 1, &slot), CHEVC_ERR_LIMIT_EXCEEDED);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 4;
    rps.num_delta_pocs = 4;
    for (k = 0; k < 4; k++) {
        rps.negative[k].delta_poc = -(k + 1);
        rps.negative[k].used_by_curr_pic = 1;
    }
    CHECK_ST(chevc_dpb_apply_rps(dpb2, 5, &rps), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb2, 6, 5, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    chevc_dpb_destroy(dpb);
    chevc_dpb_destroy(dpb2);
}

/* CRA (nal type 21) is IRAP but not IDR/BLA: it keeps DPB references and is
 * not a display-epoch reset.  no_output_of_prior_pics_flag skips pending
 * prior outputs while references stay in the DPB. */
static void test_dpb_cra_semantics(void)
{
    chevc_dpb_config cfg;
    chevc_dpb *dpb = NULL;
    chevc_dpb_output o;
    chevc_dpb_state st;
    chevc_rps rps;
    uint32_t slot = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = (uint32_t)sizeof(cfg);
    cfg.max_dpb_pictures = 4;
    cfg.max_surfaces = 4;
    cfg.max_num_reorder_pics = 2;
    CHECK_ST(chevc_dpb_create(&cfg, &dpb), CHEVC_OK);

    /* p0 IDR ref, p1 ref; both awaiting output (2 <= reorder 2) */
    CHECK_ST(dpb_begin_full(dpb, 1, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 2, 1, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 1;
    rps.num_delta_pocs = 1;
    rps.negative[0].delta_poc = -1;
    rps.negative[0].used_by_curr_pic = 1;
    CHECK_ST(chevc_dpb_apply_rps(dpb, 1, &rps), CHEVC_OK);

    /* CRA poc 2 (not IDR, not BLA), no_output_of_prior_pics_flag = 0 */
    CHECK_ST(dpb_begin_full(dpb, 3, 2, 0, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 2;
    rps.num_delta_pocs = 2;
    rps.negative[0].delta_poc = -1;
    rps.negative[0].used_by_curr_pic = 1;
    rps.negative[1].delta_poc = -2;
    rps.negative[1].used_by_curr_pic = 1;
    CHECK_ST(chevc_dpb_apply_rps(dpb, 2, &rps), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 3);      /* CRA did not clear p0/p1 refs */
    CHECK_EQ_U(st.num_references, 3);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 0);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_AGAIN);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 1);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 2);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_END_OF_STREAM);

    /* CRA with no_output_of_prior_pics_flag = 1 */
    CHECK_ST(chevc_dpb_reset(dpb), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 10, 0, 1, 1, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 11, 1, 0, 0, 0, 0, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 1;
    rps.num_delta_pocs = 1;
    rps.negative[0].delta_poc = -1;
    rps.negative[0].used_by_curr_pic = 1;
    CHECK_ST(chevc_dpb_apply_rps(dpb, 1, &rps), CHEVC_OK);
    CHECK_ST(dpb_begin_full(dpb, 12, 2, 0, 1, 0, 1, 1, 1, &slot), CHEVC_OK);
    CHECK_ST(chevc_dpb_mark_decoded(dpb, slot), CHEVC_OK);
    memset(&rps, 0, sizeof(rps));
    rps.num_negative_pics = 2;
    rps.num_delta_pocs = 2;
    rps.negative[0].delta_poc = -1;
    rps.negative[0].used_by_curr_pic = 1;
    rps.negative[1].delta_poc = -2;
    rps.negative[1].used_by_curr_pic = 1;
    CHECK_ST(chevc_dpb_apply_rps(dpb, 2, &rps), CHEVC_OK);
    CHECK_ST(chevc_dpb_get_state(dpb, &st), CHEVC_OK);
    CHECK_EQ_U(st.num_in_use, 3);      /* old refs kept, their outputs skipped */
    CHECK_EQ_U(st.num_references, 3);
    CHECK_ST(chevc_dpb_next_output(dpb, 0, &o), CHEVC_AGAIN);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_OK);
    CHECK_EQ_I(o.poc, 2);
    CHECK_EQ_U(o.surface_id, 12);
    CHECK((o.flags & CHEVC_DPB_OUTPUT_FLAG_EOS_FLUSH) != 0u);
    CHECK_ST(chevc_dpb_release_output(dpb, o.slot_index), CHEVC_OK);
    CHECK_ST(chevc_dpb_next_output(dpb, 1, &o), CHEVC_END_OF_STREAM);
    chevc_dpb_destroy(dpb);
}

void register_dpb_tests(void)
{
    register_test("dpb_output_order_and_bump", test_dpb_output_order_and_bump);
    register_test("dpb_exact_bumping_steps", test_dpb_exact_bumping_steps);
    register_test("dpb_rps_marking", test_dpb_rps_marking);
    register_test("dpb_idr_bla_reset_skip", test_dpb_idr_bla_reset_and_skip);
    register_test("dpb_capacity_errors", test_dpb_capacity_and_errors);
    register_test("dpb_rps_sliding_and_capacity", test_dpb_rps_sliding_and_capacity);
    register_test("dpb_cra_semantics", test_dpb_cra_semantics);
}
