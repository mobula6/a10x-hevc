/* SPDX-License-Identifier: MIT */
/*
 * chevc_dpb.c -- Host DPB / RPS state machine (backend-agnostic, H.265
 * C.5.2-style reference marking and output bumping).
 *
 * The DPB tracks decoded-picture bookkeeping only: it never decodes pixels
 * and never touches backend memory.  Surfaces are identified by opaque
 * surface_id values supplied by the session.
 */
#include <stdlib.h>
#include <string.h>

#include "chevc_internal.h"

static void dpb_slot_clear(chevc_dpb_slot_int *s);

void chevc_dpb_set_reorder(chevc_dpb *dpb, uint32_t max_num_reorder_pics)
{
    if (dpb != NULL)
        dpb->max_num_reorder_pics = max_num_reorder_pics;
}

void chevc_dpb_abort_reservation(chevc_dpb *dpb, uint32_t slot_index)
{
    if (dpb == NULL || slot_index >= dpb->max_surfaces || slot_index >= CHEVC_MAX_SURFACES)
        return;
    if (dpb->slots[slot_index].in_use && !dpb->slots[slot_index].decoded)
        dpb_slot_clear(&dpb->slots[slot_index]);
}

static void dpb_slot_clear(chevc_dpb_slot_int *s)
{
    memset(s, 0, sizeof(*s));
}

/* Free slots that no longer serve a reference or output duty. */
static void dpb_gc(chevc_dpb *dpb)
{
    uint32_t i;

    for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
        chevc_dpb_slot_int *s = &dpb->slots[i];

        if (!s->in_use || !s->decoded)
            continue;
        if (s->is_reference)
            continue;
        if (!s->needed_for_output || s->output_skipped || s->output_done)
            dpb_slot_clear(s);
    }
}

static uint64_t dpb_make_display_key(uint32_t display_epoch, int32_t poc)
{
    uint32_t biased = ((uint32_t)poc) ^ 0x80000000u;
    return ((uint64_t)display_epoch << 32) | (uint64_t)biased;
}

chevc_status chevc_dpb_create(const chevc_dpb_config *config, chevc_dpb **out_dpb)
{
    chevc_dpb *dpb;
    uint32_t max_dpb = CHEVC_MAX_DPB_PICTURES;
    uint32_t max_surf = CHEVC_MAX_SURFACES;
    uint32_t reorder = 0;

    if (out_dpb == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    *out_dpb = NULL;
    if (config != NULL) {
        if (config->struct_size != 0u && config->struct_size != (uint32_t)sizeof(*config))
            return CHEVC_ERR_INVALID_ARGUMENT;
        if (config->flags != 0u)
            return CHEVC_ERR_INVALID_ARGUMENT;
        if (config->max_dpb_pictures != 0u)
            max_dpb = config->max_dpb_pictures;
        if (config->max_surfaces != 0u)
            max_surf = config->max_surfaces;
        reorder = config->max_num_reorder_pics;
    }
    if (max_dpb > CHEVC_MAX_SURFACES || max_surf > CHEVC_MAX_SURFACES ||
        max_dpb == 0u || max_surf == 0u || max_dpb > max_surf)
        return CHEVC_ERR_INVALID_ARGUMENT;
    dpb = (chevc_dpb *)calloc(1u, sizeof(*dpb));
    if (dpb == NULL)
        return CHEVC_ERR_NO_MEMORY;
    dpb->max_dpb_pictures = max_dpb;
    dpb->max_surfaces = max_surf;
    dpb->max_num_reorder_pics = reorder;
    dpb->epoch = 0;
    dpb->display_epoch = 0;
    dpb->has_last_output = 0;
    dpb->last_output_poc = 0;
    dpb->next_decode_seq = 0;
    *out_dpb = dpb;
    return CHEVC_OK;
}

void chevc_dpb_destroy(chevc_dpb *dpb)
{
    free(dpb);
}

chevc_status chevc_dpb_reset(chevc_dpb *dpb)
{
    uint32_t i;

    if (dpb == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    for (i = 0; i < CHEVC_MAX_SURFACES; i++)
        dpb_slot_clear(&dpb->slots[i]);
    dpb->epoch++;
    dpb->display_epoch = 0;
    dpb->has_last_output = 0;
    dpb->last_output_poc = 0;
    dpb->next_decode_seq = 0;
    return CHEVC_OK;
}

static chevc_dpb_slot_int *dpb_find_poc(chevc_dpb *dpb, int64_t target_poc)
{
    uint32_t i;
    chevc_dpb_slot_int *best = NULL;

    for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
        chevc_dpb_slot_int *s = &dpb->slots[i];

        if (!s->in_use || !s->decoded || (int64_t)s->poc != target_poc)
            continue;
        /* Prefer the most recently decoded match (handles POC reuse after an
         * IDR/POC reset while an older same-POC picture is still pending). */
        if (best == NULL || s->decode_seq > best->decode_seq)
            best = s;
    }
    return best;
}

chevc_status chevc_dpb_begin_picture(chevc_dpb *dpb, const chevc_dpb_picture_req *request,
                                     uint32_t *out_slot_index)
{
    uint32_t i;
    uint32_t in_use = 0;
    int free_idx = -1;
    int reset_epoch = 0;
    chevc_dpb_slot_int *s;

    if (dpb == NULL || request == NULL || out_slot_index == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (request->struct_size != (uint32_t)sizeof(*request))
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (request->surface_id == 0u)
        return CHEVC_ERR_INVALID_ARGUMENT;

    dpb_gc(dpb);

    if (request->is_idr || request->is_bla) {
        for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
            if (dpb->slots[i].in_use && dpb->slots[i].is_reference)
                dpb->slots[i].is_reference = 0;
        }
        dpb_gc(dpb);
        /* Any older in-use picture precedes this IDR/BLA in display order. */
        for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
            if (dpb->slots[i].in_use) {
                reset_epoch = 1;
                break;
            }
        }
    }
    if (request->no_output_of_prior_pics_flag) {
        for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
            chevc_dpb_slot_int *o = &dpb->slots[i];
            if (o->in_use && o->needed_for_output && !o->output_emitted && !o->output_done)
                o->output_skipped = 1;
        }
        dpb_gc(dpb);
    }

    for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
        if (dpb->slots[i].in_use)
            in_use++;
        else if (free_idx < 0)
            free_idx = (int)i;
    }
    if (in_use >= dpb->max_dpb_pictures || free_idx < 0)
        return CHEVC_ERR_LIMIT_EXCEEDED;

    if (reset_epoch) {
        if (dpb->display_epoch == 0xFFFFFFFFu)
            return CHEVC_ERR_STATE;
        dpb->display_epoch++;
    }
    s = &dpb->slots[free_idx];
    dpb_slot_clear(s);
    s->in_use = 1;
    s->decoded = 0;
    s->is_reference = request->is_reference ? 1u : 0u;
    s->needed_for_output = (request->needed_for_output && request->output_flag) ? 1u : 0u;
    s->output_skipped = 0;
    s->output_emitted = 0;
    s->output_done = 0;
    s->is_idr = request->is_idr ? 1u : 0u;
    s->is_irap = request->is_irap ? 1u : 0u;
    s->surface_id = request->surface_id;
    s->task_id = request->task_id;
    s->nal_unit_type = request->nal_unit_type;
    s->epoch = dpb->epoch;
    s->poc = request->poc;
    s->decode_seq = dpb->next_decode_seq++;
    s->display_key = dpb_make_display_key(dpb->display_epoch, request->poc);
    *out_slot_index = (uint32_t)free_idx;
    return CHEVC_OK;
}

chevc_status chevc_dpb_mark_decoded(chevc_dpb *dpb, uint32_t slot_index)
{
    chevc_dpb_slot_int *s;

    if (dpb == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (slot_index >= dpb->max_surfaces || slot_index >= CHEVC_MAX_SURFACES)
        return CHEVC_ERR_NOT_FOUND;
    s = &dpb->slots[slot_index];
    if (!s->in_use)
        return CHEVC_ERR_NOT_FOUND;
    s->decoded = 1;
    dpb_gc(dpb);
    return CHEVC_OK;
}

chevc_status chevc_dpb_apply_rps(chevc_dpb *dpb, int32_t current_poc, const chevc_rps *rps)
{
    uint32_t i;
    uint32_t pass;

    if (dpb == NULL || rps == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (rps->num_negative_pics > CHEVC_MAX_RPS_PICS || rps->num_positive_pics > CHEVC_MAX_RPS_PICS)
        return CHEVC_ERR_LIMIT_EXCEEDED;
    if (rps->num_delta_pocs != rps->num_negative_pics + rps->num_positive_pics)
        return CHEVC_ERR_INVALID_ARGUMENT;

    dpb_gc(dpb);

    /* Pass 1: validate that every used reference exists and is decoded. */
    for (pass = 0; pass < 2u; pass++) {
        uint32_t n = (pass == 0u) ? rps->num_negative_pics : rps->num_positive_pics;
        const chevc_rps_entry *arr = (pass == 0u) ? rps->negative : rps->positive;

        for (i = 0; i < n; i++) {
            int64_t target;
            if (!arr[i].used_by_curr_pic)
                continue;
            target = (int64_t)current_poc + (int64_t)arr[i].delta_poc;
            if (target < INT32_MIN || target > INT32_MAX)
                return CHEVC_ERR_STATE;
            if (dpb_find_poc(dpb, target) == NULL)
                return CHEVC_ERR_STATE; /* missing reference picture: fail-closed */
        }
    }
    /* Pass 2: every picture listed in the RPS stays a reference picture.
     * used_by_curr_pic only says whether it is used by the current picture
     * (RefPicList); used_by_curr_pic == 0 entries are "follow" reference
     * pictures that remain in the DPB for later pictures in decoding order. */
    for (pass = 0; pass < 2u; pass++) {
        uint32_t n = (pass == 0u) ? rps->num_negative_pics : rps->num_positive_pics;
        const chevc_rps_entry *arr = (pass == 0u) ? rps->negative : rps->positive;

        for (i = 0; i < n; i++) {
            int64_t target = (int64_t)current_poc + (int64_t)arr[i].delta_poc;
            chevc_dpb_slot_int *s;

            if (target < INT32_MIN || target > INT32_MAX)
                continue;
            s = dpb_find_poc(dpb, target);
            if (s == NULL)
                continue;
            s->is_reference = 1u;
        }
    }
    /* Pass 3: older decoded reference pictures that are not part of the
     * current RPS are no longer reference pictures (H.265 RPS-based
     * reference picture marking).  The current picture (poc == current_poc)
     * and undecoded slots are left untouched. */
    for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
        chevc_dpb_slot_int *s = &dpb->slots[i];
        int in_rps = 0;

        if (!s->in_use || !s->decoded || !s->is_reference)
            continue;
        if (s->poc == current_poc)
            continue;
        for (pass = 0; pass < 2u && !in_rps; pass++) {
            uint32_t n = (pass == 0u) ? rps->num_negative_pics : rps->num_positive_pics;
            const chevc_rps_entry *arr = (pass == 0u) ? rps->negative : rps->positive;
            uint32_t j;
            for (j = 0; j < n; j++) {
                int64_t target = (int64_t)current_poc + (int64_t)arr[j].delta_poc;
                if (target == (int64_t)s->poc) {
                    in_rps = 1;
                    break;
                }
            }
        }
        if (!in_rps)
            s->is_reference = 0;
    }
    dpb_gc(dpb);
    return CHEVC_OK;
}

chevc_status chevc_dpb_next_output(chevc_dpb *dpb, uint32_t flush, chevc_dpb_output *out_output)
{
    uint32_t i;
    chevc_dpb_slot_int *cand = NULL;
    uint32_t n_ready_out = 0;
    uint32_t in_use = 0;
    int earlier_undecoded = 0;
    int can_emit = 0;

    if (dpb == NULL || out_output == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;

    dpb_gc(dpb);
    for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
        chevc_dpb_slot_int *s = &dpb->slots[i];

        if (!s->in_use)
            continue;
        in_use++;
        if (s->decoded && s->needed_for_output && !s->output_skipped && !s->output_emitted) {
            n_ready_out++;
            if (cand == NULL || s->display_key < cand->display_key)
                cand = s;
        }
    }
    if (cand == NULL) {
        if (flush != 0u) {
            memset(out_output, 0, sizeof(*out_output));
            out_output->struct_size = (uint32_t)sizeof(*out_output);
            return CHEVC_END_OF_STREAM;
        }
        return CHEVC_AGAIN;
    }
    /* Wait for an earlier-display-order picture that is still being decoded. */
    for (i = 0; i < dpb->max_surfaces && i < CHEVC_MAX_SURFACES; i++) {
        chevc_dpb_slot_int *s = &dpb->slots[i];

        if (s->in_use && !s->decoded && s->needed_for_output && !s->output_skipped &&
            s->display_key < cand->display_key) {
            earlier_undecoded = 1;
            break;
        }
    }
    if (flush != 0u) {
        can_emit = 1;
    } else if (!earlier_undecoded) {
        if (n_ready_out > dpb->max_num_reorder_pics)
            can_emit = 1;
        else if (in_use >= dpb->max_dpb_pictures)
            can_emit = 1;
    }
    if (!can_emit)
        return CHEVC_AGAIN;

    cand->output_emitted = 1;
    dpb->has_last_output = 1;
    dpb->last_output_poc = cand->poc;

    {
        uint32_t slot_index = 0;
        for (slot_index = 0; slot_index < dpb->max_surfaces && slot_index < CHEVC_MAX_SURFACES;
             slot_index++) {
            if (&dpb->slots[slot_index] == cand)
                break;
        }
        memset(out_output, 0, sizeof(*out_output));
        out_output->struct_size = (uint32_t)sizeof(*out_output);
        out_output->slot_index = slot_index;
    }
    out_output->surface_id = cand->surface_id;
    out_output->task_id = cand->task_id;
    out_output->poc = cand->poc;
    out_output->flags = (flush != 0u) ? CHEVC_DPB_OUTPUT_FLAG_EOS_FLUSH : 0u;
    return CHEVC_OK;
}

chevc_status chevc_dpb_release_output(chevc_dpb *dpb, uint32_t slot_index)
{
    chevc_dpb_slot_int *s;

    if (dpb == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    if (slot_index >= dpb->max_surfaces || slot_index >= CHEVC_MAX_SURFACES)
        return CHEVC_ERR_NOT_FOUND;
    s = &dpb->slots[slot_index];
    if (!s->in_use)
        return CHEVC_ERR_NOT_FOUND;
    if (!s->output_emitted)
        return CHEVC_ERR_STATE;
    s->output_done = 1;
    dpb_gc(dpb);
    return CHEVC_OK;
}

chevc_status chevc_dpb_get_state(const chevc_dpb *dpb, chevc_dpb_state *out_state)
{
    uint32_t i;
    uint32_t in_use = 0, refs = 0, need_out = 0;

    if (dpb == NULL || out_state == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    memset(out_state, 0, sizeof(*out_state));
    out_state->struct_size = (uint32_t)sizeof(*out_state);
    out_state->capacity_slots = dpb->max_surfaces;
    out_state->max_dpb_pictures = dpb->max_dpb_pictures;
    out_state->max_num_reorder_pics = dpb->max_num_reorder_pics;
    out_state->has_last_output_poc = (uint32_t)dpb->has_last_output;
    out_state->last_output_poc = dpb->last_output_poc;
    out_state->epoch = dpb->epoch;
    for (i = 0; i < CHEVC_MAX_SURFACES; i++) {
        const chevc_dpb_slot_int *s = &dpb->slots[i];
        chevc_dpb_slot_info *o = &out_state->slots[i];

        o->slot_index = i;
        o->surface_id = s->surface_id;
        o->task_id = s->task_id;
        o->poc = s->poc;
        o->nal_unit_type = s->nal_unit_type;
        o->in_use = s->in_use;
        o->decoded = s->decoded;
        o->is_reference = s->is_reference;
        o->needed_for_output = s->needed_for_output;
        o->output_done = s->output_done;
        o->output_skipped = s->output_skipped;
        o->is_idr = s->is_idr;
        o->is_irap = s->is_irap;
        o->epoch = s->epoch;
        if (s->in_use) {
            in_use++;
            if (s->is_reference)
                refs++;
            if (s->needed_for_output && !s->output_done && !s->output_skipped)
                need_out++;
        }
    }
    out_state->num_in_use = in_use;
    out_state->num_references = refs;
    out_state->num_needed_for_output = need_out;
    return CHEVC_OK;
}
