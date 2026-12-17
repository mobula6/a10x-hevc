/* SPDX-License-Identifier: MIT */
/*
 * chevc_null_backend.h -- disabled/null backend for the HW_UNAVAILABLE path.
 *
 * ADDITIVE PHASE-2 PUBLIC HEADER (new file; does not alter frozen headers).
 *
 * The null backend implements the frozen chevc_backend vtable in
 * cinehevc_backend.h and represents an absent D5500 hardware path:
 *
 *   - get_capabilities() reports frame_origin = CHEVC_FRAME_ORIGIN_D5500_HARDWARE,
 *     cap_flags = CHEVC_CAP_HW_DECODE | CHEVC_CAP_FIRMWARE_LOAD |
 *     CHEVC_CAP_CANCEL | CHEVC_CAP_RESET, requires_firmware = 1, device_id = 0,
 *     name = "null" -- i.e. a hardware backend whose device is not present.
 *   - init() ALWAYS returns CHEVC_ERR_HW_UNAVAILABLE.
 *   - Every other operation fails closed (CHEVC_ERR_HW_UNAVAILABLE,
 *     CHEVC_ERR_NOT_IMPLEMENTED or CHEVC_ERR_NOT_FOUND).  It never produces a
 *     buffer, a surface, a completion or a frame.
 *
 * Purpose: prove the fail-closed hardware-unavailable path.  A session that
 * requests real D5500 hardware
 *     cfg.allowed_origins_mask = CHEVC_ORIGIN_MASK_D5500_HARDWARE;
 *     cfg.required_caps       = CHEVC_CAP_HW_DECODE;
 * with this backend fails inside chevc_session_create() with
 * CHEVC_ERR_HW_UNAVAILABLE.  It is NOT a mock and must never be presented as
 * real hardware decoding.
 *
 * The returned pointer references static storage with static lifetime; callers
 * must not free it and ops->destroy() is a no-op.
 */

#ifndef CINEHEVC_CHEVC_NULL_BACKEND_H
#define CINEHEVC_CHEVC_NULL_BACKEND_H

#include "cinehevc_backend.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef CHEVC_API
#define CHEVC_API
#endif

/* Returns the process-wide static disabled backend descriptor (never NULL). */
CHEVC_API const chevc_backend *chevc_null_backend_get(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CINEHEVC_CHEVC_NULL_BACKEND_H */
