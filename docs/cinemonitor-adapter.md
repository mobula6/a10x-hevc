# CineMonitor adapter layer

CineMonitor is an iPad Pro 10.5 (iOS 10.3.3) monitor client for a Blackmagic
Camera Remote Camera stream. Its v0.4.4 baseline uses FFmpeg 7.1.1 (NEON, `-O2`)
for HEVC, which handles 1080p60 while recording; that part stays as it is. The
files in `src/integration/` are a host-side adapter skeleton for a future
D5500 path. They do not touch the CineMonitor source tree or the v0.4.4 build.

The design goal is simple: when there is no hardware decoder, the app must say
so and keep using FFmpeg. An experimental backend can be plugged in behind
explicit flags without changing the default behavior.

## Files

| file | role |
| :--- | :--- |
| `src/integration/cine_monitor_adapter.h` | public adapter structs, enums, function declarations |
| `src/integration/cine_monitor_adapter.c` | backend selection, capability probe, fallback, truth guard, diagnostics |
| `tests/integration/test_adapter_stub.c` | stub-backend unit tests, 127 checks |
| `tests/integration/test_e2e_host_mock.c` | Host + Mock + adapter end-to-end, 160 checks |
| `tests/integration/repro_host_error_path_leak.c` | standalone leak reproducer for HOST-1 |

## State machine

- `CHEVC_CM_BACKEND_AUTO` selects a backend from what is configured.
  - Default config flags are 0. With no hardware backend compiled in, the
    result is `UNAVAILABLE` / `CHEVC_CM_REASON_NOT_BUILT`.
  - Requesting `CHEVC_CM_BACKEND_D5500_HW` without
    `CHEVC_CM_FLAG_ALLOW_HW_ACTIVE` yields `UNAVAILABLE` /
    `EXPERIMENT_LOCKED`.
  - A backend handle without `CHEVC_CAP_HW_DECODE` yields
    `CHEVC_CM_REASON_CAPABILITY_MISSING`.
  - A session that fails with `CHEVC_ERR_HW_UNAVAILABLE` yields
    `UNAVAILABLE` / `HW_UNAVAILABLE`.
- `CHEVC_CM_BACKEND_MOCK` requires `CHEVC_CM_FLAG_MOCK_TEST_MODE`. It is
  always reported as `MOCK`, `is_simulation = 1`; it cannot reach `ACTIVE`
  hardware state.
- `CHEVC_CM_BACKEND_FFMPEG_NEON` selects the existing software path without
  instantiating a `chevc_backend`; if software fallback is disallowed the
  adapter reports `SOFTWARE_UNAVAILABLE`.
- Hardware-active requires all of: explicit `ALLOW_HW_ACTIVE` in an approved
  experiment build, a created session with `allowed_origins_mask =
  D5500_HARDWARE` and `required_caps = HW_DECODE`, and a delivered frame with
  origin `D5500_HARDWARE`. Until those hold, `ACTIVE_D5500_HW` is never set.
- Errors and timeouts move through `handle_error()`: continue, recover,
  fallback to software, or fail. The software fallback callback carries a
  reason and an epoch counter so late callbacks from an earlier session can
  be discarded.

The adapter keeps a window of recent stats (`reset_window`, `get_stats`,
`apply_session_stats`) for diagnostics: frames in/out, dropped, error
reasons, fallback count, last error code.

## Truth guard

Text helpers (`describe_codec_path`, `describe_badge`, `format_diag`) and
`text_is_truthful()` keep user-visible labels tied to state. They never emit
"HW Decoder Active" style text unless the hardware-active conditions above
hold. The tests exhaustively check the generated text for 896 state/reason
combinations.

Frame output uses host placeholder descriptors
(`surface_backing = HOST_PLACEHOLDER`, `is_placeholder = 1`, `zero_copy = 0`).
No CVPixelBuffer, IOSurface or Metal texture is created on the host. The two
sink kinds exist so a future backend can target the same callbacks the app
already uses: NV12 (`420v`) CVPixelBuffer and 3-plane YUV420P.

## Tests

```sh
python3 -I tests/integration/run_tests.py
```

Latest clean-tree results:

- adapter stub: 127 checks, strict and ASan+UBSan clean
- Host + Mock + adapter e2e: 160 checks, strict and ASan+UBSan clean
- sample manifest check: 5 samples
- VideoToolbox repeatability baseline: 3 runs re-decoded on this host
- FFmpeg 4.4 software reference: 4 runs / 102 frames (live re-decode runs when
  `A10X_FFMPEG=/path/to/ffmpeg` with the recorded SHA-256 is set; otherwise
  that item is `NOT RUN`)
- summary with FFmpeg live check: `13 PASS, 0 FAIL, 0 SKIP`; without the
  external binary: `12 PASS, 0 FAIL, 1 NOT RUN`

The e2e test drives the real host library and mock backend through the
adapter. A 1080p task uses 5 × 1920 × 1080 = 15,552,000 bytes of modeled
output buffers; after fault/recover, `live_surfaces` and `live_buffers` return
to zero.

## Not done here

- No real hardware backend, no real IOSurface/Metal zero-copy, no CineMonitor
  binary changes.
- The adapter is prepared for a backend that will deliver
  `CHEVC_FRAME_ORIGIN_D5500_HARDWARE`; how that backend maps D5500 output
  into a CVPixelBuffer is part of the device bring-up work.
- CineMonitor's actual frame callbacks and telemetry fields are described in
  comments in the adapter header; wiring them into the app is a later,
  separate change.
