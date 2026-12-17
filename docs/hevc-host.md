# The C11 HEVC host

`src/cinehevc/` is a small C11 library for the user-space half of a D5500
decoder: framing, parameter sets, slice headers, access units, RPS/DPB state,
hvcC records, and a session state machine that drives a pluggable backend. It
parses bitstreams and schedules work. It does not decode pixels.

The public headers are `include/cinehevc/cinehevc.h`,
`include/cinehevc/cinehevc_backend.h` and
`include/cinehevc/chevc_null_backend.h`. Everything uses fixed-width integers,
compiles as C11 and C++ (extern "C"), and checks every input struct with a
leading `struct_size`.

## Layers

```
host library (src/cinehevc, src/cli)
  framing -> NAL -> VPS/SPS/PPS -> slice header -> AU assembly -> POC
  -> RPS / DPB marking + output order -> session / task queue -> frame refs
        |
        v  chevc_backend_ops (vtable)
backend (null, mock, or a future real implementation)
  firmware metadata / buffers / surfaces / submit / completion / cancel / reset
```

Every frame carries an origin (`MOCK`, `SOFTWARE_REFERENCE`,
`D5500_HARDWARE`, `UNKNOWN`). A backend without `CHEVC_CAP_HW_DECODE` cannot
return `D5500_HARDWARE` frames; a session that requests hardware with no
capable backend fails with `CHEVC_ERR_HW_UNAVAILABLE`. The null backend in
`chevc_null_backend.c` exists to exercise that path.

## Source map

| file | contents |
| :--- | :--- |
| `src/cinehevc/chevc_internal.h` | internal helpers and layout |
| `src/cinehevc/chevc_bits.c` | bit reader, RBSP unescaping |
| `src/cinehevc/chevc_ps.c` | VPS/SPS/PPS parsing and validation |
| `src/cinehevc/chevc_parser.c` | Annex B / length-prefix framing, NAL headers, slice segment headers, AU assembly, POC |
| `src/cinehevc/chevc_dpb.c` | RPS resolution, DPB marking, output order, bumping |
| `src/cinehevc/chevc_hvcc.c` | hvcC import and construction from parameter sets |
| `src/cinehevc/chevc_session.c` | session state machine, task queue, frame lifecycle, timeout/cancel/recovery |
| `src/cinehevc/chevc_null_backend.c` | disabled backend returning `HW_UNAVAILABLE` |
| `src/cli/chevc_cli.c` | offline CLI (parse, DPB simulation, mock run) |
| `include/cinehevc/chevc_*` | public contract and backend vtable |

## Behavior worth calling out

- **Framing:** Annex B start codes (3/4 bytes) and 1/2/4-byte big-endian NAL
  lengths. `sample_main_128x96_6f_len4.h265` is the same stream as the Annex B
  sample in 4-byte length-prefix form.
- **Parameter sets:** VPS/SPS/PPS syntax used by the samples, with the Apple
  Host limits checked separately by the protocol/model tests (VPS 1 × `0x278`,
  SPS 16 × `0x4898`, PPS 64 × `0x25c8`, RPS 65 × `0xac`, 240 slices, DPB 16
  reference surfaces / 22 buffers). The host library itself keeps its own
  limits configurable.
- **Visible geometry (HOST-2):** a 1920×1088 coded picture with a conformance
  window is reported as coded 1920×1088 with visible 1920×1080. Output
  descriptors carry the crop.
- **Parameter snapshots (HOST-3):** SPS/PPS/RPS are snapshotted per access
  unit. A stream that repeats the same `sps_id` with new contents does not
  rebind earlier AUs.
- **RPS/DPB:** `used_by_curr_pic = 0` pictures stay reference-marked; pictures
  absent from the current RPS are marked unused; marking runs before a new
  picture reserves a DPB slot. This was fixed against a 1080p
  VideoToolbox-encoded stream with `dpb_size = 5`.
- **Error/recovery path (HOST-1):** buffers and frames owned by an in-flight
  task are released after stale/sibling completions and reset; the reproducer
  `tests/integration/repro_host_error_path_leak.c` reports `leaked=0`.
- **hvcC:** build from a parsed SPS (PTL, compat, constraint, chroma,
  bit-depth, array completeness) and parse an existing record, including
  reserved `lengthSizeMinusOne` and array-count rejection.

## Build, test, run

Requirements: macOS (or another system with clang), `python3` 3.9+. Tests
build into a temporary directory and do not modify the tree.

```sh
python3 -I tests/host/run_tests.py
# strict + -fsanitize=address,undefined
# 27 tests, 891 checks, 0 failures

# manual CLI build (tests/host/chevc_test_backend.c provides the mock provider)
clang -std=c11 -Wall -Wextra -Werror -I include -I src/cinehevc -I tests/host \
  src/cinehevc/*.c src/cli/chevc_cli.c tests/host/chevc_test_backend.c \
  -o /tmp/cinehevc_cli

/tmp/cinehevc_cli --input samples/sample_main_128x96_6f.h265 --format annexb --backend offline --json
/tmp/cinehevc_cli --input samples/sample_main_128x96_6f_len4.h265 --format len4 --backend offline --json
/tmp/cinehevc_cli --input samples/vt_hevc_1080p30_30f.h265 --format annexb --backend mock --json
/tmp/cinehevc_cli --input samples/vt_hevc_1080p30_30f.h265 --format annexb --backend none --json
```

Observed on the bundled samples:

| sample | NALs | AUs | offline parse |
| :--- | ---: | ---: | ---: |
| `sample_main_128x96_6f.h265` | 10 | 6 | < 0.01 s |
| `sample_main10_160x120_6f.h265` | 10 | 6 | < 0.01 s |
| `sample_main_128x96_6f_len4.h265` | 10 | 6 | < 0.01 s |
| `vt_hevc_1080p30_30f.h265` | 34 | 30 | ~0.08 s |
| `vt_hevc_1080p60_60f.h265` | 64 | 60 | ~0.09 s |

`--backend offline` runs parsing and DPB simulation without a backend.
`--backend none` attaches the null backend and returns `HW_UNAVAILABLE` when
hardware decode is requested. `--backend mock` uses the test fixture in
`tests/host/chevc_test_backend.c` (or the real mock when linked) and produces
`origin=MOCK` placeholder frames.

The CLI and the host library never open a device, firmware file, network
socket or audio path.

## Out of scope

- Pixel reconstruction, color conversion and rendering.
- A real hardware backend; `src/mock` and the bridge host simulation are the
  only backends in this repository.
- Certification of HEVC conformance. Tests use normal streams and compare
  against ITU-T H.265 semantics and independent reference tools; the mock
  backend validates its own contract, not a decoder's output.
