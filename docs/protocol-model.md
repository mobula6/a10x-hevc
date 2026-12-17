# D5500 wire protocol model and mock backend

This part of the tree implements the Host↔MTX command format that is visible
in the 11.4.1 AppleD5500 disassembly, plus a simulated backend so the host
library can be exercised end to end without hardware.

Two binaries live here:

- `src/mock/cine_d5500_protocol.c` + `include/cined5500/cine_d5500_protocol.h`
  encode and decode the 6/7-word command message, the 5-word init message, the
  40-byte firmware descriptor and firmware→host message classification.
- `src/mock/cine_mock_backend.c` + `include/cined5500/cine_mock_backend.h`
  implement the `chevc_backend_ops` vtable as a deterministic simulator.

A Python reference implementation of the same wire facts is in
`tools/reference/d5500_protocol_model.py`. `tools/d5500_protocol_offline.py`
checks the C encoder against it word for word and byte for byte.

## What is confirmed and what is not

The model distinguishes three kinds of statement:

- **Wire layout (`VERIFIED`):** offsets, word positions, byte lengths and
  transforms read from the 11.4.1 driver, then cross-checked in two
  independent implementations (C and Python).
- **Inferred (`INFERRED`):** arithmetic derived from the layout, such as the
  command-buffer container constants.
- **Semantics (`UNCONFIRMED`, or `EXTERNAL` from Linux drivers):** what
  `f10`, `f14`, `f18`, `f1c`, `f30`, `f34`, `f80`, the `caller_byte`, the
  `0x67d0b70` helper return and the runtime value of `[core+0x25]` mean to
  the firmware. None of those is treated as known.

Field names keep their offset naming (`fNN` = sub-command offset `+0xNN`)
rather than inventing names.

## Message layout

The builder runs inside `submitCommandInternal` (`0x67935e8` in 11.4.1).

| word | byte offset | present in 6-word | present in 7-word | value |
| :--- | ---: | :---: | :---: | :--- |
| `w0` | `0x00` | yes | yes | byte0 `nwords` (6/7), byte1 `msg_type` (0x81/0x87/0x88), u16 @ `+0x02` `id16` |
| `w1` | `0x04` | yes | yes | u16 @ `+0x04` `flag16`; u16 @ `+0x06` `(f18 >> shift) & 0xffff` |
| `w2` | `0x08` | yes | yes | `f1c` |
| `w3` | `0x0c` | yes | yes | `((x0 >> 8) & 0xffffff00) \| caller_byte` |
| `w4` | `0x10` | yes | yes | `type == 3`: `(f14 & ~0x6000) \| 0x4000`; else `f14` |
| `w5` | `0x14` | yes | yes | `f30` |
| `w6` | `0x18` | no (24 B message) | yes | `f34`, only when `[core+0x25] != 0` |

Rules:

- `id16 = (((fence & 0xfff) << 4) | ((2 * i) & 0xe)) + channel`, masked to
  16 bits, where `i` is the zero-based sub-command index.
- Message type comes from `[subcmd+0x58]`: 3 → `0x87`, 4 → `0x88`, other →
  `0x81`.
- `flag16` (`f10` truncated to 16 bits):
  - type `0x87`: `f10`
  - type `0x88`: `f10 | (last ? 0x4004 : 0)`
  - type `0x81`: `f10 | (last ? 0x4004 : 0x2000)`
- `last` means `w25 == 0`; the parameter is `is_last`, not "first".
- `w1[31:16]`: `(f18 >> shift) & 0xffff` with `shift = 2` for `0x87`/`0x81`
  and `shift = 3` for `0x88`.
- `f80 == 1` produces a store to `msg+0x0c` that is overwritten at
  `0x6793b2c`; it never reaches the wire.
- The 5-word `0x80` init message is fixed: `w0 = 0x00008005`,
  `w1 = [[core+0x28]+0x10]`, `w2 = ([core+0xbc] >> 12) | (([core+0x70] & 0xff)
  << 16)`, `w3 = 0xffff0000`, `w4 = 0`.
- Command-buffer container: `[cmd+0x00] = 0x80000007` and
  `[cmd+0x08] = 0xabcdefab`; the sub-command header is
  `{opcode 0x80000007, len, magic 0xabcdefab}` (12 bytes) and `payload+MM =
  subcmd+NN - 0x0c`.
- Firmware → host messages: `0xc0` completion; `0xc6..0xe4` matched with
  `1 << (id - 0xc6)` against `0x78007800`. `0xe0` is therefore an unknown
  message on Apple's driver rather than a HEVC selector. Error codes seen in
  this path: `0x100`, `0x8010`, `0x10`.

The Python reference and C encoder were checked on 156 golden vectors: the
f34 golden set, a simulated session ending in `w6 = 0x600df003`, boundary
cases, a deterministic LCG set, host-hint style inputs, init messages and
classifiers. "156/156" means two implementations agree on these bytes. It
says nothing about firmware acceptance.

## Mock backend

`chevc_backend_ops` is implemented as a pure in-process simulator:

- **Memory and surfaces:** host-memory mock buffers and synthetic placeholder
  surfaces with deterministic byte patterns. Surfaces use
  `CHEVC_PIXFMT_PLACEHOLDER`, origin `MOCK`, and an FNV-1a 64 checksum.
  `is_placeholder = 1`, `zero_copy = 0`.
- **Task queue:** sync or tick-based completions, bound on pending tasks,
  cancellation, reset, stale-completion discard, resolution parsing, scripted
  fault injection (error status, submit failure, delay/stall, degraded-OK,
  bad-origin `UNKNOWN`), statistics and a trace callback.
- **Trace:** when the Host provides `chevc_task_desc.hints`, the mock builds
  one illustrative 6/7-word command message and emits it as trace bytes. It
  never writes sub-command memory and never sends the bytes to anything.
- **Firmware:** `load_firmware` never opens or reads a path. Default policy is
  `HW_UNAVAILABLE`; the optional metadata policy validates synthetic numbers
  in memory and returns `loaded = 0`, `simulated = 1`. The backend advertises
  no `FIRMWARE_LOAD`, `DMA_BUFFER` or `HW_DECODE` capability.

## Tests

```sh
python3 -I tests/mock/run_tests.py
# 14 steps, 0 failed, strict + ASan/UBSan
#   test_protocol:       567 checks
#   test_mock_backend:  1104 checks
#   Host + Mock e2e:    3457 checks
#   Python golden cross-check: 156/156

python3 -I tools/d5500_protocol_offline.py
# builds tests/mock/protocol_vector_cli.c and compares against the
# Python reference in tools/reference/d5500_protocol_model.py
```

The expected values in the host/mock integration test come from the ITU-T
H.265 semantics, the bundled normal streams and the independent analyzers in
`tools/reference/`. Reverse tests feed wrong geometry, bit depth or chroma and
assert the backend rejects them without side effects.

## Limits

- The mock cannot detect a bad wave-format model. Its accept rules mirror the
  host contract; a successful run proves consistency, not conformance.
- Firmware semantics of every payload field remain unconfirmed. Any real
  bridge must calibrate these against `.14` on an independent device.
- The protocol model does not cover the full sub-command buffer, register
  programming sequences, or IRQ timing.
