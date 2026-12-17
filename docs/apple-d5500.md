# AppleD5500 on iOS 10.3.3 and 11.4.1

Static notes on the video decoder driver, its embedded DEVA firmware and the
Host↔MTX wire format. Addresses are kernelcache virtual addresses in the named
build unless stated otherwise.

## Inputs

| | iOS 10.3.3 14G60 | iOS 11.4.1 15G77 |
| :--- | :--- | :--- |
| AppleD5500 CFBundleVersion | 135.4.0 | 165.3.0 |
| Rebuilt kext image | 344,064 B | 475,136 B |
| Rebuilt image SHA-256 | `29706061…3fa1` | `e014caad…85ae` |
| `__TEXT_EXEC` size | 154,268 B | 261,576 B |
| Instructions in `__text` | 38,204 | 64,952 |
| Functions recovered (heuristic) | 579 | 784 |
| Dispatch table | `0xfffffff006ef4508` | `0xfffffff006f1c260` |
| Selector 0 output size | `0x40` | `0x48` |

Decoded 14G60 kernelcache: 28,491,776 B, SHA-256
`50fef3c9767a0fd60085bd0a169611c147247f25efbb023b80beadd1b22a7c8e`.

The prelinked kext is split across four kernelcache segments (`__PRELINK_TEXT`,
`__PLK_TEXT_EXEC`, `__PRELINK_DATA`, `__PLK_DATA_CONST`). `__PRELINK_INFO` only
lists the `__TEXT` size (`ExecutableSize` = 139,432 B on 10.3.3). A slice of
that size contains the Mach-O header and constants and misses 170,813 B
(55.06% of the kext), including all executable code and both data segments.
Rebuild the image by mapping each segment's `vmaddr` into its kernelcache
segment before disassembling.

Neither kext has `LC_FUNCTION_STARTS`, `LC_VERSION_MIN` or symbols. Function
boundaries above come from entry-point recursion (`__text` start, `bl`
targets, data-segment pointers, `mod_init`/`mod_term`). The 11.4.1 and 10.3.3
builds also embed the same DEVA firmware container (see below).

## iOS 10.3.3: no HEVC path in the driver

`AppleD5500UserClient` exposes nine IOExternalMethodDispatch selectors. The
table layout is 24 bytes per entry (`function`, input count/size, output
count/size); input and output counts are zero throughout.

| sel | method | input size | 10.3.3 output | 11.4.1 output |
|---:|---|---:|---:|---:|
| 0 | CreateDecoder | 0x100 | 0x40 | 0x48 |
| 1 | DestroyDecoder | 0x4 | 0x84 | 0x84 |
| 2 | DecodeFrameFig | 0x850 | 0x410 | 0x410 |
| 3 | MapPixelBuffer | 0x8 | 0x4 | 0x4 |
| 4 | UnmapPixelBuffer | 0x4 | 0x4 | 0x4 |
| 5 | unnamed (command) | 0x4 | 0x4 | 0x4 |
| 6 | SetCryptSession | 0x18 | 0x4 | 0x4 |
| 7 | unnamed (device type) | 0x4 | 0x4 | 0x4 |
| 8 | SetCallback | 0x10 | 0x4 | 0x4 |

Selector 0 is the only ABI size change between the two builds.

In 10.3.3:

- `CreateDecoder` (`0x6788b74`) accepts codec types 1 and 2 (H.264, MPEG-4).
  Codec type 3 returns error `0x136`.
- `DecodeFrameFig` (`0x678918c`) has H.264/MPEG-4 branches and no HEVC case.
- `start()` (`0x6781408`, 2,564 B) sets four properties and powers up. It never
  sets `HEVCSupported` and has no device-type mask.
- There is no HEVC parameter-set parser, no `CHEVCDecoder`, no HEVC command
  buffer builder and no HEVC NAL dispatch.
- The driver imports 72 stubs / 89 GOT slots. Nothing references an HEVC
  decode helper.

## iOS 11.4.1: what was added

- `CreateDecoder` (`0x6798f18`) allocates `0x137318` bytes for codec type 3 and
  calls `VACreateDecodeDeviceHEVC` (`0x679b12c`).
- `start()` (`0x67913e0`, 2,688 B) sets `HEVCSupported` from
  `(deviceType <= 10) && (deviceType ∈ {7, 9, 10})` (mask `0x680`, bits 7, 9,
  10). The result is stored as a CFBoolean property.
- `CHEVCDecoder` layout (object size `0x137318`):

  | field | start | count × stride | end |
  | :--- | ---: | ---: | ---: |
  | VPS | `0x30` | 1 × `0x278` | `0x2a8` |
  | SPS | `0x2a8` | 16 × `0x4898` | `0x48c28` |
  | PPS | `0x48c28` | 64 × `0x25c8` | `0xdfe28` |
  | active PS | `0xdfe28` | `0x20` | `0xdfe48` |
  | slice slots | `0xdfe48` | 240 × `0x5c0` | `0x136248` |

  `0x136248` is the command-buffer pool pointer field seen in the command
  submission path. RPS storage is `0xac` bytes per set, with 65 sets per SPS.
  The DPB limit is 16 reference surfaces (`HEVC_MAX_DPB`) and the decoder
  accepts at most 22 buffers (`cmp w19, #0x16`).
- New code covers VPS/SPS/PPS parsing, slice headers, RPS/DPB marking,
  `hevcCmdBuf` generation and the HEVC case in `DecodeFrameFig`. The HEVC
  source paths are visible in strings (`IMG/codec/hevc/CHEVCDecoder.cpp`,
  `hevcCmdBuf.cpp`), and NAL-type tables cover 0x20/0x21/0x22 parameter sets
  and VCL slices.
- `HEVCSupported` is read by MediaToolbox's
  `FVDUtilsHEVCDecodeSupported` and by the H264H8 user-space plugin.

## User space on 10.3.3

The user-space HEVC stack in 11.4.1 cannot be backported by copying binaries:

- **H264H8.videodecoder** registers H.264 decoders on both systems. In 11.4.1
  only, a second `CheckPlatform()` call reads the `HEVCSupported` property and
  registers `hvc1`, `qhvc` and `chvc` when it returns 1. On 10.3.3 the driver
  does not publish `HEVCSupported`; the register path skips HEVC and keeps
  H.264.
- **VideoToolbox / CoreMedia** on 10.3.3 have no HEVC parameter-set API, no
  `FigHEVCBridge`, no `VTIsHardwareDecodeSupported` and no HEVC profile keys.
  `VCPHEVC.videocodec` exists only in 11.4.1 and its HEVC registration code is
  gated off on T8011 (`compatible` → 0xf9, `0xf9 - 0xf6 = 3 > 2` → return).
  It is a software decoder registration anyway; the gate never opens on this
  SoC.
- **VideoProcessing** exports `_VCPReadHEVCSliceHeader` in both builds. In
  10.3.3 it is an 8-byte function (`mov w0, #0; ret`) that always returns 0.
  The 11.4.1 version is a 0x244-byte slice-header helper, not a decode entry.
- **iOS 11 plugins** require `LC_VERSION_MIN_IPHONEOS 11.4.0`, import symbols
  that do not exist in the 10.3.3 shared cache (9 missing for H264H8, 17 for
  VCPHEVC), and talk to a selector 0 layout of `0x48` bytes while the 10.3.3
  driver's table says `0x40`. Changing the output size alone does not create a
  decoder or parser in the kernel.

A jailbreak tweak can patch user-space gates and version checks. It cannot add
`CHEVCDecoder`, the HEVC parsers or the firmware command path to the 10.3.3
kernel. Feeding a 0x48-byte struct against the 0x40 table fails in IOKit
(`0xe00002c2`), and a mismatched output buffer can break H.264 decoding too.

## DEVA firmware

Both builds embed the firmware in `__TEXT.__const`:

| | REL_812.0_10_Deva | REL_812.0_14_Deva |
| :--- | :--- | :--- |
| build date | 2016-03-23 | 2016-11-08 |
| size | 97,556 B | 97,944 B |
| SHA-256 | `2a04939f86f2330199885c4e00b14115c5afb18e2039f3003bfae22c9dbe7808` | `bf5167652e81540471aaca141943fd33d71c3990c137f145471305f5f5ade83b` |
| firmware id | `0x111b4f77` | `0x9c92d132` |
| `min_mtx_mem` | `0xa020` | `0xa1a0` |
| in kext `__const` | `+0x10` | `+0x28` |

- iOS 10.3.3 ships `.10`. iOS 11.0 15A372 (driver 164.0.0) and iOS 11.4.1
  15G77 (165.3.0) ship the same `.14` image. The revision window is
  `(10.3.3, 11.0]`.
- `.14` is 97,556 → 97,944 bytes (+97 words / +388 B). 93.28% of the 32-bit
  words are identical. Structural diff: `blockA` +11 words, `blockB` +85
  words, `mod9.sub0` +1 word; the other 14 modules keep their `sub0`/`sub1`
  byte-identical and only change relocations/pointers in `sub2`. Most of the
  change is accounted for by three deterministic relocation equations, not new
  code.
- The 40-byte descriptor lives in `__DATA_CONST.__const` and is copied to
  `__DATA.__common` by `__mod_init_func[2]`. `PrepareCore` checks
  `min_mtx_mem < m_ui32MtxMemorySize` and `flags & 0x04000000`, then
  `AllocateFirmwareBuffer` copies `fw_size >> 2` words with no CRC, hash or
  signature check.
- `.10` vs `.14` functional attribution: `.10` may or may not contain HEVC
  microcode; local evidence is inconclusive. The public OrchardLinux project
  loads `.14` on a j207 (iPad Pro 10.5 Wi-Fi) and reports 28/28 bit-exact HEVC
  frames at roughly 530 fps. That is an external report; it has not been
  reproduced here and does not tell us what changed in `.10`.

## Host ↔ firmware protocol

The 11.4.1 driver builds command messages from sub-command records:

| field | sub-command offset | payload offset | wire offset | bytes |
| :--- | ---: | ---: | ---: | ---: |
| f10 | `+0x10` | `+0x04` | `msg+0x04` (`w1[15:0]`) | 2 |
| f14 | `+0x14` | `+0x08` | `msg+0x10` (`w4`) | 4 |
| f18 | `+0x18` | `+0x0c` | `msg+0x06` (`w1[31:16]`) | 2 |
| f1c | `+0x1c` | `+0x10` | `msg+0x08` (`w2`) | 4 |
| f30 | `+0x30` | `+0x24` | `msg+0x14` (`w5`) | 4 |
| f34 | `+0x34` | `+0x28` | `msg+0x18` (`w6`, 7-word only) | 4 |
| type | `+0x58` | `+0x4c` | selector only | 0 |
| f80 | `+0x80` | `+0x74` | not on wire | 0 |

A message is either 6 words (24 B) or 7 words (28 B). The condition is
`6 + ([core+0x25] != 0)`: when the core object's byte at `+0x25` is non-zero,
`f34` is loaded from `[subcmd+0x34]` into `w6` at `msg+0x18` and the length is
7; otherwise the message carries 6 words.

Other fixed pieces of the wire format:

- `w0` byte 0 is the word count (6 or 7), byte 1 is the message type, and
  `u16 @ +0x02` is an id derived from the fence id and channel.
- Message type comes from `type` (`[subcmd+0x58]`): 3 → `0x87`, 4 → `0x88`,
  anything else → `0x81`.
- Header flags: `w25 == 0` marks the last sub-command and ORs `0x4004` into
  `flag16`; non-last `0x81` messages OR `0x2000`. Type 3 rewrites `w4` as
  `(f14 & ~0x6000) | 0x4000`.
- `w3` is `((x0 >> 8) & 0xffffff00) | caller_byte`, where `x0` is the return
  value of helper `0x67d0b70`. The helper was not recovered from the dumped
  slice; `caller_byte` and `x0` are unconfirmed.
- `f80 == 1` triggers a store to `msg+0x0c` that the caller immediately
  overwrites (`0x6793b2c`), so it has no wire effect.

T0.2 trace of `[core+0x25]` in both iOS 11 builds (`tools/t02_core25_trace.py`):

- Each build has 5 read sites inside the message builder: 3 word-count reads
  and 2 conditional writes of `f34` into `w6`.
  - iOS 11.0 `164.0.0`: count at `0x680e8dc`, `0x680e95c`, `0x680ea0c`;
    f34 at `0x680e9f4` and `0x680ea84`.
  - iOS 11.4.1 `165.3.0`: count at `0x67938e0`, `0x6793968`, `0x6793a28`;
    f34 at `0x6793a08` and `0x6793aa8`.
- A direct scan for `#0x25` stores finds the zero-initialisation in the core
  constructor (`0x6819ccc` / `0x679ed48`) and one unrelated object copy
  (`0x683cc9c` / `0x67c1bc8`). No direct immediate-offset non-zero writer
  appeared.
- This is not a whole-program proof: the scan does not resolve 55 (11.0) / 52
  (11.4.1) wide stores that straddle `+0x25` with a non-stack base, or 5
  unassociated `ldrb [reg,#0x25]` reads. The runtime value of `core+0x25` is
  unverified and iOS 10.3.3 was not scanned.

Startup and queue mechanics observed in the Host code:

- 5-word init message: `w0 = 0x00008005`, `w1 = [[core+0x28]+0x10]`,
  `w2 = ([core+0xbc] >> 12) | (([core+0x70] & 0xff) << 16)`, `w3 = 0xffff0000`,
  `w4 = 0`.
- Ring: `free = (rd - wr - 1) mod len`, host-to-MTX pointer at `0x2028/0x2030`,
  doorbell `0x88 = 1`, readback `0x2000`.
- `FirmwareReadyCheck` (`0x679f784`) polls `0x2014` for `0xA5A5A5A5`, then
  reads FIFO parameters from `0x2024` and `0x2018`. The firmware ready routine
  (`0x8090327c..0x809033a4`, shifted +0x58 in iOS 11) clears
  `0x201c/0x2020/0x2028/0x2030`, writes `0x04802018`, `0x04802024`,
  `0x04802008`, sets `0x04802014 = 0xA5A5A5A5`, and writes `0x04800510 = 0`.
- Firmware → host messages start with `0xc0` for completion; `0xc6..0xe4` is
  an error/panic range tested with `1 << (id - 0xc6)` against `0x78007800`.
  Result codes seen are `0x100`, `0x8010`, `0x10`. Linux's
  `FW_DEVA_SIGNATURES_HEVC = 0xE0` does not map to an Apple HEVC selector; on
  this driver 0xE0 falls in the error/unknown range.

The field names `f10/f14/f18/f1c/f30/f34/f80` are offsets, not hardware
meanings. Firmware semantics for all of them remain unconfirmed.

## Firmware instruction stream (MINIM/META)

The firmware is a MINIM-compressed META instruction stream (GP subset),
according to the following evidence:

- `metag-objdump` (GNU binutils 2.30, built with `--target=metag-linux`)
  decodes raw firmware poorly (best 65.38% of lines valid in the first 8 KiB).
- Expanding with the public `minim.py` from OrchardLinux/gpu (GPL-2.0-or-later)
  yields 32,218 (`.10`) / 32,332 (`.14`) instruction lines, 96.00% line
  expansion, and 99.52% / 99.69% of branch targets landing on line starts.
- Registers match the META ABI (`A0StP`, `A1GbP`, `D1RtP`, `MSETL`, `GETL`);
  `MTX_STATUS` bitfields equal Linux `TXSTATUS`.
- Startup state: `A0StP = 0x82880000 + min_mtx_mem`, `A1GbP` points into the
  pointer table at `0x9518/0x9698`; code addresses follow
  `0x80900000 + 2*offset` and data addresses `0x82880000 + offset`.

The 96% figure is table coverage, not decode accuracy. No public D5500/MTX
TRM was found, the GP subset does not cover DSP/FPU/private extensions, and
667/670 code-region lines stay unknown in the validator. Treat instruction
semantics as provisional. The MINIM expander itself is GPL and is not
included in this repository; `tools/reference/devafw.py` only parses the container
structure.
