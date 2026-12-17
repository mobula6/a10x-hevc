# a10x-hevc

Offline research and tooling for hardware HEVC on the Apple A10X (T8011) under iOS 10.3.3.

The iPad Pro 10.5 has a PowerVR D5500 video block. On iOS 10.3.3 it decodes
H.264 through Apple's `AppleD5500` driver (135.4.0). That driver has no HEVC
decoder: codec type 3 is rejected, there is no HEVC parameter-set parser or
HEVC command-buffer code, and the embedded firmware is the earlier
`REL_812.0_10_Deva` image. iOS 11.4.1 (driver 165.3.0) adds the full HEVC host
stack and a newer firmware image, `REL_812.0_14_Deva`, which also ships in iOS
11.0.

This repository collects the offline work toward getting HEVC out of the
10.3.3 D5500: static analysis of the driver, firmware and private kernel
interfaces; a clean-room C11 HEVC host; a D5500 wire-protocol model with a
mock backend; a host simulation of a kernel bridge contract; a CineMonitor
adapter skeleton; and the sample streams and tests around them.

The code here has never decoded a frame on D5500 hardware. No Apple firmware,
kext, kernelcache, IPSW or disassembly dump is included. The static findings
come from a local 14G60 kernelcache and iOS 11.4.1/11.0 kext images; bring your
own copies if you want to rerun the analysis tools.

## Layout

| path | contents |
| :--- | :--- |
| `src/cinehevc/`, `include/cinehevc/`, `src/cli/` | C11 HEVC host: Annex B and length-prefix framing, VPS/SPS/PPS, slice headers, AU assembly, RPS/DPB, hvcC, session state machine; offline CLI |
| `src/mock/`, `include/cined5500/` | D5500 6/7-word command-message model and a deterministic mock backend (placeholder frames, scripted faults, trace) |
| `src/bridge/`, `include/cinebridge/` | host-only simulation of the bridge contract and a draft v0.2 extension |
| `src/integration/` | CineMonitor adapter skeleton: backend selection, capability probe, software fallback, truth guard |
| `tools/` | static ABI audit scripts, sample and reference-baseline tools, and Python reference implementations (`tools/reference/`) |
| `manifests/` | generated static-analysis manifests with addresses, slot tables and hashes |
| `samples/` | five normal HEVC streams: Main 128×96, Main10 160×120, a 4-byte length-prefixed variant, and 1080p30/60 test patterns |
| `docs/` | technical notes (see below) |
| `kext_stub/` | compile-only object probe; not a kext and not loadable |

Code comments and manifests keep the labels from the analysis passes they came
from (`P1.1`–`P1.3`, `P2`, `KG0`–`KG4`); `docs/` explains the findings without
that shorthand.

## Build and test

macOS with clang and Python 3.9+. Everything runs offline; tests write build
products to temporary directories.

```sh
python3 -I tests/host/run_tests.py          # 27 tests, 891 checks, strict + ASan/UBSan
python3 -I tests/mock/run_tests.py          # 14 steps: protocol 567, mock 1104, e2e 3457, 156/156 vectors
python3 -I tests/bridge/run_tests.py        # bridge simulation 1058 checks + contract selftest 493
python3 -I tests/integration/run_tests.py   # adapter 127, Host+Mock+adapter e2e 160, sample/reference checks
```

The integration runner re-decodes the bundled samples with macOS VideoToolbox
when available and verifies a recorded FFmpeg 4.4 software-decode baseline.
FFmpeg is not bundled. To repeat the live comparison, point `A10X_FFMPEG` at
an FFmpeg 4.4 binary with the SHA-256 recorded in
`tests/integration/independent_ffmpeg_reference.json`:

```sh
A10X_FFMPEG=/path/to/ffmpeg python3 -I tests/integration/run_tests.py
# 13 PASS, 0 FAIL, 0 SKIP; without it: 12 PASS, 0 FAIL, 1 NOT RUN
```

Static analysis tools need inputs extracted from your own IPSW copies. See
the header of each tool and `manifests/` for expected files and hashes.

## What the static work found

**Driver and firmware.** 10.3.3 `AppleD5500` 135.4.0 has 579 functions /
38,204 instructions in `__text` and a nine-entry selector table; selector 0
returns a 0x40-byte struct and codec 3 fails with `0x136`. 11.4.1 165.3.0 has
784 functions / 64,952 instructions, selector 0 returns 0x48, codec 3
allocates a 0x137318-byte `CHEVCDecoder` object, and `HEVCSupported` is set
from `(deviceType <= 10) && deviceType ∈ {7, 9, 10}`. The 11.4.1 code has
complete HEVC parameter-set, slice, DPB and `hevcCmdBuf` handling. The two
firmware images differ by +97 words (+388 bytes): `blockA` +11, `blockB` +85,
`mod9.sub0` +1; 93.28% of 32-bit words are equal. The revision window is
`(10.3.3, 11.0]`. Whether `.10` contains usable HEVC microcode is unresolved;
the public OrchardLinux work reports `.14` running HEVC on j207 (external, not
reproduced here).

**The kernel side.** IOSurface 159.9's private call shape is anchored: surface
vtable `0xfffffff006ec0548` with 12 slots, plane stride 0x50, object fields,
root lookup wrapper `+0x558` and lock/unlock behavior. The provider is an
`AppleARMIODevice` (vptr `0xfffffff006e1cf38`) with seven wrapper slots
`+0x540..+0x570`, clock/power/pin-group property parsing, and AppleD5500
`start()` / `setPowerState` (`0x6784b3c`) call sites. The GART page-table code
is anchored to an instruction-level formula
`((PA >> 8) & 0xfffffff0) | 1` with 4 KiB steps and register writes at
`0x1010/0x1020/0x1070/0x1008`. `__PRELINK_INFO` has 215 kext entries; the
AppleD5500 personality matches `vxd,s5l8920x` on an `AppleARMIODevice`
provider, so only one driver can own it.

**Protocol.** An 11.4.1 command message is 6 or 7 words. The word count is
`6 + ([core+0x25] != 0)`; in the 7-word form `f34` from `[subcmd+0x34]` lands
in `w6` at `msg+0x18`. Both iOS 11 builds have 3 word-count read sites and 2
conditional `f34` writes in the message builder. A direct scan finds only the
zero-initialisation of `core+0x25` and one unrelated object store, but 55/52
wide stores and 5 unassociated reads remain unresolved, so the runtime value
and the reachability of the 7-word branch are open. The ready handshake polls
`0x2014` for `0xA5A5A5A5`; the firmware ready routine writes
`0x04802014 = 0xA5A5A5A5`.

**User space.** Copying the iOS 11 decoder plugins does not work on 10.3.3:
they require iOS 11.4, import 9/17 symbols missing from the 10.3.3 cache, use
the 0x48 selector-0 layout, and register HEVC only when `HEVCSupported` is
present. `VCPHEVC.videocodec` is gated off on T8011, and
`_VCPReadHEVCSliceHeader` is an 8-byte return-0 stub on 10.3.3.

## Where it stops

- **Power-on state machine is not closed.** `this+0xa94` (passed to provider
  `+0x568`), the parent provider's `+0x558/+0x560`, core calls `0x678be94` /
  `0x678a8ec` and the `[global+0x2014]` write in the power-down path are not
  traced. `start()` gives candidate call sites, not a complete sequence.
- **Runtime behavior is unverified.** IOSurface entitlement/locking/release,
  provider gate IDs and register effects, GART vs DART, `.14` loading and the
  ready IRQ all need a device.
- **No kernel build exists.** The compile probe resolves seven external
  symbol names against the 14G60 symtab. Real XNU headers, C++ ABI, linking,
  signing, prelink merging and injection were not attempted.
- **Driver ownership is undecided.** Replacing the stock AppleD5500 driver
  removes the stock H.264 path; an `H264SW` fallback is assumed and untested.
  Coexistence has no known interface.
- **All hardware stages are unrun.** M1–M4 require a separate Wi-Fi A10X
  device, restorable 14G60 materials, two restore drills and explicit
  authorization. The existing tethered iPad is not a test device.

## Docs

- [`docs/apple-d5500.md`](docs/apple-d5500.md) — driver diff, firmware
  identities, 6/7-word wire format, MINIM/META notes
- [`docs/kernel-bridge.md`](docs/kernel-bridge.md) — IOSurface ABI, provider
  power path, GART, prelink, compile probe
- [`docs/hevc-host.md`](docs/hevc-host.md) — C11 host library and CLI
- [`docs/protocol-model.md`](docs/protocol-model.md) — protocol model and mock
  backend
- [`docs/cinemonitor-adapter.md`](docs/cinemonitor-adapter.md) — adapter layer
  and truth guard
- [`docs/bringup-plan.md`](docs/bringup-plan.md) — M0–M4 ladder, device
  requirements, open blockers

## Prior work

- [OrchardLinux](https://github.com/OrchardLinux) — independent Apple VXD
  Linux driver (GPL-2.0 / GPL-2.0-or-later) and `minim.py` MINIM expander.
  Referenced for external facts; no code is copied into this MIT tree.
- [apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu)
  tag `xnu-3789.70.16` — public kernel source used to check IOKit call shapes.
- GNU binutils 2.30 `metag` target (GPL-3.0) — used externally for META
  disassembly.
- TI `img-vxe-vxd` and Huawei P9 Lite D5500 headers — public same-IP
  references for register and firmware container comparison.

## License

MIT for the original code, tests, manifests and notes in this repository. See
`LICENSE`. No Apple binaries or firmware are included or licensed here; any use
of Apple software or firmware is outside this repository and subject to its own
terms.
