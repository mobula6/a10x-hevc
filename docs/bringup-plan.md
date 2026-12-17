# Bring-up plan and open blockers

This is the test ladder for a D5500 HEVC path on iOS 10.3.3. None of M1–M4
has been run. The repository contains no device-control code, no kernel
extension and no injection tooling, and nothing in it should be pointed at a
daily-use iPad.

## Stages

| stage | goal | exit criterion | status |
| :--- | :--- | :--- | :--- |
| M0 | offline ABI / firmware / protocol facts and compile probes | every private interface needed by the bridge is anchored by instruction, or dropped from the design; contract frozen; offline compile object resolves symbols | partial |
| M1 | empty kernel shell on an independent device | prelinked shell loads, binds, exposes a user client, survives 10 sleep/wake cycles; no vdec0 access, no `.14` firmware | not run |
| M2 | power, address translation, firmware | provider power/clock path runs, GART vs DART resolved, `.14` loads and `0x2014 == 0xA5A5A5A5` is observed, IRQ path works | not run |
| M3 | first hardware frame | HEVC Main 8-bit 4:2:0 output bit-exact against an independent software decode (FFmpeg native `hevc`), not against a host VideoToolbox round trip | not run |
| M4 | production level | multi-frame/B/DPB reorder/10-bit/multi-slice bit-exact, 10,000+ frames without panic or leak, 1080p30/60 throughput and power, CineMonitor integration, rollback | not run |

M0 state in detail:

- **Done (static):** IOSurface 159.9 vtable slots, root lookup and lock
  behavior, object/plane field layout; `AppleARMIODevice` provider property
  layout and wrapper slots; AppleD5500 `start()` and `setPowerState` call
  sites; GART functions and PTE formula/registers; prelink layout and
  personality; `[core+0x25]` 6/7-word rule and read sites in both iOS 11
  builds; offline CineDummy compile-only object with 7/7 symbols resolved by
  name in the 14G60 symtab.
- **Open:** power-on state machine (`0x6784b3c` handler, `this+0xa94`,
  parent provider `+0x558/+0x560`, core calls `0x678be94`/`0x678a8ec`,
  `[global+0x2014]`); runtime behavior of every IOSurface/provider path;
  ownership choice; v0.2 contract freeze/implementation; real XNU header
  build, linking, signing, prelink merge and injection.

## Device and environment requirements for M1–M4

- **A separate Wi-Fi A10X device.** First choice is iPad Pro 10.5 Wi-Fi
  (iPad7,3, j207ap, T8011). iPad Pro 12.9 2nd gen Wi-Fi (iPad7,1) needs an
  offline check first because its device tree and firmware deltas are not in
  this tree. Cellular models add baseband/NVRAM surfaces and belong in a
  separate risk review.
- **The existing tethered iPad is excluded** from all hardware steps.
- **Baseline state:** a customer downgrade to iOS 10.3.3 14G60 is a tethered
  state, not a factory state. Every cold boot needs a host, USB and
  personalized boot materials.
- **Recovery materials:** a matching 14G60 IPSW, the personalized `iBoot`/SEP
  images and cached SEP ciphertext block for that device, a second host and
  cable, offline backups, and at least two full restore drills before the
  first injection.
- **NVRAM / data partition drift:** booting to the home screen writes NAND and
  NVRAM. "RAM-only" describes the kernel injection, not the whole run. Record
  hashes of readable NVRAM and data partitions before and after each M1
  session; anything unreadable stays unverified.
- **Human approval:** the device owner has to accept the tethered-boot
  requirement, the risk of losing the stock H.264 path, the absence of any
  "lossless" guarantee, the device and parts budget, and a written legal
  review covering Apple firmware redistribution, GPL boundaries and
  non-signing/tethered tooling.

## What M1 and M2 must settle

- **Ownership.** A driver bound to `IOProviderClass = AppleARMIODevice` and
  `IONameMatch = ["vxd,s5l8920x"]` replaces the stock AppleD5500 driver. The
  H.264 path then depends on a software fallback that has not been observed on
  this OS. Coexistence has no known interface. The decision (replace, coexist
  if a mechanism is found, or abort) is a prerequisite, not a test.
- **Kernel memory rules.** PTE construction, physical-address validation, page
  pinning, cache/TLB maintenance and firmware loading stay in the kernel.
  User space passes buffer and surface handles. Invalid PTE, out-of-range PA,
  unpinned page and IOMMU-fault cases need explicit error codes and tests.
- **Runtime ABI checks.** IOSurface entitlement, locking, retain/release
  pairing; provider gate indices and register effects; whether GART or a DART
  handles the device addresses; firmware buffer placement and ready IRQ.
- **Firmware identity.** `.14` (REL_812.0_14_Deva, SHA-256 `bf516765…e83b`)
  is the working candidate because iOS 11.0 and 11.4.1 both ship it and the
  public OrchardLinux driver uses it on j207. Whether `.10` contains a usable
  HEVC microcode remains unknown; the project does not depend on it.

## Falsification points

- If the M1 empty shell cannot load, bind and sleep/wake cleanly on an
  approved independent device, the in-kernel route is closed.
- If the provider power/clock path cannot be called without touching the
  stock driver or hangs the device, M2 fails.
- If `.14` does not reach the ready word or never returns a completion, the
  firmware handshake assumption is wrong.
- If M3 pixels differ from the independent software reference, the decode
  command/format model is wrong; stop and fix the model before any further
  device time.

## Known unknowns (as of this snapshot)

1. `this+0xa94`: size, type, initialization, lifetime; passed to provider
   `+0x568` in `start()` and in both branches of `setPowerState`.
2. Parent provider `+0x558/+0x560` implementation and real gate IDs.
3. `0x678be94` and `0x678a8ec(core, byte [this+0x2e88])`; the `[global+0x2014]`
   write in the power-down path.
4. Runtime value of `[core+0x25]` and therefore 6-word vs 7-word messages on
   T8011.
5. GART vs DART; actual DMA address translation path.
6. Firmware field semantics (`f10/f14/f18/f1c/f30/f34/f80`) and completion
   status mapping.
7. `.14` load/ready timing and interrupt delivery on 14G60.
8. Ownership, legal review and independent device availability.
9. T0.1/T0.4 leftovers: bitfield formulas and output buffer layout in the
   Host path.

Items 1–7 need static follow-up or runtime work on an independent device.
Item 8 needs a person. Item 9 is offline.
