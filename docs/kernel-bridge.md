# Kernel-side interfaces: IOSurface, power, GART, prelink

Notes from static analysis of the iOS 10.3.3 14G60 kernelcache (28,491,776 B,
SHA-256 `50fef3c9767a0fd60085bd0a169611c147247f25efbb023b80beadd1b22a7c8e`).
All addresses are 64-bit kernel virtual addresses in that image. The byte
layout is specific to 14G60; other builds need their own pass.

A real bridge would have to own four things the stock 10.3.3 driver never
hands to user space: provider power/clock gates, the D5500 GART and its page
tables, IOSurface lookup/locking/memory-descriptor access, and the firmware
buffer + command FIFO + interrupt. The sections below record what is anchored
at instruction level and what is still open.

## IOSurface 159.9 (private)

`IOSurface` is a kext image embedded in kernelcache. It is not linked as a
normal exported framework API; AppleD5500 reaches it through a pointer at
`[this+0x2370]` (the surface root object) and vtable calls.

Surface vtable: `0xfffffff006ec0548`.

| slot | target | behavior |
| :--- | :--- | :--- |
| `+0xc8` | `0x6552cec` | `getMemoryDescriptor(IOService*)`: returns a borrowed `IOMemoryDescriptor*` cached at `this+0x1f0` or `this+0x38` |
| `+0xd0` | `0x6552dc8` | plane base (`plane+0x8`) or global offset (`this+0xa0`) |
| `+0xd8` | `0x6552e00` | plane offset (`plane+0xc`) or global offset |
| `+0xe0` | `0x6552f50` | plane bytesPerRow (`plane+0x10`) or global `+0x98` |
| `+0xe8` | `0x6552f88` | u16 plane bytesPerElement (`plane+0x18`) or global `+0x9c` |
| `+0xf0` | `0x6552ee0` | u8 elementWidth (`plane+0x1a`) or global `+0x9e` |
| `+0xf8` | `0x6552f18` | u8 elementHeight (`plane+0x1b`) or global `+0x9f` |
| `+0x100` | `0x6552e70` | plane width (`plane+0x0`) or global `+0x90` |
| `+0x108` | `0x6552ea8` | plane height (`plane+0x4`) or global `+0x94` |
| `+0x110` | `0x6552e38` | plane size (`plane+0x14`) or global `+0xac` |
| `+0x220` | `0x6553a1c` | `deviceLockSurface`: ignores `w1`, locks `this+0x80`, clears per-surface flags at `+0x23/+0x24`, returns 0 |
| `+0x228` | `0x6553a80` | `deviceUnlockSurface`: when `(w1 & 1) == 0` calls vtable `+0x1b8(self,1,1)` and bumps `*(this+0xc0)+8`, returns 0 |

Object fields: `0x90` width, `0x94` height, `0x98` bytesPerRow,
`0x9c` u16 bytesPerElement, `0x9e` elementWidth, `0x9f` elementHeight,
`0xa0` offset, `0xa4` pixelFormat, `0xac` allocSize, `0xb0` planeCount,
`0xc8` plane array pointer. Plane records are `0x50` bytes: `0x00` width,
`0x04` height, `0x08` base, `0x0c` offset, `0x10` bytesPerRow, `0x14` size,
`0x18` u16 bytesPerElement, `0x1a` elementWidth, `0x1b` elementHeight.
Property-set anchors include `IOSurfaceWidth` at `0x6550f8c` →
`str w0,[x19,#0x90]` at `0x6550fb4`, and `PlaneWidth` at `0x655088c` →
`str w0,[x8,x9]` at `0x65508bc`.

Root object vtable: `0xfffffff006ec0f38`.

- `+0x538` → `0x6557960`: lookup by id. Checks `id < *(root+0xd8)`,
  `surface = *(root+0xd0)[id]`, `*(surface+0xc) == id`, and
  `*(surface+0x70) == task` (or a client check through `x3`). Failure string:
  `"IOSurface in slot %08x has a mismatched surface ID of %08x"`.
- `+0x558` → `0x65579f0`: wrapper called by AppleD5500 with
  `(root, id, current_task())`. It finds the client entry (`0x655772c`), locks
  `root+0x108`, calls the internal lookup, then retains the returned surface
  via vtable `+0x20` (`OSObject::retain`, `0x746cdd0`). The caller gets a
  retained surface; release is `+0x28` (`0x746cde0`).
- Wrapper anchors: `0x6557a30` (`#0x538`), `0x6557a44` (`blr`), `0x6557a54`
  (`#0x20`), `0x65577b0` (`#0x20`).

AppleD5500 call sequence (`0x6783f30..0x678412c`): load root from
`[x28+0x2370]` → vtable `+0x558` → `+0x220` lock → `+0xc8`
getMemoryDescriptor → descriptor vtable `+0x20` retain at `0x6783fac` →
`+0xd8`, `+0xe0`, `+0x100`, `+0x108` plane queries → `+0x228` unlock.

State: `STATIC_ABI_CLOSED_FOR_14G60_CALL_SHAPE / RUNTIME_UNVERIFIED`. The
slots and fields hold for this build pair (`AppleD5500 135.4.0` and
`IOSurface 159.9`). Entitlement checks, lock concurrency, and where the
driver releases the retained surface after mapping are runtime questions.
The inner side effects of `+0x208` (called by lock) and `+0x1b8` (called by
unlock) were not named.

## Provider and power

The provider vtable used by AppleD5500 is `0xfffffff006e1cf38`, the
`AppleARMIODevice` class inside the AppleARMPlatform image. It is not
`AppleARMPlatform` itself: its metaclass `0x7653bb8` is built from the class
string `0x5dbbdfa = "AppleARMIODevice"` (`0x62d9924..0x62d993c`), and AppleD5500
safe-casts the provider to that metaclass at `0x67814c0..0x67814d4`. Factory
`0x62d8c74` allocates `0xd8` bytes, writes the vptr, and calls setup method
`0x62d9698`; the IOKit selector for that setup method was not extracted.

`0x62d9698..0x62d98d8` parses device-tree properties into:

| property | fields |
| :--- | :--- |
| `clock-ids` | count `+0x90`, pointer `+0x98` |
| `clock-gates` | `+0xa0`, `+0xa8` |
| `power-gates` | `+0xb0`, `+0xb8` |
| `pin-groups` | `+0xc0`, `+0xc8` |
| parent provider | `+0x88` |

The wrapper slots `+0x540..+0x570` (`0x62d9218`, `0x62d9248`, `0x62d9278`,
`0x62d92a0`, `0x62d92c8`, `0x62d9374`, `0x62d942c`) index the clock/power
arrays and tail-call the parent provider's `+0x538..+0x568`. `+0x570` walks
variable-length pin-group entries.

AppleD5500 `start()`:

- `0x6781724..0x678175c` reads the boot argument `forceVXDPowerOn` into
  `this+0xa22`.
- `0x6781b94..0x6781bb4` calls provider `+0x560(w1=1, w2=0)`; if
  `[this+0xaa0] != 0`, also `+0x560(1, 1)`. Then
  `0x6781bc4..0x6781bd4` calls `+0x568(w1=1, x2=this+0xa94, w3=0)`, and sets
  `[this+0xa21]` / `[this+0xa20]`.
- `0x6781db8` calls `IOService::changePowerStateToPriv(1)` when the boot-arg
  flag is set, else `changePowerStateTo(0)` at `0x6781dd8` (stubs
  `0x67a694c` / `0x67a6940`). The default path targets state 0.

A separate power-state handler is registered at `0x6ef3d60` → `0x6784b3c`:

- Entry compares `x21` with 1 at `0x6784b74` and branches to `0x6784be0` for
  other states.
- State 1 path: provider `+0x560` at `0x6784b94`, optional second clock gate,
  set `[this+0xa21]`; provider `+0x568` at `0x6784bd4` with `x2 = this+0xa94`;
  set `[this+0xa20]`; call `IOService::acknowledgeSetPowerState` (`0x67a6964`)
  via `0x6784d0c`; return 0.
- Non-1 path: read u16 `[this+0x226a]`; up to `0x13` calls to `IOSleep(1)`
  (`0x67a6790`); take `lck_mtx` at `this+0xe0` (`0x67a676c`/`0x67a6778`);
  when `[this+0xa20]` and `[this+0x2290]` are set, write 0 to
  `[global_ptr+0x2014]` (`global_ptr` from `[0x767e110]`; likely a D5500
  MMIO/shared-page pointer, unverified), call core functions `0x678be94` and
  `0x678a8ec(core, byte [this+0x2e88])`, clear `[this+0x2290]`; disable
  provider `+0x568` / `+0x560`, clear flags, unlock, acknowledge, return 0.

Two things keep this from being a usable design. First, `this+0xa94` is passed
as `x2` to provider `+0x568` at `0x6781bc4`, `0x6784bc4` and `0x6784ca4`; its
size, type, initialization, lifetime and whether it is an out-parameter are
unknown. Its neighbour `this+0xa98` is a separate 8-byte GART pointer
(`str x0,[x19,#0xa98]` at `0x67821c8`). Second, the parent provider's
`+0x558/+0x560` implementations, the two core calls, the semantics of
`[global+0x2014]` in this path, and the firmware/state checks are not traced.

State: `POWER_ON_STATE_MACHINE_NOT_CLOSED / RUNTIME_UNVERIFIED`. The provider
slots are candidate call sites; a bridge cannot build power-up from the
`start()` sequence alone.

## GART / address translation

Local instruction-level anchors for 14G60 (`g6` in
`manifests/14g60_t8011_abi_map.json`):

- `initialize_gart`: `0x67821f8..0x6782850`
- `teardown_gart`: `0x6782d50..0x6782f64`
- `addMemoryDescToGart`: `0x6787078..0x678715c`
- `addDescToGART`: `0x6787304..0x67876e4`
- register programming block: `0x678b380..0x678b414`; trigger block:
  `0x6783a28..0x6783a6c`
- PTE value: `((PA >> 8) & 0xfffffff0) | 1`; 4 KiB steps (`PA += 0x1000`)
- directory allocation: 4 KiB, 64 KiB alignment (options `0x403`, size
  `0x1000`, align `0x10000`); page-table pool 1 MiB / 2 MiB
  (`0x100`/`0x200 << 12`)
- dummy page / dummy PTE stored at `this+0xa48`
- register writes: `0x1010 = 0`, `0x1020 = dir_phys >> 8`,
  `0x1070 = (0x9c == 0x28 ? 0x10 : 0)`, `0x1008 = 0xf0000` / `0xf00`
- `IODMACommand::withSpecification` is called with `mapper = NULL` at
  `0x6782360` and `refCon = NULL` at `0x6782364`.

AppleD5500 imports no `IODART*` symbols; it takes a generic `IOMapper*`. The
DARTs exist in prelink (`IODARTFamily`, `AppleS5L8960XDART`) without bind
evidence. Whether the device uses the hand-built GART or a DART at runtime
needs runtime observation at M2.

## Prelink layout and driver ownership

The 14G60 kernelcache has 14 top-level segments and 215 prelink kext entries.
`__PRELINK_INFO` is stored as XML fragments without a plist wrapper. The
AppleD5500 personality:

- `IOClass = AppleD5500`
- `IOProviderClass = AppleARMIODevice`
- `IONameMatch = ["vxd,s5l8920x"]`
- no `IOProbeScore`
- empty `IOPlatformSleepAction` / `IOPlatformWakeAction` strings
- load address `0xfffffff005ec2740` in 10.3.3 (`0xfffffff005cd5780` in 11.4.1)

IOKit binds one driver per provider node. A bridge that matches the same
provider competes with the stock AppleD5500 driver:

- **A (replace):** the bridge is the only bound driver. The stock H.264 path
  disappears; an `H264SW` fallback is assumed and has not been tested.
- **B (coexist):** share GART/IRQ/MMIO with the stock driver. No interface
  for that was found; no design.
- **C (stop):** no replacement if losing H.264 hardware decode is
  unacceptable.

A v0.2 contract draft exists in
`include/cinebridge/cinebridge_contract_v02_draft.h` (entitlements, firmware
lifecycle, scatter/cache/TLB, per-job fences/cancel/timeout, device claim,
IRQ ownership, plane queries). It has not been frozen or implemented. The v0.1
header in the repo covers only the host-side simulation and is marked
insufficient for a real bridge.

Kernel memory rules that the draft encodes: EL1 owns PTE construction, PA
range and whitelist checks, page pinning, cache maintenance, TLB/GART
invalidation, firmware loading and IRQ ownership. EL0 passes buffer and
surface handles, never raw PTEs or physical page lists. These are design
constraints; no kernel code exists yet.

## Offline compile probe

`kext_stub/cine_dummy_offline.c` is a compilable probe, built with:

```sh
clang -target arm64-apple-ios10.3 -isysroot "$IOS_SDK" -mkernel \
  -ffreestanding -fno-builtin -fno-exceptions -fno-rtti \
  -fno-stack-protector -fno-asynchronous-unwind-tables \
  -Wall -Wextra -Werror -c kext_stub/cine_dummy_offline.c \
  -o /tmp/CineDummyOffline.o
```

The resulting object is `MH_OBJECT arm64`, 1,504 B, with no dylib or
signature load commands. Seven undefined symbols resolve by name in the
14G60 symtab:

| symbol | 14G60 address |
| :--- | :--- |
| `IODMACommand::genIOVMSegments(unsigned long long*, void*, unsigned int*)` | `0xfffffff0074d72b0` |
| `IOUserClient::sendAsyncResult64(void*, int, void*, unsigned int)` | `0xfffffff0074fc12c` |
| `IOUserClient::copyClientEntitlement(task*, char const*)` | `0xfffffff0074fb89c` |
| `IOUserClient::releaseNotificationPort(ipc_port*)` | `0xfffffff0074fbd8c` |
| `IOMemoryDescriptor::withOptions(void*, unsigned int, unsigned int, task*, unsigned int, IOMapper*)` | `0xfffffff0074e5d04` |
| `IOService::changePowerStateTo(unsigned long)` | `0xfffffff0074c5654` |
| `IOService::changePowerStateToPriv(unsigned long)` | `0xfffffff0074c56f0` |

This only checks that the local clang accepts the flags, the object is an
`MH_OBJECT`, and the symbol names exist. No XNU headers, C++ ABI, linking,
signing, packaging or injection were tested. The object is not a kext and
cannot be loaded.

## Tools

These read local inputs that are not shipped here (extract them from your own
IPSW copies):

- `tools/audit_14g60_kernelcache.py --kernelcache <decoded kernelcache>`:
  symbol table, segment map, embedded images, seven ABI anchor groups (`g1`–`g7`),
  including the IOSurface/provider probes. Writes `manifests/14g60_t8011_abi_map.json`.
- `tools/t02_core25_trace.py`: trace of `[core+0x25]` in iOS 11.0/11.4.1
  AppleD5500; needs the iOS 11.0 concatenated kext and the 11.4.1 disassembly.
- `tools/t06_ios11_0_diff.py`: structural function diff between iOS 11.0 and
  11.4.1.
- `tools/check_cine_dummy_offline.py`: runs the compile probe above.
- `tools/t02_core25_trace.py --help` and the other tools list their exact
  inputs.

The static anchor manifests (with input SHA-256 values) are in `manifests/`.
