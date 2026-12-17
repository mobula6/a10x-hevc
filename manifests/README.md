# Static-analysis manifests

Generated from local, read-only inputs that are not redistributed here. Paths
inside the manifests are placeholders or `/tmp` paths; sizes and SHA-256 values
identify the exact inputs.

| file | tool | contents |
| :--- | :--- | :--- |
| `14g60_t8011_abi_map.json` | `tools/audit_14g60_kernelcache.py` (+ `kg0_private_abi.py`) | 14G60 symbol table size, 7 anchor groups (`g1` OSObject/IOUserClient, `g2` WorkLoop/gates/interrupts, `g3` IOMemoryDescriptor/DMA, `g4` IOSurface/IOCoreSurfaceRoot, `g5` AppleARMIODevice/AppleARMPlatform/PMGR, `g6` GART/PTE, `g7` prelink/personality), plus deep static ABI blocks for IOSurface and provider/power |
| `t02_core25_static_trace.json` | `tools/t02_core25_trace.py` | read/write sites and direct-store scan for `[core+0x25]` in iOS 11.0 and 11.4.1 AppleD5500, with candidate lists and known limits |
| `t06_ios11_0_host_diff.json` | `tools/t06_ios11_0_diff.py` | heuristic function-level structural diff between iOS 11.0 and 11.4.1, HEVC-related function list, anchor mapping |
| `kg0_cinedummy_offline_compile.json` | `tools/check_cine_dummy_offline.py` | compile-only object metadata (`MH_OBJECT arm64`, 1,504 B), 7 undefined symbols resolved by name in the 14G60 symtab, and what was not tested |

Inputs used for these runs:

| input | size | SHA-256 |
| :--- | ---: | :--- |
| 14G60 decoded kernelcache | 28,491,776 B | `50fef3c9767a0fd60085bd0a169611c147247f25efbb023b80beadd1b22a7c8e` |
| iOS 11.0 `AppleD5500.concat.bin` | 447,024 B | `cc6578b0cc21591b695ef85197c12e0a594f45127478eaae95cf65e16d285fc4` |
| iOS 11.4.1 rebuilt `AppleD5500.kext` | 475,136 B | `e014caad66a091d879894c56fcdb1addfa4c36d410c29ab896f4c2fbd83a85ae` |
| iOS 10.3.3 rebuilt `AppleD5500.kext` | 344,064 B | `29706061c69ed7eabf900c1467a8da8312298e8151fe921757d778f63cd13fa1` |
| `REL_812.0_10_Deva` | 97,556 B | `2a04939f86f2330199885c4e00b14115c5afb18e2039f3003bfae22c9dbe7808` |
| `REL_812.0_14_Deva` | 97,944 B | `bf5167652e81540471aaca141943fd33d71c3990c137f145471305f5f5ade83b` |

These files record static observations. Addresses and layouts hold for the
named builds only; runtime behavior is not covered.
