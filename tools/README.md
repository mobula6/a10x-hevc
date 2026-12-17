# Tools

All scripts are Python 3 standard-library only and safe to run with
`python3 -I`. They never open devices, networks or audio paths. Tools that
analyze Apple binaries expect local paths passed on the command line; no Apple
binary is stored in this repository.

## Test and sample helpers

| tool | purpose |
| :--- | :--- |
| `sample_manifest.py [--check]` | regenerate or verify `samples/MANIFEST.json` (hashes, framing, NAL histogram, AU count) |
| `sample_reference.py build\|check` | build/check the macOS VideoToolbox repeatability baseline (`tests/integration/reference_frames.json`); same-host only |
| `sample_sw_reference.py build\|check\|live-check --ffmpeg PATH` | build/check the FFmpeg native `hevc` software baseline (`tests/integration/independent_ffmpeg_reference.json`) |
| `vt_hevc_gen.m` | Objective-C helper to encode/decode synthetic 1080p30/60 streams with macOS VideoToolbox |
| `d5500_protocol_offline.py` | cross-check the C protocol encoder against `tools/reference/d5500_protocol_model.py` (156 golden vectors) |

## Static analysis of the 14G60 kernelcache

These read decoded kernelcache / extracted kext inputs from your own IPSW
copies. Expected hashes and sizes are recorded in the manifests.

| tool | purpose |
| :--- | :--- |
| `audit_14g60_kernelcache.py --kernelcache PATH` | symbol table, 7 ABI anchor groups (`g1`–`g7`), IOSurface/provider deep probe; writes `manifests/14g60_t8011_abi_map.json` and a log |
| `kg0_private_abi.py` | helper module called by the audit tool; verify IOSurface slots/fields and provider wrappers/handler anchors |
| `check_cine_dummy_offline.py --kernelcache PATH --sdk PATH` | compile `kext_stub/cine_dummy_offline.c` under `/tmp`, check `MH_OBJECT` and symbol-name resolution; writes `manifests/kg0_cinedummy_offline_compile.json` |
| `t02_core25_trace.py` | trace `[core+0x25]` reads/writes in iOS 11.0/11.4.1 AppleD5500; writes `manifests/t02_core25_static_trace.json` |
| `t06_ios11_0_diff.py` | heuristic function-level diff between iOS 11.0 and 11.4.1; writes `manifests/t06_ios11_0_host_diff.json` |

Run each with `--help` for its full argument list. Output paths default to
`manifests/` and `evidence/logs/` inside this repository; `--out`, `--log`
and `--workdir` override them. Some scripts keep the original authoring
workspace paths as defaults (`t02_core25_trace.py`, `t06_ios11_0_diff.py`,
`audit_14g60_kernelcache.py`); pass explicit input options unless your files
sit at those paths. Work directories must be under `/tmp` or `/private/tmp`.

## Reference implementations (`tools/reference/`)

| file | purpose |
| :--- | :--- |
| `d5500_protocol_model.py` | Python model of the 6/7-word command message, init message, firmware classifier; `selfcheck` runs 75 checks |
| `hevc_ps_analyzer.py` | independent HEVC Annex B / length-prefixed parameter-set, slice and DPB analyzer; `selftest` runs 10 checks |
| `apple_host_model.py --p11-root DIR --check` | validates the AppleD5500 `CHEVCDecoder` layout, dispatch tables and parser anchors against extracted kext/firmware files |
| `devafw.py parse\|diff\|evolution\|export\|hexdump` | offline DEVA firmware container parser, differ and exporter |

`devafw.py` parses the container structure only. The MINIM→META expander used
in the original research (`minim.py` from OrchardLinux/gpu, GPL-2.0-or-later)
and the GNU binutils 2.30 `metag` objdump are not included. `d5500_protocol_model.py`
is loaded read-only by `d5500_protocol_offline.py`, which checks its SHA-256
before and after the run.
