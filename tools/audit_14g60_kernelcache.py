#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""KG0/M0 pure-offline static audit of the local 14G60 T8011 kernelcache.

Read-only with respect to the supplied kernelcache and P1 evidence.  It writes:
  * manifests/14g60_t8011_abi_map.json  (structured 7-group ABI/vtable map)
  * evidence/logs/kg0_m0_audit.log      (raw audit log)

Temporary synthetic Mach-O images used only for /usr/bin/objdump live under
/tmp and are never written inside P2.  No device, network, audio, driver
loading, signing or bootable artifact is involved.

Usage:
  python3 -I tools/audit_14g60_kernelcache.py \
      --kernelcache /tmp/cine_hevc_diff/ios10/kernelcache_decoded.bin
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

P2_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import kg0_private_abi

DEFAULT_KERNELCACHE = "/tmp/cine_hevc_diff/ios10/kernelcache_decoded.bin"
EXPECTED_KERNELCACHE_SHA256 = "50fef3c9767a0fd60085bd0a169611c147247f25efbb023b80beadd1b22a7c8e"
EXPECTED_KERNELCACHE_SIZE = 28491776

TARGET_BUNDLES = {
    "IOSurface": "com.apple.iokit.IOSurface",
    "AppleARMPlatform": "com.apple.driver.AppleARMPlatform",
    "ApplePMGR": "com.apple.driver.ApplePMGR",
    "AppleT8011PMGR": "com.apple.driver.AppleT8011PMGR",
    "IODARTFamily": "com.apple.driver.IODARTFamily",
    "AppleS5L8960XDART": "com.apple.driver.AppleS5L8960XDART",
    "AppleD5500": "com.apple.driver.AppleD5500",
}

KERNEL_SYMBOL_EXACT = [
    # OSObject / IOService / IOUserClient
    "__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv",
    "__ZN12IOUserClient12initWithTaskEP4taskPvj",
    "__ZN12IOUserClient12initWithTaskEP4taskPvjP12OSDictionary",
    "__ZN12IOUserClient11clientCloseEv",
    "__ZN12IOUserClient10clientDiedEv",
    "__ZN12IOUserClient15sendAsyncResultEPjiPPvj",
    "__ZN12IOUserClient17sendAsyncResult64EPyiS0_j",
    "__ZN12IOUserClient28sendAsyncResult64WithOptionsEPyiS0_jj",
    "__ZN12IOUserClient19setAsyncReference64EPyP8ipc_portyy",
    "__ZN12IOUserClient19setAsyncReference64EPyP8ipc_portyyP4task",
    "__ZN12IOUserClient23releaseAsyncReference64EPy",
    "__ZN12IOUserClient23releaseNotificationPortEP8ipc_port",
    "__ZN12IOUserClient21copyClientEntitlementEP4taskPKc",
    "__ZN12IOUserClient18clientHasPrivilegeEPvPKc",
    "__ZN12IOUserClient22clientHasAuthorizationEP4taskP9IOService",
    "__ZN12IOUserClient19clientMemoryForTypeEjPjPP18IOMemoryDescriptor",
    "__ZN12IOUserClient17mapClientMemory64EjP4taskjy",
    "__ZN12IOUserClient24registerNotificationPortEP8ipc_portjj",
    "__ZN12IOUserClient25getExternalMethodForIndexEj",
    "__ZN12IOUserClient30getExternalAsyncMethodForIndexEj",
    "__ZN12IOUserClient26getTargetAndMethodForIndexEPP9IOServicej",
    "__ZN9IOService18changePowerStateToEm",
    "__ZN9IOService22changePowerStateToPrivEm",
    "__ZN9IOService13setPowerStateEmPS_",
    "__ZN9IOService24acknowledgeSetPowerStateEv",
    "__ZN9IOService11getPlatformEv",
    "__ZN9IOService20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_",
    "__ZN9IOService20callPlatformFunctionEPKcbPvS2_S2_S2_",
    "__ZN9IOService12nameMatchingEPKcP12OSDictionary",
    "__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec",
    "__ZN9IOService15serviceMatchingEPKcP12OSDictionary",
    "__ZN14IOPMrootDomain18changePowerStateToEm",
    "__ZN14IOPMrootDomain22changePowerStateToPrivEm",
    "__ZN16IOPlatformExpert20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_",
    "__ZN16IOPlatformExpert25lookUpInterruptControllerEP8OSSymbol",
    # Workloop / command gate / interrupts / timers
    "__ZN10IOWorkLoop8workLoopEv",
    "__ZN13IOCommandGate11commandGateEP8OSObjectPFiS1_PvS2_S2_S2_E",
    "__ZN18IOTimerEventSource16timerEventSourceEP8OSObjectPFvS1_PS_E",
    "__ZN22IOInterruptEventSource20interruptEventSourceEP8OSObjectPFvS1_PS_iEP9IOServicei",
    "__ZN28IOFilterInterruptEventSource26filterInterruptEventSourceEP8OSObjectPFvS1_P22IOInterruptEventSourceiEPFbS1_PS_EP9IOServicei",
    "__ZN22IOInterruptEventSource11setWorkLoopEP10IOWorkLoop",
    "__ZN22IOInterruptEventSource12checkForWorkEv",
    "__ZN22IOInterruptEventSource17interruptOccurredEPvP9IOServicei",
    "__ZN21IOInterruptController17registerInterruptEP9IOServiceiPvPFvS2_S2_S2_iES2_",
    "__ZN21IOInterruptController19unregisterInterruptEP9IOServicei",
    "__ZN9IOService17registerInterruptEiP8OSObjectPFvS1_PvPS_iES2_",
    "__ZN9IOService19unregisterInterruptEi",
    # IOMemoryDescriptor / IOBufferMemoryDescriptor / IODMACommand / IOMapper
    "__ZN18IOMemoryDescriptor11withOptionsEPvjjP4taskjP8IOMapper",
    "__ZN18IOMemoryDescriptor19withPhysicalAddressEyyj",
    "__ZN18IOMemoryDescriptor18getPhysicalAddressEv",
    "__ZN24IOBufferMemoryDescriptor11withOptionsEjmm",
    "__ZN24IOBufferMemoryDescriptor18inTaskWithOptionsEP4taskjmm",
    "__ZN12IODMACommand17withSpecificationEPFbPS_NS_9Segment64EPvjEhyNS_14MappingOptionsEyjP8IOMapperS2_",
    "__ZN12IODMACommand17withSpecificationEPFbPS_NS_9Segment64EPvjEPKNS_14SegmentOptionsEjP8IOMapperS2_",
    "__ZN12IODMACommand15genIOVMSegmentsEPFbPS_NS_9Segment64EPvjEPyS2_Pj",
    "__ZN12IODMACommand15genIOVMSegmentsEPyPvPj",
    "__ZN12IODMACommand12OutputHost64EPS_NS_9Segment64EPvj",
    "__ZN12IODMACommand19setMemoryDescriptorEPK18IOMemoryDescriptorb",
    "__ZN12IODMACommand21clearMemoryDescriptorEb",
    "__ZN12IODMACommand7prepareEyybb",
    "__ZN12IODMACommand8completeEbb",
    "__ZN12IODMACommand11synchronizeEj",
    "__ZN11IOMemoryMap18getPhysicalAddressEv",
    "__ZN8IOMapper19copyMapperForDeviceEP9IOService",
    "__ZN8IOMapper28copyMapperForDeviceWithIndexEP9IOServicej",
    "__ZN15IODMAController16notifyDMACommandEP16IODMAEventSourceP12IODMACommandiyy",
    "__ZN16IODMAEventSource15startDMACommandEP12IODMACommandjyy",
    "__ZN16IOGeneralMemoryDescriptor15initWithOptionsEPvjjP4taskjP8IOMapper",
]

SYMBOL_SUBSTRINGS = {
    "g1_os_ioservice_iouserclient": ["IOUserClient", "9IOService", "IOPMrootDomain", "IOPlatformExpert"],
    "g2_workloop_commandgate_interrupt_timer": [
        "IOWorkLoop", "IOCommandGate", "IOInterruptEventSource", "IOFilterInterruptEventSource",
        "IOInterruptController", "IOTimerEventSource",
    ],
    "g3_memorydescriptor_dma_mapper": [
        "IOMemoryDescriptor", "IOBufferMemoryDescriptor", "IODMACommand", "IODMAController",
        "IODMAEventSource", "IOGeneralMemoryDescriptor", "IOMemoryMap", "8IOMapper",
    ],
}

# Exact instruction ranges validated from the local iOS 10.3.3 AppleD5500 135.4.0 text.
APPLE_D5500_TEXT_EXEC_VA = 0xfffffff006781000
APPLE_D5500_TEXT_EXEC_END = 0xfffffff0067a6a9c
GART_ANCHORS = [
    {
        "id": "GART_IFACE_AND_PTE_TABLE_ALLOC",
        "start": 0xfffffff0067821f8,
        "end": 0xfffffff006782850,
        "label": "AppleD5500::initialize_gart (log strings anchor)",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_TEARDOWN",
        "start": 0xfffffff006782d50,
        "end": 0xfffffff006782f64,
        "label": "AppleD5500::teardown_gart (log strings anchor)",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_ADD_MEMORY_DESC",
        "start": 0xfffffff006787078,
        "end": 0xfffffff00678715c,
        "label": "AppleD5500::addMemoryDescToGart (log strings anchor)",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_ADD_DESC_AND_PTE_WRITE",
        "start": 0xfffffff006787304,
        "end": 0xfffffff0067876e4,
        "label": "AppleD5500::addDescToGART (writes per-4KiB PTEs)",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_REGISTER_PROGRAMMING",
        "start": 0xfffffff00678b380,
        "end": 0xfffffff00678b414,
        "label": "GART register programming block (0x1080/0x1010/0x1020/0x1070)",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_TRIGGER_0x1008",
        "start": 0xfffffff006783a28,
        "end": 0xfffffff006783a6c,
        "label": "submitCommandInternal GART-related 0x1008 trigger (0xf00 / 0xf0000)",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_DIRECTORY_ALLOC",
        "start": 0xfffffff006782374,
        "end": 0xfffffff00678239c,
        "label": "4KiB/64KiB-aligned descriptor + 1MiB/2MiB page-table-pool descriptor alloc",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_DUMMY_PAGE_AND_PTE",
        "start": 0xfffffff0067823ac,
        "end": 0xfffffff0067823c0,
        "label": "4KiB dummy page alloc",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_DUMMY_PTE_FORMULA",
        "start": 0xfffffff0067825d4,
        "end": 0xfffffff0067825ec,
        "label": "dummy PTE = ((PA >> 8) & 0xfffffff0) | 1 stored at [this+0xa48]",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_PTE_FILL_LOOP",
        "start": 0xfffffff006782730,
        "end": 0xfffffff006782764,
        "label": "per-4KiB segment -> PTE ((PA >> 8) & 0xfffffff0) | 1",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_DUMMY_DIR_FILL_LOOP",
        "start": 0xfffffff0067827e4,
        "end": 0xfffffff006782808,
        "label": "fills remaining directory entries with dummy PTE",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "GART_ADD_DESC_PTE_WRITE_LOOP",
        "start": 0xfffffff0067875c8,
        "end": 0xfffffff006787604,
        "label": "addDescToGART per-4KiB PTE write loop + alignment check",
        "evidence": "VERIFIED_LOCAL",
    },
    {
        "id": "IODMACOMMAND_WITHSPEC_CALL",
        "start": 0xfffffff006782344,
        "end": 0xfffffff00678236c,
        "label": "IODMACommand::withSpecification call with x6=0 (mapper NULL), x7=0 (refCon)",
        "evidence": "VERIFIED_LOCAL",
    },
]

IOSURFACE_KEY_STRINGS = [
    "IOSurfaceRoot::installMemoryRegions()",
    "virtual IOMemoryDescriptor *IOSurface::getMemoryDescriptor(IOService *)",
    "IOSurface::deviceLockSurface() - CPU cache marked invalid",
    "IOSurfacePlaneInfo",
    "IOSurfacePlaneOffset",
    "IOSurfacePlaneWidth",
    "IOSurfacePlaneHeight",
    "IOSurfacePlaneBytesPerElement",
    "IOSurfacePlaneBytesPerRow",
    "IOSurfacePlaneSize",
    "IOSurfacePlaneBase",
    "IOSurfaceWidth",
    "IOSurfaceHeight",
    "IOSurfaceBytesPerRow",
    "IOSurfaceBytesPerElement",
    "IOSurfaceAllocSize",
    "IOSurfacePixelFormat",
    "IOSurfacePurgeWhenNotInUse",
    "IOSurfaceClient",
    "IOSurfaceRoot",
    "IOCoreSurfaceRoot",
    "IOSurfaceDeviceMemoryRegion",
]

POWER_STRINGS = [
    "AppleARMIODevice", "clock-ids", "clock-gates", "power-gates",
    "enableDeviceClockGated() Exec Time", "callPlatformFunction",
    "setPowerState", "function-pmp_control", "function-mcc_ctrl",
    "%s_POWER_ON", "configVideoClock", "virtual IOReturn ApplePMGR::callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *)",
]


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


def parse_macho(data, base=0):
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IiiIIIII", data, base)
    if magic != 0xfeedfacf:
        raise ValueError("not a little-endian 64-bit Mach-O at 0x%x: 0x%x" % (base, magic))
    out = {
        "header": {
            "magic": hex(magic), "cputype": hex(cputype), "cpusubtype": hex(cpusub),
            "filetype": filetype, "ncmds": ncmds, "sizeofcmds": sizeofcmds, "flags": hex(flags),
            "reserved": reserved,
        },
        "segments": [], "sections": [], "load_commands": [], "symtab": None, "uuid": None,
    }
    off = base + 32
    for i in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        lc = {"index": i, "cmd": hex(cmd), "cmdsize": cmdsize, "offset": off - base}
        if cmd == 0x19:
            segname = data[off + 8:off + 24].split(b"\0", 1)[0].decode("latin1")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(
                "<QQQQIIII", data, off + 24)
            seg = {
                "segname": segname, "vmaddr": vmaddr, "vmsize": vmsize, "fileoff": fileoff,
                "filesize": filesize, "maxprot": maxprot, "initprot": initprot,
                "nsects": nsects, "flags": sflags, "cmd_off": off,
            }
            secs = []
            so = off + 72
            for j in range(nsects):
                sectname = data[so:so + 16].split(b"\0", 1)[0].decode("latin1")
                seg2 = data[so + 16:so + 32].split(b"\0", 1)[0].decode("latin1")
                addr, size = struct.unpack_from("<QQ", data, so + 32)
                soff, align, reloff, nreloc, sflags2, r1, r2, r3 = struct.unpack_from("<IIIIIIII", data, so + 48)
                sec = {
                    "sectname": sectname, "segname": seg2, "addr": addr, "size": size,
                    "offset": soff, "align": align, "flags": hex(sflags2),
                    "zerofill": (sflags2 & 0xff) in (0x1, 0xc), "sect_off": so,
                }
                secs.append(sec)
                out["sections"].append(sec)
                so += 80
            seg["sections"] = secs
            out["segments"].append(seg)
        elif cmd == 0x2:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, off + 8)
            out["symtab"] = {"symoff": symoff, "nsyms": nsyms, "stroff": stroff, "strsize": strsize}
        elif cmd == 0x1b:
            out["uuid"] = data[off + 8:off + 24].hex()
        out["load_commands"].append(lc)
        off += cmdsize
    return out


class KernelImage:
    def __init__(self, path):
        self.path = path
        self.data = Path(path).read_bytes()
        self.size = len(self.data)
        self.sha256 = sha256_bytes(self.data)
        self.m = parse_macho(self.data, 0)
        self.segments = self.m["segments"]
        self.sections = self.m["sections"]
        self.uuid = self.m["uuid"]
        self.symbols = []
        self.sym_by_name = {}
        self.sym_by_va = {}
        self.sym_vas = []
        self._parse_symtab()
        self.prelink = self._parse_prelink()

    def vm2off(self, vm, size=1):
        for s in self.segments:
            if s["filesize"] == 0:
                continue
            if s["vmaddr"] <= vm and vm + size <= s["vmaddr"] + s["filesize"]:
                return s["fileoff"] + (vm - s["vmaddr"])
        return None

    def read_vm(self, vm, n):
        off = self.vm2off(vm, n)
        if off is None:
            return None
        return self.data[off:off + n]

    def read_cstr(self, vm, maxlen=320):
        out = bytearray()
        for i in range(maxlen):
            b = self.read_vm(vm + i, 1)
            if not b:
                break
            if b[0] == 0:
                break
            if 32 <= b[0] < 127 or b[0] in (9, 10, 13):
                out.append(b[0])
            else:
                return None
        if not out:
            return None
        return out.decode("ascii", "replace")

    def _parse_symtab(self):
        st = self.m.get("symtab")
        if not st or st["nsyms"] == 0:
            return
        symoff = st["symoff"]
        stroff = st["stroff"]
        strsize = st["strsize"]
        strtab = self.data[stroff:stroff + strsize]
        for i in range(st["nsyms"]):
            off = symoff + i * 16
            if off + 16 > len(self.data):
                break
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", self.data, off)
            if n_strx >= len(strtab):
                continue
            end = strtab.find(b"\0", n_strx)
            if end < 0:
                end = len(strtab)
            name = strtab[n_strx:end].decode("utf-8", "replace")
            if not name:
                continue
            rec = {"name": name, "value": n_value, "type": n_type, "sect": n_sect}
            self.symbols.append(rec)
            self.sym_by_name[name] = n_value
            self.sym_by_va.setdefault(n_value, name)
        self.sym_vas = sorted(self.sym_by_va)

    def lookup_symbol(self, value, max_back=0x400):
        if value in self.sym_by_va:
            return self.sym_by_va[value], 0
        # binary-search nearest at or below value (bounded)
        import bisect
        idx = bisect.bisect_right(self.sym_vas, value) - 1
        if idx >= 0:
            va = self.sym_vas[idx]
            if 0 <= value - va <= max_back:
                return self.sym_by_va[va], value - va
        return None, None

    def _parse_prelink(self):
        seg = None
        for s in self.segments:
            if s["segname"] == "__PRELINK_INFO":
                seg = s
                break
        if seg is None:
            return {"present": False, "entries": [], "entry_count": 0}
        raw = self.data[seg["fileoff"]:seg["fileoff"] + seg["filesize"]].rstrip(b"\0")
        # The segment is an XML fragment beginning with <dict> (no XML header/plist wrapper).
        root = ET.fromstring(b"<plist>" + raw + b"</plist>")
        top = root[0]
        top_dict = self._et_dict(top)
        arr_el = None
        for k, v in top_dict.items():
            if k == "_PrelinkInfoDictionary":
                arr_el = v
                break
        entries = []
        if arr_el is not None and isinstance(arr_el, list):
            for item in arr_el:
                if isinstance(item, dict):
                    entries.append(item)
        return {
            "present": True,
            "segment": {"vmaddr": seg["vmaddr"], "fileoff": seg["fileoff"], "filesize": seg["filesize"]},
            "entry_count": len(entries),
            "entries": entries,
            "raw_sha256": sha256_bytes(raw),
            "top_level_keys": sorted(top_dict.keys()),
        }

    @staticmethod
    def _et_val(el):
        if el.tag == "dict":
            return KernelImage._et_dict(el)
        if el.tag == "array":
            return [KernelImage._et_val(c) for c in list(el)]
        if el.tag == "true":
            return True
        if el.tag == "false":
            return False
        return el.text if el.text is not None else ""

    @staticmethod
    def _et_dict(el):
        out = {}
        ch = list(el)
        for i in range(0, len(ch) - 1, 2):
            key = ch[i].text if ch[i].text is not None else ""
            out[key] = KernelImage._et_val(ch[i + 1])
        return out

    def kext_entries(self):
        out = []
        for e in self.prelink["entries"]:
            bid = e.get("CFBundleIdentifier")
            if not bid:
                continue
            la = e.get("_PrelinkExecutableLoadAddr")
            try:
                load_addr = int(la, 16) if isinstance(la, str) else int(la)
            except Exception:
                continue
            sz = e.get("_PrelinkExecutableSize")
            try:
                size = int(sz, 16) if isinstance(sz, str) else int(sz)
            except Exception:
                size = 0
            out.append({"bundle_id": bid, "load_addr": load_addr, "size": size,
                        "bundle_path": e.get("_PrelinkBundlePath"), "version": e.get("CFBundleVersion"),
                        "personalities": e.get("IOKitPersonalities"), "entry": e})
        return out


def extract_embedded_slice(img, kext, out_path):
    """Synthesize a standalone Mach-O image for objdump from kernelcache bytes.

    Embedded kext headers in this 14G60 kernelcache retain file offsets that do
    not all map linearly; each VM segment is therefore copied through the top
    level kernelcache VM map into a fresh file whose offsets are consistent.
    """
    load_addr = kext["load_addr"]
    hdr_off = img.vm2off(load_addr, 32)
    if hdr_off is None:
        raise ValueError("kext header VM not mapped: %s @0x%x" % (kext["bundle_id"], load_addr))
    # Parse load commands directly from kernelcache position.
    data = img.data
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IiiIIIII", data, hdr_off)
    if magic != 0xfeedfacf:
        raise ValueError("embedded header magic mismatch for %s: 0x%x" % (kext["bundle_id"], magic))
    hdr_len = 32 + sizeofcmds
    header = bytearray(data[hdr_off:hdr_off + hdr_len])
    # First pass: parse segments and update copy offsets.
    out = bytearray(header)
    cur = (hdr_len + 0xFFF) & ~0xFFF
    seg_meta = []
    off = 32
    for i in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", header, off)
        if cmd == 0x19:
            segname = header[off + 8:off + 24].split(b"\0", 1)[0].decode("latin1")
            vmaddr, vmsize, fo, fs, maxp, initp, nsects, sflags = struct.unpack_from("<QQQQIIII", header, off + 24)
            if fs > 0:
                src = img.vm2off(vmaddr, fs)
                if src is None:
                    raise ValueError("segment %s of %s not mapped at 0x%x size 0x%x" %
                                     (segname, kext["bundle_id"], vmaddr, fs))
                newfo = cur
                need = newfo + fs
                if len(out) < need:
                    out.extend(b"\0" * (need - len(out)))
                out[newfo:newfo + fs] = data[src:src + fs]
                struct.pack_into("<QQ", out, off + 40, newfo, fs)
                cur = (newfo + fs + 0xFFF) & ~0xFFF
                seg_meta.append({"segname": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                                 "fileoff": newfo, "filesize": fs})
                secs_meta = []
                so = off + 72
                for j in range(nsects):
                    sectname = header[so:so + 16].split(b"\0", 1)[0].decode("latin1")
                    sec_addr, sec_size = struct.unpack_from("<QQ", header, so + 32)
                    sec_flags = struct.unpack_from("<I", header, so + 64)[0]
                    if sec_size > 0 and vmaddr <= sec_addr < vmaddr + vmsize and (sec_flags & 0xff) not in (0x1, 0xc):
                        struct.pack_into("<I", out, so + 48, newfo + (sec_addr - vmaddr))
                    else:
                        struct.pack_into("<I", out, so + 48, 0)
                    secs_meta.append({"sectname": sectname, "addr": sec_addr, "size": sec_size})
                    so += 80
                seg_meta[-1]["sections"] = secs_meta
            else:
                struct.pack_into("<QQ", out, off + 40, 0, 0)
                so = off + 72
                for j in range(nsects):
                    struct.pack_into("<I", out, so + 48, 0)
                    so += 80
        off += cmdsize
    Path(out_path).write_bytes(out)
    return {"segments": seg_meta, "synthetic_bytes": len(out), "header_sha256": sha256_bytes(bytes(header))}


def parse_disasm_file(path):
    out = []
    ins_re = re.compile(r"^([0-9a-f]+):\s+(.+)$")
    for line in Path(path).read_text(errors="replace").splitlines():
        m = ins_re.match(line.strip())
        if not m:
            continue
        addr = int(m.group(1), 16)
        text = m.group(2).strip()
        parts = text.split(None, 1)
        mn = parts[0]
        ops = parts[1] if len(parts) > 1 else ""
        out.append({"addr": addr, "mn": mn, "ops": ops, "text": text})
    return out


def run_objdump(image_path, out_path):
    exe = "/usr/bin/objdump"
    if not os.path.exists(exe):
        exe = shutil.which("objdump")
    if not exe:
        raise RuntimeError("objdump not found")
    with open(out_path, "wb") as fh:
        p = subprocess.run([exe, "-d", "--macho", "--no-show-raw-insn", str(image_path)],
                           stdout=fh, stderr=subprocess.PIPE, timeout=180)
    err = p.stderr.decode("utf-8", "replace")
    if p.returncode != 0:
        raise RuntimeError("objdump failed rc=%d: %s" % (p.returncode, err[:400]))
    return parse_disasm_file(out_path)


def decode_arm64_adrp(insn, pc):
    if (insn & 0x9F000000) != 0x90000000:
        return None, None
    rd = insn & 0x1F
    immlo = (insn >> 29) & 0x3
    immhi = (insn >> 5) & 0x7FFFF
    imm = ((immhi << 2) | immlo) << 12
    if imm & (1 << 32):
        imm -= 1 << 33
    return (pc & ~0xFFF) + imm, rd


def decode_arm64_ldr64_uoff(insn):
    if (insn & 0xFFC00000) != 0xF9400000:
        return None, None, None
    imm12 = (insn >> 10) & 0xFFF
    rn = (insn >> 5) & 0x1F
    rt = insn & 0x1F
    return rn, rt, imm12 * 8


def analyze_imports(img, kext_meta, slice_path, slice_info):
    """Decode __stubs -> __got -> kernel symtab names for an embedded image."""
    data = Path(slice_path).read_bytes()
    m = parse_macho(data, 0)
    sec_by_name = {}
    for s in m["sections"]:
        sec_by_name.setdefault((s["segname"], s["sectname"]), s)
    stubs_sec = sec_by_name.get(("__TEXT_EXEC", "__stubs"))
    got_sec = sec_by_name.get(("__DATA_CONST", "__got"))
    got_entries = []
    if got_sec:
        for i in range(got_sec["size"] // 8):
            va = got_sec["addr"] + i * 8
            off = got_sec["offset"] + i * 8
            val = u64(data, off)
            name, delta = img.lookup_symbol(val)
            got_entries.append({"index": i, "slot": va, "value": val, "sym": name, "delta": delta})
    stubs = []
    if stubs_sec:
        # 12-byte stubs: adrp x16; ldr x16,[x16,#imm]; br x16
        for i in range(stubs_sec["size"] // 12):
            off = stubs_sec["offset"] + i * 12
            va = stubs_sec["addr"] + i * 12
            i0, i1, i2 = struct.unpack_from("<III", data, off)
            page, rd0 = decode_arm64_adrp(i0, va)
            rn, rt, imm = decode_arm64_ldr64_uoff(i1)
            slot = page + imm if page is not None and imm is not None else None
            val = None
            name = None
            if slot is not None:
                off2 = None
                for s in m["segments"]:
                    if s["fileoff"] and s["vmaddr"] <= slot < s["vmaddr"] + s["filesize"]:
                        off2 = s["fileoff"] + (slot - s["vmaddr"])
                        break
                if off2 is not None and off2 + 8 <= len(data):
                    val = u64(data, off2)
                    name, _ = img.lookup_symbol(val)
            stubs.append({"index": i, "addr": va, "got_slot": slot, "got_value": val,
                          "import_sym": name})
    return {"got_count": len(got_entries), "stub_count": len(stubs),
            "unresolved_got": sum(1 for g in got_entries if not g["sym"]),
            "unresolved_stubs": sum(1 for s in stubs if not s["import_sym"]),
            "stubs": stubs, "got": got_entries}


def instruction_slice(dis, start, end):
    return [{"addr": "0x%x" % i["addr"], "insn": i["text"]} for i in dis if start <= i["addr"] < end]


def find_calls(dis, target):
    out = []
    for i in dis:
        if i["mn"] in ("bl", "b") and i["ops"].strip() == "0x%x" % target:
            out.append("0x%x" % i["addr"])
    return out


def scan_string_refs(img, dis, va_start, va_end, wanted_strings=None):
    """Find adrp/add pairs pointing into [va_start, va_end), optionally filtered."""
    res = []
    want = set(wanted_strings) if wanted_strings else None
    n = len(dis)
    for idx, ins in enumerate(dis):
        if ins["mn"] != "adrp":
            continue
        m = re.search(r";\s*(0x[0-9a-f]+)", ins["ops"])
        if not m:
            continue
        page = int(m.group(1), 16)
        reg = ins["ops"].split()[0].rstrip(",")
        for j in range(idx + 1, min(idx + 5, n)):
            ins2 = dis[j]
            if ins2["mn"] != "add":
                continue
            parts = ins2["ops"].split(",")
            if len(parts) < 2:
                continue
            if parts[0].strip() != reg or parts[1].strip() != reg:
                continue
            m2 = re.search(r"#(0x[0-9a-f]+|\d+)", parts[2] if len(parts) > 2 else "")
            if not m2:
                break
            imm = int(m2.group(1), 0)
            if len(parts) > 3 and "lsl" in parts[3]:
                mm = re.search(r"#(\d+)", parts[3])
                if mm:
                    imm <<= int(mm.group(1))
            tgt = page + imm
            if va_start <= tgt < va_end:
                s = img.read_cstr(tgt)
                if s and (want is None or any(w in s for w in want)):
                    res.append({"insn_addr": "0x%x" % ins["addr"], "target_va": "0x%x" % tgt, "string": s})
            break
    return res


def find_function_bounds(dis, addr):
    """Lightweight nearest-prologue heuristic; labelled heuristic in output."""
    idx = None
    for k, ins in enumerate(dis):
        if ins["addr"] == addr:
            idx = k
            break
    if idx is None:
        return None, None
    start_i = idx
    for k in range(idx, max(-1, idx - 400), -1):
        if dis[k]["mn"] == "stp" and "x29, x30" in dis[k]["ops"]:
            start_i = k
            break
      
    end_i = idx
    for k in range(idx, min(len(dis), idx + 1200)):
        if dis[k]["mn"] in ("ret", "retab"):
            end_i = k
            break
    return "0x%x" % dis[start_i]["addr"], "0x%x" % dis[end_i]["addr"]


def build_manifest(args):
    img = KernelImage(args.kernelcache)
    log = []
    def emit(s=""):
        print(s)
        log.append(s)

    emit("=== KG0/M0 14G60 offline static audit ===")
    emit("time_utc: %s" % datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    emit("kernelcache: %s" % img.path)
    emit("kernelcache_size: %d" % img.size)
    emit("kernelcache_sha256: %s" % img.sha256)
    emit("kernelcache_uuid: %s" % img.uuid)
    if img.sha256 != EXPECTED_KERNELCACHE_SHA256:
        emit("WARN: kernelcache SHA-256 differs from the documented 14G60 baseline (%s)" % EXPECTED_KERNELCACHE_SHA256)
    if img.size != EXPECTED_KERNELCACHE_SIZE:
        emit("WARN: kernelcache size differs from documented 28,491,776 B")
    emit("top_segments: %d  sections: %d  symtab_symbols: %d  prelink_entries: %d" % (
        len(img.segments), len(img.sections), len(img.symbols), img.prelink.get("entry_count", 0)))
    emit("prelink_info: segment=%s entry_count=%d raw_sha256=%s" % (
        img.prelink.get("segment"), img.prelink.get("entry_count", 0), img.prelink.get("raw_sha256")))

    workdir = Path(args.workdir).resolve()
    if not (str(workdir) == "/tmp" or str(workdir) == "/private/tmp" or
            str(workdir).startswith("/tmp/") or str(workdir).startswith("/private/tmp/")):
        raise ValueError("workdir must be under /tmp; Mach-O outputs are not allowed in P2 or the research tree")
    workdir.mkdir(parents=True, exist_ok=True)

    # Locate target embedded kexts.
    all_kexts = img.kext_entries()
    by_bundle = {}
    for k in all_kexts:
        by_bundle.setdefault(k["bundle_id"], k)
    target_info = {}
    all_imports = {}
    disasm = {}
    for name, bid in TARGET_BUNDLES.items():
        k = by_bundle.get(bid)
        if not k:
            target_info[name] = {"bundle_id": bid, "found": False}
            continue
        # Collect personalities matching vxd,s5l8920x or provider class.
        slice_path = workdir / ("%s.img" % name)
        try:
            sinfo = extract_embedded_slice(img, k, slice_path)
            dis_path = workdir / ("%s.disasm.txt" % name)
            dis = run_objdump(slice_path, dis_path)
            disasm[name] = dis
            imps = analyze_imports(img, k, slice_path, sinfo)
            all_imports[name] = imps
            target_info[name] = {
                "bundle_id": bid, "found": True, "load_addr": "0x%x" % k["load_addr"],
                "executable_size": k["size"], "version": k["version"],
                "bundle_path": k["bundle_path"],
                "slice": {"synthetic_path": str(slice_path), "synthetic_bytes": sinfo["synthetic_bytes"],
                          "segments": sinfo["segments"]},
                "imports_summary": {"got_count": imps["got_count"], "stub_count": imps["stub_count"],
                                    "unresolved_got": imps["unresolved_got"],
                                    "unresolved_stubs": imps["unresolved_stubs"]},
                "n_insns": len(dis),
            }
            emit("target %-18s %s load=0x%x size=0x%x stubs=%d got=%d unresolved_stubs=%d insns=%d" % (
                name, bid, k["load_addr"], k["size"], imps["stub_count"], imps["got_count"],
                imps["unresolved_stubs"], len(dis)))
        except Exception as e:
            target_info[name] = {"bundle_id": bid, "found": True, "error": str(e)}
            emit("target %-18s ERROR: %s" % (name, e))

    # Collect personalities relevant to vxd/AppleARMIODevice across all prelink entries.
    def summarize_personalities(pers):
        slim = {}
        if not isinstance(pers, dict):
            return slim
        for pname, pval in pers.items():
            if not isinstance(pval, dict):
                continue
            s = json.dumps(pval)
            if "vxd,s5l8920x" in s or pval.get("IOProviderClass") == "AppleARMIODevice":
                slim[pname] = {k: pval.get(k) for k in
                               ("IOClass", "IOProviderClass", "IONameMatch", "IOProbeScore", "CFBundleIdentifier")
                               if k in pval}
        return slim

    relevant_personalities = []
    for k in all_kexts:
        slim = summarize_personalities(k.get("personalities"))
        if slim:
            relevant_personalities.append({
                "bundle_id": k["bundle_id"], "version": k["version"],
                "load_addr": "0x%x" % k["load_addr"], "IOKitPersonalities": slim,
            })
    emit("relevant_personalities: %d" % len(relevant_personalities))

    # Kernel symbol groups.
    sym_all = img.symbols
    exact_selected = []
    for name in KERNEL_SYMBOL_EXACT:
        if name in img.sym_by_name:
            exact_selected.append({"mangled": name, "address": "0x%x" % img.sym_by_name[name],
                                   "evidence": "VERIFIED_LOCAL (kernelcache LC_SYMTAB)"})
    groups = {}
    for gname, subs in SYMBOL_SUBSTRINGS.items():
        hits = []
        for rec in sym_all:
            if any(sub in rec["name"] for sub in subs):
                hits.append({"mangled": rec["name"], "address": "0x%x" % rec["value"]})
        groups[gname] = {"symbol_count": len(hits), "symbols": hits}
    # explicit lookup table of core symbols (curated, exact names)
    emit("curated_kernel_symbols_present: %d/%d" % (len(exact_selected), len(KERNEL_SYMBOL_EXACT)))

    # AppleD5500 textual/disasm evidence.
    d5 = disasm.get("AppleD5500")
    if d5 is None:
        raise RuntimeError("AppleD5500 disassembly unavailable; cannot build GART/IOSurface anchors")
    ad5_info = target_info["AppleD5500"]
    stubs = all_imports["AppleD5500"]["stubs"]
    got = all_imports["AppleD5500"]["got"]
    stub_by_sym = {}
    for st in stubs:
        if st["import_sym"]:
            stub_by_sym.setdefault(st["import_sym"], []).append(st["addr"])
    got_by_sym = {}
    for g in got:
        if g["sym"]:
            got_by_sym.setdefault(g["sym"], []).append(g)

    def calls_to_import(sym):
        addrs = []
        for st_addr in stub_by_sym.get(sym, []):
            addrs.extend(find_calls(d5, st_addr))
        return sorted(set(addrs), key=lambda x: int(x, 16))

    # ------------------------------------------------------------------
    # g1: OSObject / IOService / IOUserClient lifecycle
    # ------------------------------------------------------------------
    g1 = {
        "group": "OSObject / IOService / IOUserClient lifecycle and async notification",
        "status": "PARTIAL_STATIC_EXTRACTED",
        "evidence_grade": "VERIFIED_LOCAL for symbol addresses and bit patterns; ABI struct layout UNVERIFIED unless noted",
        "kernel_symbols": [h for h in groups["g1_os_ioservice_iouserclient"]["symbols"]
                           if any(k in h["mangled"] for k in KERNEL_SYMBOL_EXACT[:35])][:120],
        "curated_symbols": [x for x in exact_selected if "IOUserClient" in x["mangled"] or "IOService" in x["mangled"]],
        "apple_d5500_imports": {
            "sendAsyncResult64": got_by_sym.get("__ZN12IOUserClient17sendAsyncResult64EPyiS0_j", []),
            "setAsyncReference64": got_by_sym.get("__ZN12IOUserClient19setAsyncReference64EPyP8ipc_portyy", []),
            "releaseNotificationPort": got_by_sym.get("__ZN12IOUserClient23releaseNotificationPortEP8ipc_port", []),
            "initWithTask": got_by_sym.get("__ZN12IOUserClient12initWithTaskEP4taskPvj", []),
            "sendAsyncResult64_call_sites": calls_to_import("__ZN12IOUserClient17sendAsyncResult64EPyiS0_j"),
            "setAsyncReference64_call_sites": calls_to_import("__ZN12IOUserClient19setAsyncReference64EPyP8ipc_portyy"),
            "releaseNotificationPort_call_sites": calls_to_import("__ZN12IOUserClient23releaseNotificationPortEP8ipc_port"),
        },
        "external_dispatch_table": {},
        "unverified": [
            "IOExternalMethodDispatch structure layout semantics not independently revalidated from local binary; relies on public xnu-3789.70.16 header + P1.1 evidence",
            "Device-side sendAsyncResult64 semaphore/reference counting and bounded queue behavior not statically proven",
            "copyClientEntitlement symbol exists in kernelcache but its runtime policy/entitlement names are UNVERIFIED",
        ],
    }
    # Read the 9-entry dispatch table at fixed VA from AppleD5500 __DATA_CONST if mapped.
    disp_va = 0xfffffff006ef4508
    raw = img.read_vm(disp_va, 9 * 24)
    if raw is not None:
        entries = []
        for i in range(9):
            fn, in_cnt, in_sz, out_cnt, out_sz = struct.unpack_from("<QIIII", raw, i * 24)
            entries.append({"selector": i, "entry_va": "0x%x" % (disp_va + i * 24),
                            "function": "0x%x" % fn, "scalar_in_count": in_cnt,
                            "struct_in_size": in_sz, "scalar_out_count": out_cnt,
                            "struct_out_size": out_sz,
                            "within_apple_d5500_text": bool(APPLE_D5500_TEXT_EXEC_VA <= fn < APPLE_D5500_TEXT_EXEC_END)})
        g1["external_dispatch_table"] = {
            "table_va": "0x%x" % disp_va, "entry_size": 24, "entries": entries,
            "sha256": sha256_bytes(raw), "evidence": "VERIFIED_LOCAL (kernelcache bytes + struct fields per public IOUserClient.h)",
        }
    # externalMethod override lookup
    ext_calls = [{"addr": "0x%x" % i["addr"], "insn": i["text"]} for i in d5
                 if i["addr"] == 0xfffffff006788428 or (0xfffffff006788428 <= i["addr"] < 0xfffffff006788460)]
    g1["external_method_override_anchor"] = {
        "range": "0xfffffff006788428..0xfffffff006788460",
        "instructions": ext_calls,
        "evidence": "VERIFIED_LOCAL (disassembly)",
    }

    # ------------------------------------------------------------------
    # g2: workloop / command gate / interrupts / timers
    # ------------------------------------------------------------------
    g2 = {
        "group": "IOWorkLoop / IOCommandGate / IOInterruptEventSource / IOTimerEventSource",
        "status": "PARTIAL_STATIC_EXTRACTED",
        "kernel_symbols": groups["g2_workloop_commandgate_interrupt_timer"]["symbols"],
        "curated_symbols": [x for x in exact_selected if any(k in x["mangled"] for k in
                           ("IOWorkLoop", "IOCommandGate", "IOInterruptEventSource", "IOFilterInterruptEventSource", "IOTimerEventSource", "registerInterrupt"))],
        "apple_d5500_imports": {
            "IOFilterInterruptEventSource::filterInterruptEventSource": got_by_sym.get(
                "__ZN28IOFilterInterruptEventSource26filterInterruptEventSourceEP8OSObjectPFvS1_P22IOInterruptEventSourceiEPFbS1_PS_EP9IOServicei", []),
            "IOFilterInterruptEventSource_call_sites": calls_to_import(
                "__ZN28IOFilterInterruptEventSource26filterInterruptEventSourceEP8OSObjectPFvS1_P22IOInterruptEventSourceiEPFbS1_PS_EP9IOServicei"),
            "IOWorkLoop::workLoop": got_by_sym.get("__ZN10IOWorkLoop8workLoopEv", []),
            "IOWorkLoop_call_sites": calls_to_import("__ZN10IOWorkLoop8workLoopEv"),
            "IOCommandGate::commandGate": got_by_sym.get("__ZN13IOCommandGate11commandGateEP8OSObjectPFiS1_PvS2_S2_S2_E", []),
            "IOCommandGate_call_sites": calls_to_import("__ZN13IOCommandGate11commandGateEP8OSObjectPFiS1_PvS2_S2_S2_E"),
            "IOTimerEventSource::timerEventSource": got_by_sym.get("__ZN18IOTimerEventSource16timerEventSourceEP8OSObjectPFvS1_PS_E", []),
            "IOTimerEventSource_call_sites": calls_to_import("__ZN18IOTimerEventSource16timerEventSourceEP8OSObjectPFvS1_PS_E"),
        },
        "unverified": [
            "IRQ registration path on device uses IOFilterInterruptEventSource import; actual IRQ line(s)/controller binding and ownership semantics are UNVERIFIED",
            "Public XNU headers define these classes; iOS 10.3.3 closed binary implementation semantics beyond symbol presence are UNVERIFIED",
        ],
    }

    # ------------------------------------------------------------------
    # g3: memory descriptor / DMA command / mapper
    # ------------------------------------------------------------------
    g3 = {
        "group": "IOMemoryDescriptor / IOBufferMemoryDescriptor / IODMACommand / IOMapper",
        "status": "PARTIAL_STATIC_EXTRACTED",
        "kernel_symbols": groups["g3_memorydescriptor_dma_mapper"]["symbols"],
        "curated_symbols": [x for x in exact_selected if any(k in x["mangled"] for k in
                           ("IOMemoryDescriptor", "IOBufferMemoryDescriptor", "IODMACommand", "IOMemoryMap", "IOMapper", "IODMAController", "IODMAEventSource"))],
        "apple_d5500_imports": {
            "IODMACommand::withSpecification": got_by_sym.get(
                "__ZN12IODMACommand17withSpecificationEPFbPS_NS_9Segment64EPvjEhyNS_14MappingOptionsEyjP8IOMapperS2_", []),
            "IODMACommand_call_sites": calls_to_import(
                "__ZN12IODMACommand17withSpecificationEPFbPS_NS_9Segment64EPvjEhyNS_14MappingOptionsEyjP8IOMapperS2_"),
            "IOMemoryDescriptor::getPhysicalAddress": got_by_sym.get(
                "__ZN18IOMemoryDescriptor18getPhysicalAddressEv", []),
            "getPhysicalAddress_call_sites": calls_to_import("__ZN18IOMemoryDescriptor18getPhysicalAddressEv"),
            "IOBufferMemoryDescriptor::withOptions": got_by_sym.get(
                "__ZN24IOBufferMemoryDescriptor11withOptionsEjmm", []),
            "IOBufferMemoryDescriptor_call_sites": calls_to_import("__ZN24IOBufferMemoryDescriptor11withOptionsEjmm"),
        },
        "with_specification_register_evidence": {
            "range": "0xfffffff006782344..0xfffffff00678236c",
            "instructions": instruction_slice(d5, 0xfffffff006782344, 0xfffffff00678236c),
            "interpretation": "AAPCS64 arguments: x6=#0 (IOMapper* mapper=NULL), x7=#0 (refCon=NULL); matches P1.1 F6 correction, conclusion unchanged (no DART mapper object passed).",
            "evidence": "VERIFIED_LOCAL (instructions); semantic parameter names per P1.2/P1.3 external evidence + public header",
        },
        "unverified": [
            "IOMemoryDescriptor/IODMACommand struct layouts and object ownership/refcount rules are not re-extracted from private binary; public header ABI match is UNVERIFIED for closed 10.3.3",
            "IOSurface getMemoryDescriptor pointer ownership/refcount is not closed (see g4)",
        ],
    }

    # ------------------------------------------------------------------
    # g4: IOSurface / IOCoreSurfaceRoot private ABI
    # ------------------------------------------------------------------
    iso = target_info.get("IOSurface", {"found": False})
    iso_dis = disasm.get("IOSurface", [])
    iso_strings = {}
    if iso.get("found") and "error" not in iso:
        # Locate cstring section of IOSurface from embedded metadata/slice.
        slice_m = parse_macho(Path(iso["slice"]["synthetic_path"]).read_bytes(), 0)
        csec = None
        for s in slice_m["sections"]:
            if s["sectname"] == "__cstring":
                csec = s
                break
        if csec:
            rawc = img.read_vm(csec["addr"], csec["size"])
            if rawc is not None:
                for st in IOSURFACE_KEY_STRINGS:
                    needle = st.encode()
                    pos = rawc.find(needle)
                    if pos >= 0:
                        va = csec["addr"] + pos
                        xrefs = scan_string_refs(img, iso_dis, csec["addr"], csec["addr"] + csec["size"], [st])
                        # Keep only exact target strings matching this needle.
                        xrefs = [x for x in xrefs if x["string"].startswith(st)]
                        fn_start, fn_end = (None, None)
                        if xrefs:
                            fn_start, fn_end = find_function_bounds(iso_dis, int(xrefs[0]["insn_addr"], 16))
                        iso_strings[st] = {
                            "string_va": "0x%x" % va, "xrefs": xrefs,
                            "heuristic_function_start": fn_start, "heuristic_function_end": fn_end,
                        }
    # Deeper vtable/field/ownership probe (pure static, 14G60-specific).
    if iso.get("found") and "error" not in iso and iso_dis:
        deep_iso = kg0_private_abi.analyze_iosurface(img, iso, iso_dis, d5)
    else:
        deep_iso = {"status": "UNAVAILABLE", "reason": "IOSurface embedded image/disassembly unavailable"}
    # AppleD5500 IOCoreSurfaceRoot vtable call sequence (allocateKernelMemory).
    d5_slot_anchors = [
        {"id": "root_object_load", "addr": 0xfffffff006783f30,
         "insn": "ldr x24, [x28, #0x2370]", "meaning": "this+0x2370 stores IOCoreSurfaceRoot object pointer"},
        {"id": "root_vtable_slot_0x558", "addr": 0xfffffff006783f38,
         "insn": "ldr x23, [x8, #0x558]", "meaning": "root vptr 0x6ec0f38 slot +0x558 -> 0x65579f0; task-validated lookup wrapper taking (root, x1=id, x2=current_task), returning OSObject::retain'ed surface (see g4.deep_static_abi)"},
        {"id": "returned_surface_slot_0x220", "addr": 0xfffffff006783f5c,
         "insn": "ldr x8, [x8, #0x220]", "meaning": "surface vptr 0x6ec0548 slot +0x220 -> 0x6553a1c deviceLockSurface; returns IOReturn, caller checks w0==0; error string at 0x5ec5695"},
        {"id": "surface_slot_0xc8", "addr": 0xfffffff006783f8c,
         "insn": "ldr x8, [x8, #0xc8]", "meaning": "surface slot +0xc8 -> 0x6552cec getMemoryDescriptor(IOService*); returns borrowed IOMemoryDescriptor* which AppleD5500 immediately retains via descriptor vtable +0x20 (OSObject::retain) at 0x6783fac"},
        {"id": "descriptor_slot_0xd0", "addr": 0xfffffff006783fbc,
         "insn": "ldr x8, [x8, #0xd0]", "meaning": "called on retained descriptor object (x24), not on IOSurface; w1=0; descriptor-specific call, semantics not needed for surface ABI"},
        {"id": "surface_slot_0xd8", "addr": 0xfffffff006783fdc,
         "insn": "ldr x8, [x8, #0xd8]", "meaning": "surface slot +0xd8 -> 0x6552e00; returns plane+0xc (IOSurfacePlaneOffset) or this+0xa0 (IOSurfaceOffset) for plane index w1=0/1; called twice"},
        {"id": "surface_slot_0xe0", "addr": 0xfffffff00678400c,
         "insn": "ldr x8, [x8, #0xe0]", "meaning": "surface slot +0xe0 -> 0x6552f50; returns plane+0x10 (IOSurfacePlaneBytesPerRow) or this+0x98 (IOSurfaceBytesPerRow)"},
        {"id": "surface_slot_0x108", "addr": 0xfffffff00678403c,
         "insn": "ldr x8, [x8, #0x108]", "meaning": "surface slot +0x108 -> 0x6552ea8; returns plane+0x4 (IOSurfacePlaneHeight) or this+0x94 (IOSurfaceHeight)"},
        {"id": "surface_slot_0x100", "addr": 0xfffffff00678406c,
         "insn": "ldr x8, [x8, #0x100]", "meaning": "surface slot +0x100 -> 0x6552e70; returns plane+0x0 (IOSurfacePlaneWidth) or this+0x90 (IOSurfaceWidth)"},
        {"id": "surface_slot_0x228", "addr": 0xfffffff006784120,
         "insn": "ldr x8, [x8, #0x228]", "meaning": "surface slot +0x228 -> 0x6553a80 deviceUnlockSurface; called with w1=0 after mapping/GART setup, caller checks w0==0; error string at 0x5ec57a6"},
        {"id": "buffer_vtable_0x140_context", "addr": 0xfffffff006783f0c,
         "insn": "ldr x8, [x8, #0x140]", "meaning": "called on IOBufferMemoryDescriptor-like object (not a surface slot); context only"},
    ]
    # String refs in allocateKernelMemory function range.
    alloc_string_refs = scan_string_refs(img, d5, 0xfffffff005ec2740, 0xfffffff005ec2740 + 0x220a8)
    alloc_in_fn = [x for x in alloc_string_refs if 0xfffffff006783d9c <= int(x["insn_addr"], 16) < 0xfffffff00678429c]
    g4 = {
        "group": "IOSurface / IOCoreSurfaceRoot private ABI",
        "status": (deep_iso.get("status", "UNAVAILABLE") + " / RUNTIME_UNVERIFIED"),
        "iosurface_embedded": iso,
        "key_strings_and_xrefs": iso_strings,
        "apple_d5500_vtable_call_anchors": d5_slot_anchors,
        "allocate_kernel_memory_string_refs": alloc_in_fn,
        "deep_static_abi": deep_iso,
        "resolved_private_abi_fields": [
            "surface vptr 0x6ec0548 slots +0xc8/+0xd0/+0xd8/+0xe0/+0xe8/+0xf0/+0xf8/+0x100/+0x108/+0x110/+0x220/+0x228 mapped to exact 0x655... functions and verified against local instruction bytes (see deep_static_abi)",
            "IOSurface global/plane field layout mapped from property-parser stores: width/height/bytesPerRow/offset/allocSize/planeCount at this+0x90/0x94/0x98/0xa0/0xac/0xb0 and plane stride 0x50 fields (width 0x0, height 0x4, base 0x8, offset 0xc, bytesPerRow 0x10, size 0x14, bytesPerElement 0x18, elementWidth 0x1a, elementHeight 0x1b)",
            "root vptr 0x6ec0f38 slots +0x538 (internal lookup 0x6557960) and +0x558 (task wrapper 0x65579f0) verified; wrapper validates task client, locks root+0x108, calls internal lookup, retains surface via OSObject::retain (vtable +0x20 = 0x746cdd0) and returns retained object",
            "getMemoryDescriptor returns borrowed descriptor (cached this+0x1f0 or this+0x38); AppleD5500 immediately retains it via descriptor vtable +0x20 before use",
            "deviceLockSurface +0x220 returns IOReturn 0 on success, ignores w1, manages this+0x24/0x23 flags and this+0x80 lock; deviceUnlockSurface +0x228 takes flags w1 and when bit0==0 invokes vtable +0x1b8(self,1,1) and bumps *(this+0xc0)+8",
        ],
        "unresolved_private_abi_fields": deep_iso.get("remaining_caveats", [
            "static call-shape closure still requires KG1/KG2 runtime validation",
        ]),
        "kg0_gate_consequence": "Observed 14G60 AppleD5500 135.4.0 / IOSurface 159.9 call-shape ABI is statically closed at slot/field/ownership level (zero_copy path no longer blocked by missing vtable/field identity). Runtime entitlement/lock/concurrency behavior and KG2 validation remain mandatory; bridge must keep explicit retain/release pairing and version-specific guards.",
    }

    # ------------------------------------------------------------------
    # g5: AppleARMIODevice / AppleARMPlatform / ApplePMGR provider
    # ------------------------------------------------------------------
    pwr_strings = {}
    for kname, sl in (("AppleARMPlatform", "AppleARMPlatform"), ("ApplePMGR", "ApplePMGR"),
                      ("AppleT8011PMGR", "AppleT8011PMGR")):
        info = target_info.get(kname)
        if not info or not info.get("found") or "error" in info:
            continue
        slice_m = parse_macho(Path(info["slice"]["synthetic_path"]).read_bytes(), 0)
        secs = [s for s in slice_m["sections"] if s["sectname"] in ("__cstring",)]
        found = []
        for s in secs:
            rawc = img.read_vm(s["addr"], s["size"])
            if rawc is None:
                continue
            for st in POWER_STRINGS:
                pos = rawc.find(st.encode())
                if pos >= 0:
                    found.append({"string": st, "va": "0x%x" % (s["addr"] + pos), "section": s["sectname"]})
        pwr_strings[kname] = found
    # AppleD5500 power-related imports and strings.
    d5_power_imports = {}
    for sym in [
        "__ZN9IOService18changePowerStateToEm",
        "__ZN9IOService22changePowerStateToPrivEm",
        "__ZN9IOService24acknowledgeSetPowerStateEv",
        "__ZN9IOService11getPlatformEv",
        "__ZN9IOService20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_",
        "__ZN16IOPlatformExpert20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_",
    ]:
        d5_power_imports[sym] = {"got": got_by_sym.get(sym, []), "call_sites": calls_to_import(sym)}
    # Search all kernelcache string locations for provider keys.
    power_key_locations = {}
    for term in [b"enableDevicePower", b"enableDeviceClock", b"enableDeviceClockGated",
                 b"AppleARMIODevice", b"clock-ids", b"clock-gates", b"power-gates",
                 b"vxd,s5l8920x", b"ps_vdec0", b"ps_media", b"forceVXDPowerOn",
                 b"kAppleD5500MaxPowerState"]:
        idx = []
        start = 0
        while True:
            i = img.data.find(term, start)
            if i < 0:
                break
            idx.append("0x%x" % i)
            start = i + 1
            if len(idx) >= 24:
                break
        power_key_locations[term.decode()] = idx
    deep_provider = kg0_private_abi.analyze_provider(img, target_info, disasm)
    g5 = {
        "group": "AppleARMIODevice / AppleARMPlatform / ApplePMGR provider power-clock-reset",
        "status": deep_provider.get("status", "PARTIAL_STATIC_EXTRACTED / RUNTIME_UNVERIFIED"),
        "embedded_kexts": {k: target_info.get(k) for k in ("AppleARMPlatform", "ApplePMGR", "AppleT8011PMGR") if target_info.get(k)},
        "provider_string_anchors": pwr_strings,
        "apple_d5500_power_imports_and_calls": d5_power_imports,
        "apple_d5500_personality": relevant_personalities,
        "kernelcache_key_string_offsets": power_key_locations,
        "deep_static_abi": deep_provider,
        "findings": [
            "AppleD5500 personality (local __PRELINK_INFO) matches IOProviderClass=AppleARMIODevice, IONameMatch=[vxd,s5l8920x] with no IOProbeScore key present.",
            "AppleD5500 imports IOService::changePowerStateToPriv / changePowerStateTo (public XNU symbols present in kernelcache symtab) and calls them in start() at 0x6781db8 / 0x6781dd8; branch depends on this+0xa22 set by boot-arg forceVXDPowerOn.",
            "AppleD5500 start() resolves/casts the provider to class AppleARMIODevice (metaclass 0x7653bb8; class name string at 0x5dbbdfa) and invokes provider vtable +0x560(w1=1,w2=0) and +0x568(w1=1,x2=&this+0xa94,w3=0) at 0x6781b94..0x6781bc8; AppleARMIODevice vptr 0x6e1cf38 (embedded in AppleARMPlatform image) slots +0x560/+0x568 map to clock-gates/power-gates forwarding wrappers 0x62d92c8/0x62d9374.",
            "AppleARMIODevice setup method 0x62d9698..0x62d98d8 (called by factory 0x62d8c74; exact IOKit selector not extracted) parses clock-ids/clock-gates/power-gates/pin-groups arrays at this+0x90/0x98/0xa0/0xa8/0xb0/0xb8/0xc0/0xc8; wrappers +0x540..+0x570 forward to parent provider [this+0x88] vtable +0x538..+0x568.",
            "No enableDevicePower/enableDeviceClock API symbol is present in AppleARMPlatform implementation (only log string enableDeviceClockGated() Exec Time); do not assume those APIs. POWER_ON state machine is NOT closed: do not implement v0.2 power-up from start() call sites alone; power-state handler 0x6784b3c (pointer 0x6ef3d60), this+0xa94 contract, parent provider +0x558/+0x560 semantics and firmware/state checks remain unclosed (runtime gate IDs/effects also require KG1/KG2).",
            "ps_vdec0 and ps_media strings are absent from this kernelcache's string scan; they remain EXTERNAL-only.",
        ],
        "kg0_gate_consequence": deep_provider.get("kg0_gate_consequence", "Provider static path partially closed; runtime effect requires KG1/KG2."),
    }
    # Call sites for changePowerStateToPriv from disasm at known addresses.
    g5["apple_d5500_power_call_sites"] = [
        {"addr": "0x%x" % i["addr"], "insn": i["text"]}
        for i in d5 if 0xfffffff006781d90 <= i["addr"] < 0xfffffff006781e00
    ]

    # ------------------------------------------------------------------
    # g6: GART vs DART and PTE
    # ------------------------------------------------------------------
    gart_ranges = []
    for a in GART_ANCHORS:
        ins = instruction_slice(d5, a["start"], a["end"])
        gart_ranges.append({
            "id": a["id"], "start": "0x%x" % a["start"], "end": "0x%x" % a["end"],
            "label": a["label"], "evidence": a["evidence"],
            "n_insns": len(ins),
            "instructions": ins if len(ins) <= 80 else ins[:40] + ins[-20:],
            "truncated": len(ins) > 80,
        })
    # Verify key instruction patterns exactly.
    def insn_text(addr):
        for i in d5:
            if i["addr"] == addr:
                return i["text"]
        return None
    key_checks = {
        "pte_formula_0x6782744": insn_text(0xfffffff006782744),
        "pte_formula_or_0x678748": insn_text(0xfffffff006782748),
        "pte_formula_add_desc_0x67875e0": insn_text(0xfffffff0067875e0),
        "pte_formula_or_add_desc_0x6787e4": insn_text(0xfffffff0067875e4),
        "dummy_pte_and_0x67825e0": insn_text(0xfffffff0067825e0),
        "dummy_pte_or_0x6785e4": insn_text(0xfffffff0067825e4),
        "dir_program_0x1010_0x6783d4": insn_text(0xfffffff00678b3d4),
        "dir_program_0x1020_0x6783f0": insn_text(0xfffffff00678b3f0),
        "dir_program_shift_0x6783e8": insn_text(0xfffffff00678b3e8),
        "flag_0x1070_cmp_0x6783fc": insn_text(0xfffffff00678b3fc),
        "start_0x1008_f0000_0x6783a5c": insn_text(0xfffffff006783a5c),
        "start_0x1008_f00_0x6783a64": insn_text(0xfffffff006783a64),
        "withspec_x6_0x6782360": insn_text(0xfffffff006782360),
        "withspec_x7_0x6782364": insn_text(0xfffffff006782364),
    }
    gart_string_refs = [x for x in alloc_string_refs if "gart" in x["string"].lower() or "GART" in x["string"]]
    # DART import evidence
    d5_import_names = sorted({st["import_sym"] for st in stubs if st["import_sym"]})
    dart_imports = [s for s in d5_import_names if "IODART" in s or "IOMMU" in s or "DART" in s]
    mapper_generic = [s for s in d5_import_names if "8IOMapper" in s]
    g6 = {
        "group": "GART/MMU vs DART and local PTE/initialization evidence",
        "status": "PARTIAL_STATIC_EXTRACTED (GART PTE/init anchors closed at instruction level; runtime translation path remains for KG2)",
        "kernel_symbols": {
            "IODMACommand_withSpecification": "0x%x" % img.sym_by_name["__ZN12IODMACommand17withSpecificationEPFbPS_NS_9Segment64EPvjEhyNS_14MappingOptionsEyjP8IOMapperS2_"] if "__ZN12IODMACommand17withSpecificationEPFbPS_NS_9Segment64EPvjEhyNS_14MappingOptionsEyjP8IOMapperS2_" in img.sym_by_name else None,
            "IOMemoryDescriptor_getPhysicalAddress": "0x%x" % img.sym_by_name["__ZN18IOMemoryDescriptor18getPhysicalAddressEv"] if "__ZN18IOMemoryDescriptor18getPhysicalAddressEv" in img.sym_by_name else None,
            "IOMapper_copyMapperForDevice": "0x%x" % img.sym_by_name["__ZN8IOMapper19copyMapperForDeviceEP9IOService"] if "__ZN8IOMapper19copyMapperForDeviceEP9IOService" in img.sym_by_name else None,
            "IODARTMapper_symbols_in_kernel_symtab": [rec["name"] for rec in img.symbols if "IODART" in rec["name"]][:20],
        },
        "apple_d5500_gart_function_anchors": gart_ranges,
        "gart_string_refs": gart_string_refs,
        "key_instruction_checks": key_checks,
        "observed_constants": {
            "directory_table_alloc": {
                "site": "0xfffffff006782374..0xfffffff006782380",
                "options_x0": "0x403", "size_x1": "0x1000", "alignment_x2": "0x10000",
                "stored_field": "this+0x2398",
                "evidence": "VERIFIED_LOCAL instruction operands",
            },
            "page_table_pool_alloc": {
                "site": "0xfffffff006782388..0xfffffff006782398",
                "size_expr": "(this+0xa60) << 12",
                "this_0xa60_values": "0x100 (1 MiB pool) or 0x200 (2 MiB pool) selected by branch at 0x6782c4..0x678300; exact runtime condition UNVERIFIED; local log strings label paths as setting 1GB/2GB mapping",
                "stored_field": "this+0xa30",
                "evidence": "VERIFIED_LOCAL instructions; mapping size 1 GiB/2 GiB label from local log strings 'setting 1GB mapping' / 'setting 2GB mapping'",
            },
            "dummy_page_alloc": {
                "site": "0xfffffff0067823ac..0xfffffff0067823b8",
                "options_x0": "0x403", "size_x1": "0x1000", "alignment_x2": "0x1000",
                "stored_field": "this+0xa40",
                "dummy_pte_formula": "((getPhysicalAddress(dummy_page) >> 8) & 0xfffffff0) | 1 stored this+0xa48 at 0x67825d4..0x67825e8",
            },
            "pte_encoding": "((PA >> 8) & 0xfffffff0) | 1 at 0x6782740..0x6782748 and 0x67875dc..0x67875e8",
            "page_step": "PA += 0x1000; length -= 0x1000 (4 KiB GART pages) at 0x678750/0x678754 and 0x67875ec/0x67875f0",
            "register_programming": {
                "0x1010": "written 0 at 0x678b3d4..0x678b3dc",
                "0x1020": "written (dir_phys >> 8) at 0x678b3e0..0x678b3f4",
                "0x1070": "written (this+0x9c == 0x28 ? 0x10 : 0) at 0x678b3f8..0x678b410",
                "0x1080": "read at 0x678b3c4..0x678b3cc",
                "0x1008": "written 0xf0000 if state==2 else 0xf00 when this+0x2390 nonzero at 0x6783a44..0x6783a68",
            },
            "alignment_checks": "offset and length must be 4KiB aligned before PTE update (0x67833c, 0x678370 in addDescToGART)",
            "range_limit": "page count limit = (this+0xa60) << 10 (0x40000 or 0x80000 4KiB entries = 1 GiB / 2 GiB) at 0x6783bc and 0x6783e8",
        },
        "external_comparison": {
            "orchard_apple_vxd_gart_c": {
                "source": "P1.3 A1 upstream_quotes/drivers__media__platform__apple__vxd__apple-vxd-gart.c.txt (GPL-2.0, read-only citation, commit 189dc4e4c75b911aa3a927b86d360fd8c15bf166)",
                "matches": [
                    "PTE formula ((PA >> 8) & 0xfffffff0) | 1 matches local instructions",
                    "4 KiB GART page step matches local PTE loop despite kernel 16 KiB pages",
                    "directory table 4 KiB buffer with 64 KiB alignment matches local alloc options (0x1000 / 0x10000)",
                    "dummy page fills unmapped entries with PTE to dummy page (local uses inline dummy PTE, no separate fallback leaf table observed)",
                ],
                "differences_or_unverified": [
                    "Local initialize_gart preallocates a contiguous page-table pool of 0x100 or 0x200 * 4 KiB (1 MiB/2 MiB) instead of per-PAGE_SIZE on-demand group allocation; on-demand allocation not observed in this function",
                    "Local path does not show an explicit fallback_pt page-table page; it fills unused directory entries with the dummy leaf PTE",
                    "Exact role of directory vs leaf table fields is partially inferred from local log strings and allocation sizes; runtime hardware walk is UNVERIFIED",
                ],
            },
            "local_dart_imports": {
                "apple_d5500_symbols_matching_DART_IOMMU": dart_imports,
                "apple_d5500_generic_IOMapper_symbols": mapper_generic,
                "import_note": "AppleD5500 GOT/stub import scan shows no IODARTMapper/IODARTFamily symbol; the only IOMapper mention is generic IODMACommand::withSpecification mangled parameter type. IODARTFamily and AppleS5L8960XDART binaries are present in prelink with their own strings, but no binding from AppleD5500 to them was found in its imports.",
                "runtime_path": "HYPOTHESIS/BLOCKED until KG2 device observation; static evidence favors self-managed GART but does not prove hardware final translation path.",
            },
        },
        "evidence_grade": "VERIFIED_LOCAL for instruction anchors; INFERRED for table-role interpretation; HYPOTHESIS/BLOCKED for runtime hardware path",
    }

    # ------------------------------------------------------------------
    # g7: prelink layout, personalities, ownership, dispatch and kernelcache structure
    # ------------------------------------------------------------------
    prelink_entries = img.prelink["entries"]
    g7 = {
        "group": "14G60 prelink layout, personality matching, dispatch table and injection constraints",
        "status": "PARTIAL_STATIC_EXTRACTED (layout/personality facts verified; injection/merge not executed)",
        "kernelcache_header": {
            "size": img.size, "sha256": img.sha256, "uuid": img.uuid,
            "segments": [{"segname": s["segname"], "vmaddr": "0x%x" % s["vmaddr"],
                          "vmsize": "0x%x" % s["vmsize"], "fileoff": "0x%x" % s["fileoff"],
                          "filesize": "0x%x" % s["filesize"], "flags": s["flags"]}
                         for s in img.segments],
            "symtab_symbol_count": len(img.symbols),
            "prelink_entries": img.prelink.get("entry_count", 0),
            "prelink_segment": img.prelink.get("segment"),
            "old_style_split_prelink": any(s["segname"] == "__PRELINK_TEXT" for s in img.segments) and
                                       any(s["segname"] == "__PLK_TEXT_EXEC" for s in img.segments),
        },
        "relevant_personalities": relevant_personalities,
        "ownership_analysis": {
            "existing_driver": {
                "bundle_id": "com.apple.driver.AppleD5500",
                "version": by_bundle.get("com.apple.driver.AppleD5500", {}).get("version"),
                "IOClass": "AppleD5500",
                "IOProviderClass": "AppleARMIODevice",
                "IONameMatch": ["vxd,s5l8920x"],
                "IOProbeScore_present": False,
                "IOPlatformSleepAction": "", "IOPlatformWakeAction": "",
            },
            "conflict": "Both original AppleD5500 and any replacement bridge matching the same provider (AppleARMIODevice + vxd,s5l8920x) cannot both bind in IOKit (one provider binds one driver).",
            "unresolved": [
                "Ownership decision requires owner acceptance of replacement vxd driver (losing original H.264/TV hardware path; H264SW fallback remains HYPOTHESIS) or an unimplemented coexistence/client design.",
                "IOKit match ordering/probe score strategy and prelink personality insertion mechanism are not designed/tested.",
                "KG1 empty-shell ioreg verification (binding, service visibility, H.264 impact) is NOT RUN.",
            ],
            "proposed_decision": "Option A (exclusive replacement driver) recommended for the experimental route, conditional on owner acknowledgement that original AppleD5500 H.264 hardware decode path is lost; Option B coexistence has no private interface evidence; Option C terminate route if owner rejects H.264 loss. Recorded as proposal pending owner sign-off.",
            "proposal_status": "PENDING_OWNER_SIGN_OFF",
        },
        "external_dispatch": g1["external_dispatch_table"],
        "unverified": [
            "KTRR/RoRgn/IORVBAR protection and memory map at preboot are not known from this static audit; injection spec is a hypothesis until KG1",
            "No merge/relocation/injection tooling or test executed",
            "AppleD5500UserClient selector semantics beyond table sizes require deeper M0 RE (selectors 0..8 fn addresses extracted in g1)",
        ],
    }

    manifest = {
        "schema": "p2-kg0-m0-14g60-abi-map/v1",
        "manifest_version": "1.0",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "tools/audit_14g60_kernelcache.py",
        "tool_sha256": sha256_file(__file__),
        "input": {
            "kernelcache_path": os.path.abspath(args.kernelcache),
            "kernelcache_size": img.size,
            "kernelcache_sha256": img.sha256,
            "kernelcache_uuid": img.uuid,
            "kernelcache_expected_sha256": EXPECTED_KERNELCACHE_SHA256,
            "kernelcache_expected_size": EXPECTED_KERNELCACHE_SIZE,
            "sha256_matches_documented_baseline": img.sha256 == EXPECTED_KERNELCACHE_SHA256,
            "raw_binary_copied_into_p2": False,
            "workdir": str(workdir),
        },
        "evidence_grade_policy": {
            "VERIFIED_LOCAL": "read directly from local kernelcache bytes/instructions/symtab during this audit",
            "INFERRED": "derived from local anchors plus documented reasoning; not independently proven",
            "UNVERIFIED": "not closed by local static evidence",
            "HYPOTHESIS": "external/plausible but untested",
            "BLOCKED": "blocked by missing authorization/input/device",
            "NOT RUN": "not executed",
        },
        "gate_status": {
            "KG0_M0_offline": {
                "status": "PARTIAL_STATIC_EXTRACTION_COMPLETED / STATIC_ABI_AND_PROVIDER_CALL_SITES_ANCHORED / POWER_ON_STATE_MACHINE_NOT_CLOSED / NOT_PASSED",
                "completed_parts": [
                    "tools/audit_14g60_kernelcache.py runs read-only on local 14G60 kernelcache",
                    "manifests/14g60_t8011_abi_map.json 7-group ABI/vtable anchor map generated",
                    "GART initialize_gart/addDescToGART PTE formula anchored at instruction level",
                    "local prelink layout, personalities, dispatch table and symbol map extracted",
                    "T0.6 iOS 11.0 Host diff script/output (separate script; see manifests/t06_ios11_0_host_diff.json)",
                    "deep static probe closed IOSurface vptr 0x6ec0548 slot/field/ownership mapping and root lookup vptr 0x6ec0f38 +0x538/+0x558 (manifests/14g60_t8011_abi_map.json g4.deep_static_abi)",
                    "deep static probe anchored provider parser fields, wrapper slots, AppleD5500 start() provider/power-state call sites and state handler call-site shapes (g5.deep_static_abi; POWER_ON state machine not closed)",
                    "T0.2 core+0x25 static trace manifest exists (manifests/t02_core25_static_trace.json; iOS 11 direct-scan evidence only; does NOT prove 7-word branch unreachable)",
                    "CineDummy compile-only offline object produced under /tmp with 7/7 referenced symbol names resolved against the local kernelcache symtab (manifests/kg0_cinedummy_offline_compile.json; not linked/signed/loaded)",
                ],
                "remaining_blockers": [
                    "runtime validation of IOSurface/provider ABI and entitlement/locking behavior requires KG1/KG2 on independent approved device",
                    "POWER_ON state machine not closed: power-state handler 0x6784b3c (pointer at 0x6ef3d60), this+0xa94 contract, parent provider +0x558/+0x560 semantics and firmware/state calls require deeper static analysis + KG1/KG2",
                    "CineDummy compile-only offline object produced under /tmp with 7/7 referenced symbol names resolved against the local kernelcache symtab (manifests/kg0_cinedummy_offline_compile.json); real XNU header build/link/sign/injection remains unavailable/BLOCKED",
                    "ownership decision PENDING_OWNER_SIGN_OFF; bridge v0.2 draft exists but not frozen/verified/implemented",
                    "PRELINK merge/PongoOS injection spec is design-only; no execution",
                ],
            },
            "KG1_empty_shell_independent_device": "NOT RUN / BLOCKED (no independent device/written approval/Gate 0/recovery drills)",
            "KG2_M2_power_mapping_firmware": "NOT RUN / BLOCKED",
            "KG3_M3_bit_exact": "NOT RUN / BLOCKED",
            "KG4_M4_long_run": "NOT RUN / BLOCKED",
            "KG5_legal_license": "NOT RUN / BLOCKED (legal review not performed; repository-side license hygiene only)",
        },
        "g1_os_ioservice_iouserclient": g1,
        "g2_workloop_commandgate_interrupt_timer": g2,
        "g3_memorydescriptor_dma_mapper": g3,
        "g4_iosurface_iocoresurfaceroot": g4,
        "g5_armio_platform_pmgr_provider": g5,
        "g6_gart_vs_dart_and_pte": g6,
        "g7_prelink_layout_personalities_and_dispatch": g7,
        "overall_open_items": [
            "KG0/M0 still NOT PASSED: IOSurface ABI static call shape closed; provider call sites anchored but POWER_ON state machine/0xa94 contract not closed; CineDummy compile-only offline object/symbol-name sub-check produced (7/7 names resolved); runtime validation, ownership signoff, v0.2 freeze/implementation, real XNU link/build, and prelink injection remain open",
            "KG1-KG5 all NOT RUN/BLOCKED; no device access; no hardware decode",
            "T0.6 structural diff manifest exists (manifests/t06_ios11_0_host_diff.json); T0.2 static core+0x25 trace manifest exists (manifests/t02_core25_static_trace.json; direct-scan evidence only; 7-word reachability NOT proven); T0.1/T0.4 remain NOT RUN",
        ],
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    emit("manifest_written: %s (%d bytes)" % (out_path, out_path.stat().st_size))
    emit("key_instruction_checks:")
    for k, v in key_checks.items():
        emit("  %-36s %s" % (k, v))
    emit("groups: g1_g2_g3_g4_g5_g6_g7 generated")
    emit("deep_probe: iosurface=%s provider=%s" % (deep_iso.get("status"), deep_provider.get("status")))
    emit("KG0/M0 status: PARTIAL_STATIC_EXTRACTION_COMPLETED / STATIC_ABI_AND_PROVIDER_CALL_SITES_ANCHORED / POWER_ON_STATE_MACHINE_NOT_CLOSED / NOT_PASSED")
    emit("RESULT: STATIC_AUDIT_OK (offline read-only; not hardware/kext/KG0-pass)")

    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("\n".join(log) + "\n", encoding="utf-8")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="KG0/M0 pure-offline 14G60 kernelcache static audit")
    ap.add_argument("--kernelcache", default=DEFAULT_KERNELCACHE)
    ap.add_argument("--out", default=str(P2_ROOT / "manifests" / "14g60_t8011_abi_map.json"))
    ap.add_argument("--log", default=str(P2_ROOT / "evidence" / "logs" / "kg0_m0_audit.log"))
    ap.add_argument("--workdir", default="/tmp/kg0_m0_audit")
    args = ap.parse_args(argv)
    if not os.path.isfile(args.kernelcache):
        print("ERROR: kernelcache input missing: %s" % args.kernelcache, file=sys.stderr)
        print("KG0/M0 static audit NOT RUN: supply the local read-only 14G60 kernelcache path.", file=sys.stderr)
        return 2
    try:
        return build_manifest(args)
    except Exception as e:  # noqa: BLE001
        print("ERROR: audit failed: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
