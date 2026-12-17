/* SPDX-License-Identifier: MIT */
/*
 * CineDummy offline compile-only prototype for KG0/M0.
 *
 * THIS IS NOT A DRIVER, NOT A KERNEL EXTENSION BUNDLE, AND NOT LOADABLE.
 * It has no IOKit headers, no runtime initialization, no MMIO/DMA accesses,
 * and no firmware paths. It exists only so an offline host check can:
 *   1. verify the local clang accepts arm64 kernel-mode object flags;
 *   2. verify every referenced external symbol name exists in the local
 *      14G60 kernelcache symbol table;
 *   3. inspect the relocatable Mach-O object (built only under /tmp).
 *
 * No linker, signer, packager, or loader is invoked on this object.
 */
typedef unsigned int uint32_t;
typedef unsigned long uintptr_t;
typedef long kern_return_t;

struct task;
struct IOMapper;
struct ipc_port;

extern int _ZN9IOService22changePowerStateToPrivEm(void *self, unsigned int state);
extern int _ZN9IOService18changePowerStateToEm(void *self, unsigned int state);
extern int _ZN12IOUserClient17sendAsyncResult64EPyiS0_j(
    void *self, void *result, int result_len, void *ref, uint32_t refcnt);
extern void *_ZN18IOMemoryDescriptor11withOptionsEPvjjP4taskjP8IOMapper(
    void *addr, uint32_t length, uint32_t options, struct task *task,
    uint32_t flags, struct IOMapper *mapper);
extern int _ZN12IODMACommand15genIOVMSegmentsEPyPvPj(
    void *self, unsigned long *offset, void *segments, uint32_t *num_segments);
extern int _ZN12IOUserClient21copyClientEntitlementEP4taskPKc(
    void *self, struct task *task, const char *entitlement);
extern int _ZN12IOUserClient23releaseNotificationPortEP8ipc_port(
    void *self, struct ipc_port *port);

/* Minimal symbol-surface probe only; never called or loaded here. */
kern_return_t cine_dummy_symbol_probe(void *self, struct task *task)
{
    void *desc;
    int r;

    if (!self || !task)
        return -1;
    desc = _ZN18IOMemoryDescriptor11withOptionsEPvjjP4taskjP8IOMapper(
        (void *)0, 0, 0, task, 0, (struct IOMapper *)0);
    r = _ZN12IOUserClient21copyClientEntitlementEP4taskPKc(
        self, task, "com.cinemonitor.d5500-bridge");
    r += _ZN12IODMACommand15genIOVMSegmentsEPyPvPj(
        self, (unsigned long *)0, (void *)0, (uint32_t *)0);
    r += _ZN12IOUserClient17sendAsyncResult64EPyiS0_j(
        self, (void *)0, 0, (void *)0, 0);
    (void)desc;
    return r;
}

kern_return_t cine_dummy_power_probe(void *self, uint32_t state)
{
    if (state)
        return _ZN9IOService22changePowerStateToPrivEm(self, state);
    return _ZN9IOService18changePowerStateToEm(self, 0);
}

void cine_dummy_port_probe(void *self, struct ipc_port *port)
{
    (void)_ZN12IOUserClient23releaseNotificationPortEP8ipc_port(self, port);
}
