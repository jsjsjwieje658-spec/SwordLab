/*
 * SwordKernel.c - kernel object access layer.
 *
 * Port of Dopamine's kernel.c (proc_find/proc_task/proc_ucred/csflags/
 * mac_label) and the util.c self-accessors (proc_self/task_self/vm_map_self/
 * pmap_self). The proc list iteration is a plain C callback instead of a
 * block, so the same code runs on the host test suite.
 */

#include "SwordKernel.h"
#include "SwordPTE.h"

#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#include <dispatch/dispatch.h>
#include <sys/proc.h>
#include <sys/stat.h>
#else
#ifndef VM_PROT_READ
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#endif
#endif

/* Test seams: -1 = follow the real device logic. */
static int g_arm64e_override = -1;
static int g_kcall_override = -1;

bool sword_host_is_arm64e(void)
{
    if (g_arm64e_override >= 0) {
        return g_arm64e_override;
    }
#if defined(__APPLE__)
    static int s_hostCpuType = 0;
    static int s_hostCpuSubtype = 0;
    static bool s_done = false;
    if (!s_done) {
        size_t len = sizeof(s_hostCpuType);
        sysctlbyname("hw.cputype", &s_hostCpuType, &len, NULL, 0);
        len = sizeof(s_hostCpuSubtype);
        sysctlbyname("hw.cpusubtype", &s_hostCpuSubtype, &len, NULL, 0);
        s_done = true;
    }
    return (s_hostCpuType == 0x0100000c /* CPU_TYPE_ARM64 */) &&
           ((s_hostCpuSubtype & ~0xff000000) == CPU_SUBTYPE_ARM64E);
#else
    return false;
#endif
}

bool sword_is_kcall_available(void)
{
    if (g_kcall_override >= 0) {
        return g_kcall_override;
    }
    /* Mirrors Dopamine: kcall is disabled on iOS 16+ and only the
     * PAC-bypass kcall (arm64e + usesPACBypass) exists there. */
    if (sword_host_is_arm64e()) {
        return gSystemInfo.jailbreakInfo.usesPACBypass != 0;
    }
#if defined(__APPLE__) && defined(__has_builtin)
#if __has_builtin(__builtin_available)
    if (__builtin_available(iOS 16.0, *)) {
        return false;
    }
#endif
#endif
    return true;
}

void sword_kernel_set_arm64e(bool v)
{
    g_arm64e_override = v ? 1 : 0;
}

void sword_kernel_set_kcall_available(bool v)
{
    g_kcall_override = v ? 1 : 0;
}

/* ---------------------------------------------------------------------------
 * proc iteration / lookup (Dopamine util.c proc_iterate, kernel.c proc_find)
 * --------------------------------------------------------------------------- */

void sword_proc_iterate(sword_proc_iterate_cb cb, void *ctx)
{
    uint64_t proc = ksymbol(allproc);
    if (!proc) {
        return;
    }
    while ((proc = kread_ptr(proc + koffsetof(proc, list_next)))) {
        bool stop = false;
        cb(proc, &stop, ctx);
        if (stop) {
            return;
        }
    }
}

struct sword_proc_find_ctx {
    uint64_t found;
    int32_t pid;
};

static void sword_proc_find_cb(uint64_t proc, bool *stop, void *ctxp)
{
    struct sword_proc_find_ctx *ctx = ctxp;
    int32_t pid = (int32_t)kread32(proc + koffsetof(proc, pid));
    if (pid == ctx->pid) {
        ctx->found = proc;
        *stop = true;
    }
}

uint64_t sword_proc_find(int32_t pid_to_find)
{
    /* Locks cannot be taken; repeat up to 5 times to avoid being thrown off
     * by concurrent list modifications (Dopamine's comment). */
    for (int i = 0; i < 5; i++) {
        struct sword_proc_find_ctx ctx = { 0, pid_to_find };
        sword_proc_iterate(sword_proc_find_cb, &ctx);
        if (ctx.found) {
            return ctx.found;
        }
    }
    return 0;
}

uint64_t sword_proc_self(void)
{
    static uint64_t gSelfProc = 0;
    if (gSelfProc) {
        return gSelfProc;
    }
    gSelfProc = sword_proc_find((int32_t)getpid());
    /* proc_find does not bump the refcount, so there is nothing to drop. */
    return gSelfProc;
}

int sword_proc_rele(uint64_t proc)
{
    (void)proc;
    return -1;
}

uint64_t sword_proc_task(uint64_t proc)
{
    if (koffsetof(proc, task)) {
        /* iOS <= 15: proc has a task attribute. */
        return kread_ptr(proc + koffsetof(proc, task));
    }
    /* iOS >= 16: task is always at proc + sizeof(proc). */
    return proc + ksizeof(proc);
}

uint64_t sword_proc_ucred(uint64_t proc)
{
    if (gSystemInfo.kernelStruct.proc_ro.exists) {
        uint64_t proc_ro = kread_ptr(proc + koffsetof(proc, proc_ro));
        return kread_ptr(proc_ro + koffsetof(proc_ro, ucred));
    }
    return kread_ptr(proc + koffsetof(proc, ucred));
}

/* ---------------------------------------------------------------------------
 * csflags (Dopamine kernel.c)
 * --------------------------------------------------------------------------- */

uint32_t sword_proc_getcsflags(uint64_t proc)
{
    if (gSystemInfo.kernelStruct.proc_ro.exists) {
        uint64_t proc_ro = kread_ptr(proc + koffsetof(proc, proc_ro));
        return kread32(proc_ro + koffsetof(proc_ro, csflags));
    }
    return kread32(proc + koffsetof(proc, csflags));
}

void sword_proc_csflags_update(uint64_t proc, uint32_t flags)
{
    if (gSystemInfo.kernelStruct.proc_ro.exists) {
        uint64_t proc_ro = kread_ptr(proc + koffsetof(proc, proc_ro));
        kwrite32(proc_ro + koffsetof(proc_ro, csflags), flags);
    }
    else {
        kwrite32(proc + koffsetof(proc, csflags), flags);
    }
}

void sword_proc_csflags_set(uint64_t proc, uint32_t flags)
{
    sword_proc_csflags_update(proc, sword_proc_getcsflags(proc) | flags);
}

void sword_proc_csflags_clear(uint64_t proc, uint32_t flags)
{
    sword_proc_csflags_update(proc, sword_proc_getcsflags(proc) & ~flags);
}

/* ---------------------------------------------------------------------------
 * self accessors (Dopamine util.c)
 * --------------------------------------------------------------------------- */

uint64_t sword_task_self(void)
{
    uint64_t proc = sword_proc_self();
    if (!proc) {
        return 0;
    }
    return sword_proc_task(proc);
}

uint64_t sword_vm_map_self(void)
{
    uint64_t task = sword_task_self();
    if (!task) {
        return 0;
    }
    return kread_ptr(task + koffsetof(task, map));
}

uint64_t sword_pmap_self(void)
{
    uint64_t vm_map = sword_vm_map_self();
    if (!vm_map) {
        return 0;
    }
    return kread_ptr(vm_map + koffsetof(vm_map, pmap));
}

/* ---------------------------------------------------------------------------
 * mac labels (Dopamine kernel.c mac_label_get/set)
 * --------------------------------------------------------------------------- */

uint64_t sword_mac_label_get(uint64_t label, int slot)
{
    /* On 15.0-15.1.1, 0 is the equivalent of -1 on 15.2+. */
    uint64_t value = kread_ptr(label + ((uint64_t)(slot + 1) * sizeof(uint64_t)));
    if (!gSystemInfo.kernelStruct.proc_ro.exists && value == 0) {
        value = (uint64_t)-1;
    }
    return value;
}

void sword_mac_label_set(uint64_t label, int slot, uint64_t value)
{
    /* The inverse of the above: treat -1 as 0 on 15.0-15.1.1. */
    if (!gSystemInfo.kernelStruct.proc_ro.exists && value == (uint64_t)-1) {
        value = 0;
    }
    if (sword_host_is_arm64e()) {
        if (gSystemInfo.jailbreakInfo.usesPACBypass &&
            !gSystemInfo.kernelStruct.proc_ro.exists) {
            uint64_t result = 0;
            kcall(&result, ksymbol(mac_label_set), 3,
                  (uint64_t[]){ label, (uint64_t)slot, value });
            return;
        }
    }
    kwrite64(label + ((uint64_t)(slot + 1) * sizeof(uint64_t)), value);
}

/* ---------------------------------------------------------------------------
 * pmap wrappers (Dopamine kernel.c)
 * --------------------------------------------------------------------------- */

sword_kern_return_t sword_pmap_enter_options_addr(uint64_t pmap, uint64_t pa,
                                                  uint64_t va)
{
    uint64_t kr64 = -1;
    if (!sword_is_kcall_available()) {
        return (sword_kern_return_t)kr64;
    }
    while (1) {
        kcall(&kr64, ksymbol(pmap_enter_options_addr), 8,
              (uint64_t[]){ pmap, va, pa, VM_PROT_READ | VM_PROT_WRITE, 0, 0, 1, 1 });
        if (kr64 != KERN_RESOURCE_SHORTAGE) {
            return (sword_kern_return_t)kr64;
        }
    }
}

uint64_t sword_pmap_remove_options(uint64_t pmap, uint64_t start, uint64_t end)
{
    uint64_t r = -1;
    if (!sword_is_kcall_available()) {
        return r;
    }
    kcall(&r, ksymbol(pmap_remove_options), 4,
          (uint64_t[]){ pmap, start, end, 0x100 });
    return r;
}

void sword_pmap_remove(uint64_t pmap, uint64_t start, uint64_t end)
{
    if (sword_host_is_arm64e()) {
        sword_pmap_remove_options(pmap, start, end);
    }
    else {
        uint64_t remove_count = 0;
        if (!pmap) {
            return;
        }
        uint64_t va = start;
        while (va < end) {
            uint64_t l;
            l = ((va + sword_pte_l2_block_size()) & ~sword_pte_l2_block_mask());
            if (l > end) {
                l = end;
            }
            remove_count = sword_pmap_remove_options(pmap, va, l);
            va = remove_count;
        }
    }
}

/* ---------------------------------------------------------------------------
 * kauth credential reference counting (Dopamine kernel.c)
 * --------------------------------------------------------------------------- */

uint64_t sword_kauth_cred_rw(uint64_t cred)
{
    if (gSystemInfo.kernelStruct.ucred_rw.exists) {
        return kread_ptr(cred + koffsetof(ucred, rw));
    }
    return 0;
}

static int g_cred_refcnt_delta = 0;

static void sword_cred_refcnt_atomic(void *ptr)
{
    _Atomic(uint64_t) *uintPtr = ptr;
    atomic_fetch_add(uintPtr, g_cred_refcnt_delta);
}

static void sword_kauth_cred_refcnt_change(uint64_t ucred, int32_t delta)
{
    uint64_t refcntPtr = 0;
    if (gSystemInfo.kernelStruct.ucred_rw.exists) {
        uint64_t ucred_rw = sword_kauth_cred_rw(ucred);
        refcntPtr = ucred_rw + koffsetof(ucred_rw, weak_ref);
    }
    else {
        refcntPtr = ucred + koffsetof(ucred, ref);
    }
    g_cred_refcnt_delta = delta;
    if (gPrimitives.physaccess_mapped) {
        gPrimitives.physaccess_mapped(refcntPtr, sizeof(uint64_t),
                                      sword_cred_refcnt_atomic);
    }
    else {
        kwrite64(refcntPtr, kread64(refcntPtr) + delta);
    }
}

void sword_kauth_cred_ref(uint64_t ucred)
{
    sword_kauth_cred_refcnt_change(ucred, 1);
}

void sword_kauth_cred_unref(uint64_t ucred)
{
    sword_kauth_cred_refcnt_change(ucred, -1);
}

/* ---------------------------------------------------------------------------
 * PAC pointer signing (Dopamine util.c kptr_sign / kpacda)
 *
 * Runs the pacda gadget on a scratch thread state; the gadget signs
 * (pointer, modifier) and stores the result where we can read it back.
 * --------------------------------------------------------------------------- */

uint64_t sword_kpacda(uint64_t pointer, uint64_t modifier)
{
    if (!gPrimitives.kexec || !kgadget(pacda)) {
        return 0;
    }

    uint64_t output = 0;

    uint64_t pmap = sword_pmap_self();
    uint64_t ttep = kread64(pmap + koffsetof(pmap, ttep));
    uint64_t (*vtophysFn)(uint64_t, uint64_t) = gPrimitives.vtophys;
    uint64_t (*phystokvFn)(uint64_t) = gPrimitives.phystokv;

    uint64_t outputPA = vtophysFn
        ? vtophysFn(ttep, (uint64_t)&output)
        : sword_pte_vtophys(ttep, (uint64_t)&output);
    uint64_t outputKva = phystokvFn
        ? phystokvFn(outputPA)
        : sword_pte_phystokv(outputPA);

    /* | cmp x1, #0 | pacda x1, x9 | str x9, [x8] | csel x9, xzr, x1, eq |
     * | ret | */
    kRegisterState threadState;
    memset(&threadState, 0, sizeof(threadState));
    threadState.pc = kgadget(pacda);
    threadState.x[1] = pointer;
    threadState.x[9] = modifier;
    threadState.x[8] = outputKva;

    gPrimitives.kexec(&threadState);

    return output;
}

uint64_t sword_kptr_sign(uint64_t kaddr, uint64_t pointer, uint16_t salt)
{
    uint64_t modifier = (kaddr & 0xffffffffffffULL) |
                        ((uint64_t)salt << 48);
    return sword_kpacda(UNSIGN_PTR(pointer), modifier);
}
