/*
 * SwordKcall.c - kernel function invocation primitives.
 *
 * Faithful port of Dopamine's kcall_Fugu14.c and kcall_arm64.c. Device-only
 * (Mach + pthread); installed into gPrimitives.kcall / gPrimitives.kexec by
 * sword_kcall_init(), mirroring how Dopamine wires arm64_kcall_init() and
 * fugu14_kcall_init() in DOJailbreaker.
 */

#if defined(__APPLE__)

#include "SwordKcall.h"
#include "SwordKernel.h"
#include "SwordPTE.h"
#include "SwordSupport.h"

#include <mach/mach.h>
#include <mach/thread_act.h>
#include <mach/thread_state.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>

#define guard(cond) if (__builtin_expect(!!(cond), 1)) {}
#define MEMORY_BARRIER asm volatile("dmb sy");

enum kalloc_options {
    KALLOC_OPTION_GLOBAL,
    KALLOC_OPTION_LOCAL,
};

static int kalloc_with_options(uint64_t *addr, uint64_t size,
                               enum kalloc_options options)
{
    if (options == KALLOC_OPTION_GLOBAL && gPrimitives.kalloc_global) {
        return gPrimitives.kalloc_global(addr, size);
    }
    else if (options == KALLOC_OPTION_LOCAL && gPrimitives.kalloc_local) {
        return gPrimitives.kalloc_local(addr, size);
    }
    return -1;
}

/* -------------------------------------------------------------------------
 * Common return-flag machinery
 *
 * Both mechanisms resume a suspended helper thread through the kernel's
 * exception_return with a signed CPU state; when the thread lands back in
 * userland at the trampoline below, the flag is set and the kcall returns.
 * ----------------------------------------------------------------------- */

volatile uint64_t gUserReturnDidHappen = 0;

void pac_loop(void)
{
    gUserReturnDidHappen = 1;
    for (;;) {
        __asm__ volatile("nop");
    }
}

void arm64_kcall_return(void)
{
    gUserReturnDidHappen = 1;
    for (;;) {
        __asm__ volatile("nop");
    }
}

static uint64_t gUserReturnThreadContext = 0;

/* -------------------------------------------------------------------------
 * Fugu14-style kcall (arm64e + PAC bypass)
 * ------------------------------------------------------------------------- */

typedef struct {
    bool inited;
    pthread_mutex_t lock;
    thread_t thread;
    uint64_t actContext;
    kRegisterState signedState;
    uint64_t kernelStack;
    kRegisterState *mappedState;
    uint64_t scratchMemory;
    uint64_t *scratchMemoryMapped;
} sword_fugu14_kcall_thread;

static sword_fugu14_kcall_thread gFugu14KcallThread;

static uint64_t sword_map_kernel_page(uint64_t addr)
{
    uint64_t page = addr & ~0x3FFFULL;
    uint64_t off = addr & 0x3FFFULL;
    uint64_t translated = gPrimitives.vtophys
        ? gPrimitives.vtophys(kconstant(cpuTTEP), page)
        : sword_pte_vtophys(kconstant(cpuTTEP), page);
    void *map = NULL;
    if (gPrimitives.kmap &&
        gPrimitives.kmap(translated, 0x4000, &map) == 0) {
        return ((uint64_t)map) + off;
    }
    return (uint64_t)-1;
}

static uint64_t sword_get_user_return_thread_context(void)
{
    if (gUserReturnThreadContext != 0) {
        return gUserReturnThreadContext;
    }

    arm_thread_state64_t state;
    memset(&state, 0, sizeof(state));
    arm_thread_state64_set_pc_fptr(state, (void *)pac_loop);
    for (size_t i = 0; i < 29; i++) {
        state.__x[i] = 0xDEADBEEF00ULL | i;
    }

    thread_t chThread = 0;
    kern_return_t kr = thread_create_running(mach_task_self_, ARM_THREAD_STATE64,
                                             (thread_state_t)&state,
                                             ARM_THREAD_STATE64_COUNT,
                                             &chThread);
    guard(kr == KERN_SUCCESS) else {
        return 0;
    }

    thread_suspend(chThread);

    uint64_t returnThreadPtr =
        task_get_ipc_port_kobject(task_self(), chThread);
    guard(returnThreadPtr != 0) else {
        return 0;
    }

    uint64_t returnThreadACTContext =
        kread_ptr(returnThreadPtr + koffsetof(thread, machine_contextData));
    guard(returnThreadACTContext != 0) else {
        return 0;
    }

    gUserReturnThreadContext = returnThreadACTContext;
    return returnThreadACTContext;
}

static uint64_t sword_fugu14_kcall_init(int (*threadSigner)(uint32_t))
{
    pthread_mutex_init(&gFugu14KcallThread.lock, NULL);

    thread_t thread = 0;
    kern_return_t kr = thread_create(mach_task_self_, &thread);
    guard(kr == KERN_SUCCESS) else {
        return -1;
    }

    uint64_t threadPtr = task_get_ipc_port_kobject(task_self(), thread);
    guard(threadPtr != 0) else {
        return -1;
    }

    uint64_t actContext =
        kread_ptr(threadPtr + koffsetof(thread, machine_contextData));
    guard(actContext != 0) else {
        return -1;
    }

    uint64_t stack = 0;
    if (kalloc_with_options(&stack, 0x4000 * 4, KALLOC_OPTION_LOCAL) != 0) {
        return -1;
    }
    stack += 0x8000;
    guard(stack != 0) else {
        return -1;
    }

    void *stackMapped = (void *)sword_map_kernel_page(stack);
    kRegisterState *mappedState = (kRegisterState *)(uintptr_t)stackMapped;

    /* Sign thread state (arm64e PAC bypass). */
    if (threadSigner && threadSigner((uint32_t)thread) != 0) {
        return -1;
    }

    /* str x8, [x9] gadget sets TH_KSTACKPTR. */
    kwrite64(actContext + offsetof(kRegisterState, x[8]), stack + 0x1000ULL);
    kwrite64(actContext + offsetof(kRegisterState, x[9]),
             threadPtr + koffsetof(thread, machine_kstackptr));

    /* SP and x0 both point to the new CPU state. */
    kwrite64(actContext + offsetof(kRegisterState, sp), stack);
    kwrite64(actContext + offsetof(kRegisterState, x[0]), stack);

    /* x2 -> new cpsr (included in the signed state as it rarely changes). */
    kwrite64(actContext + offsetof(kRegisterState, x[2]),
             0x401000 | ((uint32_t)kconstant(kernel_el) << 2));

    kreadbuf(actContext, &gFugu14KcallThread.signedState,
             sizeof(kRegisterState));

    /* Custom recovery handler: hw_lck_ticket_reserve_orig_allow_invalid + 4. */
    uint64_t hw_lck = kgadget(hw_lck_ticket_reserve_orig_allow_invalid);
    guard(hw_lck) else {
        return -1;
    }

    /* x1 -> new pc (forces a data abort inside the recovery handler). */
    kwrite64(actContext + offsetof(kRegisterState, x[1]), hw_lck + 4);

    /* New state written through the mapped copy. */
    mappedState->x[0] = 0;

    /* Fault handler is br x22 -> set x22. */
    mappedState->x[22] = kgadget(br_x22);

    /* Exception return expects a signed state in x21. */
    mappedState->x[21] = sword_get_user_return_thread_context();
    guard(mappedState->x[21] != 0) else {
        return -1;
    }

    mappedState->sp = stack;

    gUserReturnDidHappen = 0;
    MEMORY_BARRIER;

    thread_resume(thread);
    while (!gUserReturnDidHappen) {
    }
    thread_suspend(thread);
    thread_abort(thread);

    gFugu14KcallThread.thread = thread;
    gFugu14KcallThread.actContext = actContext;
    gFugu14KcallThread.kernelStack = stack;
    gFugu14KcallThread.mappedState = mappedState;
    gFugu14KcallThread.scratchMemory = stack + 0x7000ULL;
    gFugu14KcallThread.scratchMemoryMapped =
        (uint64_t *)((uintptr_t)sword_map_kernel_page(stack + 0x4000) + 0x3000);
    gFugu14KcallThread.inited = true;

    return 0;
}

static void sword_fugu14_kcall_prepare_state(
    sword_fugu14_kcall_thread *callThread, kRegisterState *threadState)
{
    /* lr -> "str x0, [x19]; ldr x??, [x20];" gadget (forces the data abort). */
    threadState->lr = kgadget(str_x0_x19_ldr_x20);

    /* x19 -> where to store the return value. */
    threadState->x[19] = callThread->scratchMemory;

    /* x20 -> NULL to force the data abort. */
    threadState->x[20] = 0;

    /* x22 -> exception_return. */
    threadState->x[22] = kgadget(exception_return);

    /* Exception return expects a signed state in x21. */
    threadState->x[21] = sword_get_user_return_thread_context();

    threadState->sp = callThread->kernelStack;
}

static uint64_t sword_fugu14_kexec_on_thread_raw_locked(
    sword_fugu14_kcall_thread *callThread, kRegisterState *threadState)
{
    /* Restore the signed state first. */
    kwritebuf(callThread->actContext, &callThread->signedState,
              sizeof(kRegisterState));

    /* Set all registers based on the passed threadState. */
    kwrite64(callThread->actContext + offsetof(kRegisterState, x[1]),
             threadState->pc);   /* x1 -> new pc */
    kwrite64(callThread->actContext + offsetof(kRegisterState, x[3]),
             threadState->lr);   /* x3 -> new lr */
    for (int i = 0; i < 29; i++) {
        callThread->mappedState->x[i] = threadState->x[i];
    }
    callThread->mappedState->sp = threadState->sp;

    gUserReturnDidHappen = 0;
    MEMORY_BARRIER;

    thread_resume(callThread->thread);
    while (!gUserReturnDidHappen) {
    }
    thread_suspend(callThread->thread);
    thread_abort(callThread->thread);
    MEMORY_BARRIER;

    return callThread->scratchMemoryMapped[0];
}

static uint64_t sword_fugu14_kcall_on_thread(
    sword_fugu14_kcall_thread *callThread, uint64_t func, int argc,
    const uint64_t *argv)
{
    if (argc >= 19) {
        argc = 19;
    }

    pthread_mutex_lock(&callThread->lock);

    kRegisterState threadState;
    memset(&threadState, 0, sizeof(threadState));
    sword_fugu14_kcall_prepare_state(callThread, &threadState);
    threadState.pc = func;

    uint64_t regArgc = 0;
    uint64_t stackArgc = 0;
    if (argc >= 8) {
        regArgc = 8;
        stackArgc = (uint64_t)argc - 8;
    }
    else {
        regArgc = (uint64_t)argc;
    }

    /* Register args x0-x8. */
    for (uint64_t i = 0; i < regArgc; i++) {
        threadState.x[i] = argv[i];
    }

    /* Stack args. */
    for (uint64_t i = 0; i < stackArgc; i++) {
        uint64_t argKaddr = (threadState.sp + i * 0x8);
        kwrite64(argKaddr, argv[8 + i]);
    }

    uint64_t result =
        sword_fugu14_kexec_on_thread_raw_locked(callThread, &threadState);
    pthread_mutex_unlock(&callThread->lock);
    return result;
}

static uint64_t sword_fugu14_kcall(uint64_t func, int argc,
                                   const uint64_t *argv)
{
    return sword_fugu14_kcall_on_thread(&gFugu14KcallThread, func, argc, argv);
}

static void sword_fugu14_kexec(kRegisterState *state)
{
    pthread_mutex_lock(&gFugu14KcallThread.lock);
    sword_fugu14_kcall_prepare_state(&gFugu14KcallThread, state);
    sword_fugu14_kexec_on_thread_raw_locked(&gFugu14KcallThread, state);
    pthread_mutex_unlock(&gFugu14KcallThread.lock);
}

/* -------------------------------------------------------------------------
 * arm64-style kcall (non-arm64e, iOS < 16)
 * ------------------------------------------------------------------------- */

typedef struct {
    bool inited;
    pthread_mutex_t lock;
    thread_t thread;
    uint64_t actContext;
    uint64_t kernelStack;
    kRegisterState *alignedState;
} sword_arm64_kcall_thread;

static sword_arm64_kcall_thread gArm64KcallThread;

static void sword_arm64_kexec_on_thread_locked(
    sword_arm64_kcall_thread *callThread, kRegisterState *threadState)
{
    memcpy(callThread->alignedState, threadState, sizeof(*threadState));

    kRegisterState kcallBootstrapThreadState;
    memset(&kcallBootstrapThreadState, 0, sizeof(kcallBootstrapThreadState));
    uint64_t threadKptr =
        task_get_ipc_port_kobject(task_self(), callThread->thread);

    /* "str x8, [x0]", "ret" gadget; ret goes to exception_return. */
    kcallBootstrapThreadState.pc = kgadget(str_x8_x0);
    kcallBootstrapThreadState.lr = kgadget(exception_return);

    /* Kptr to the actual thread state that does the kcall, taken from
     * userland memory to avoid extra kernel allocations. */
    kcallBootstrapThreadState.x[21] =
        gPrimitives.phystokv
            ? gPrimitives.phystokv(
                  gPrimitives.vtophys
                      ? gPrimitives.vtophys(kconstant(cpuTTEP),
                                            (uint64_t)callThread->alignedState)
                      : sword_pte_vtophys(kconstant(cpuTTEP),
                                          (uint64_t)callThread->alignedState))
            : sword_pte_phystokv(
                  sword_pte_vtophys(kconstant(cpuTTEP),
                                    (uint64_t)callThread->alignedState));

    /* Make the bootstrap thread set machine.kstackptr via the gadget. */
    kcallBootstrapThreadState.x[0] = callThread->kernelStack;
    kcallBootstrapThreadState.x[8] =
        threadKptr + koffsetof(thread, machine_kstackptr);

    /* EL0 cpsr so the thread actually runs in kernel space; interrupts off
     * until the stack is set up. */
    kcallBootstrapThreadState.cpsr =
        0x4013c0 | ((uint32_t)kconstant(kernel_el) << 2);

    kwritebuf(callThread->actContext, &kcallBootstrapThreadState,
              sizeof(kcallBootstrapThreadState));

    thread_resume(callThread->thread);
}

static void sword_arm64_kexec_on_thread(sword_arm64_kcall_thread *callThread,
                                       kRegisterState *threadState)
{
    pthread_mutex_lock(&callThread->lock);
    sword_arm64_kexec_on_thread_locked(callThread, threadState);
    pthread_mutex_unlock(&callThread->lock);
}

static void sword_arm64_kcall_prepare_state(
    sword_arm64_kcall_thread *callThread, kRegisterState *threadState,
    uint64_t returnContextKptr, uint64_t *returnStorage)
{
    threadState->x[19] =
        gPrimitives.phystokv
            ? gPrimitives.phystokv(
                  gPrimitives.vtophys
                      ? gPrimitives.vtophys(kconstant(cpuTTEP),
                                            (uint64_t)returnStorage)
                      : sword_pte_vtophys(kconstant(cpuTTEP),
                                          (uint64_t)returnStorage))
            : sword_pte_phystokv(
                  sword_pte_vtophys(kconstant(cpuTTEP),
                                    (uint64_t)returnStorage));
    threadState->x[21] = returnContextKptr;

    threadState->lr = kgadget(kcall_return);
    threadState->sp = callThread->kernelStack - 0x20;
    kwrite64(threadState->sp + 0x0, 0);
    kwrite64(threadState->sp + 0x8, 0);
    kwrite64(threadState->sp + 0x10, 0);
    /* kcall_return loads this into lr. */
    kwrite64(threadState->sp + 0x18, kgadget(exception_return));

    threadState->cpsr = 0x401000 | ((uint32_t)kconstant(kernel_el) << 2);
}

static uint64_t sword_arm64_kcall_on_thread(
    sword_arm64_kcall_thread *callThread, uint64_t func, int argc,
    const uint64_t *argv)
{
    if (argc > 8) {
        return (uint64_t)-1;
    }

    pthread_mutex_lock(&callThread->lock);

    uint64_t retValue = 0;

    kRegisterState threadState;
    memset(&threadState, 0, sizeof(threadState));
    threadState.pc = func;
    for (int i = 0; i < argc; i++) {
        threadState.x[i] = argv[i];
    }
    sword_arm64_kcall_prepare_state(callThread, &threadState,
                                    gUserReturnThreadContext, &retValue);

    gUserReturnDidHappen = 0;

    sword_arm64_kexec_on_thread_locked(callThread, &threadState);

    while (!gUserReturnDidHappen) {
    }

    thread_suspend(callThread->thread);
    thread_abort(callThread->thread);

    pthread_mutex_unlock(&callThread->lock);

    return retValue;
}

static void sword_arm64_kexec(kRegisterState *threadState)
{
    sword_arm64_kexec_on_thread(&gArm64KcallThread, threadState);
}

static uint64_t sword_arm64_kcall(uint64_t func, int argc,
                                  const uint64_t *argv)
{
    return sword_arm64_kcall_on_thread(&gArm64KcallThread, func, argc, argv);
}

static int sword_arm64_kcall_init(void)
{
    if (sword_host_is_arm64e()) {
        return -1;
    }
    if (!gPrimitives.kalloc_local) {
        return -1;
    }
    /* Disabled on iOS 16+ (Dopamine: arm64_kcall_init returns -1 there). */
#if defined(__has_builtin)
#if __has_builtin(__builtin_available)
    if (__builtin_available(iOS 16, *)) {
        return -1;
    }
#endif
#endif
    if (!koffsetof(thread, machine_contextData)) {
        return -1;
    }

    pthread_mutex_init(&gArm64KcallThread.lock, NULL);

    /* Kcall thread: the thread executed in kernelspace by overwriting its
     * cpsr in kernel memory. */
    thread_t newThread = 0;
    if (thread_create(mach_task_self_, &newThread) != KERN_SUCCESS) {
        return -1;
    }
    gArm64KcallThread.thread = newThread;
    uint64_t threadKptr =
        task_get_ipc_port_kobject(task_self(), gArm64KcallThread.thread);
    gArm64KcallThread.actContext =
        kread_ptr(threadKptr + koffsetof(thread, machine_contextData));

    /* Kernel allocation used as the stack. */
    uint64_t kernelStack = 0;
    if (kalloc_with_options(&kernelStack, 0x10000, KALLOC_OPTION_LOCAL) != 0) {
        return -1;
    }
    gArm64KcallThread.kernelStack = kernelStack + 0x8000;

    /* Aligned state written to this allocation; its kernel pointer is what
     * exception_return receives. */
    posix_memalign((void **)&gArm64KcallThread.alignedState,
                   sword_pte_real_page_size(), sword_pte_real_page_size());

    /* The arm64 path also needs the user return context (arm64_kcall_return
     * trampoline) before any kcall can return. */
    {
        arm_thread_state64_t state;
        memset(&state, 0, sizeof(state));
        arm_thread_state64_set_pc_fptr(state, (void *)arm64_kcall_return);
        for (size_t i = 0; i < 29; i++) {
            state.__x[i] = 0xDEADBEEF00ULL | i;
        }
        thread_t chThread = 0;
        if (thread_create_running(mach_task_self_, ARM_THREAD_STATE64,
                                  (thread_state_t)&state,
                                  ARM_THREAD_STATE64_COUNT, &chThread)
                != KERN_SUCCESS) {
            return -1;
        }
        thread_suspend(chThread);
        uint64_t ptr = task_get_ipc_port_kobject(task_self(), chThread);
        gUserReturnThreadContext =
            kread_ptr(ptr + koffsetof(thread, machine_contextData));
    }

    gPrimitives.kcall = sword_arm64_kcall;
    gPrimitives.kexec = sword_arm64_kexec;

    return 0;
}

/* -------------------------------------------------------------------------
 * Entry point
 * ------------------------------------------------------------------------- */

int sword_kcall_init(bool use_fugu14, sword_thread_signer threadSigner)
{
    if (use_fugu14) {
        if (sword_fugu14_kcall_init(threadSigner) != 0) {
            return -1;
        }
        gPrimitives.kcall = sword_fugu14_kcall;
        gPrimitives.kexec = sword_fugu14_kexec;
        return 0;
    }
    return sword_arm64_kcall_init();
}

#endif /* __APPLE__ */

/* Host builds compile this file to an empty translation unit (everything is
 * device-only Mach code). This anchor keeps -Werror=pedantic happy about
 * ISO C forbidding empty translation units. */
typedef char sword_kcall_host_anchor;
