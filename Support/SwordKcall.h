/*
 * SwordKcall.h - kernel function invocation (kcall / kexec).
 *
 * Port of Dopamine's kcall_Fugu14.c and kcall_arm64.c. Both mechanisms drive
 * an existing thread of this task into kernel mode by overwriting its ACT
 * context, run the requested function, and catch the return through the
 * kernel's exception_return path:
 *
 *  - Fugu14-style (arm64e + PAC bypass): signed thread state, br_x22 fault
 *    gadget, userland pac_loop() as the return trampoline.
 *  - arm64-style (non-arm64e, iOS < 16): bootstrap via the str x8, [x0]
 *    gadget, kcall_return gadget, userland arm64_kcall_return() trampoline.
 *
 * On the device this installs gPrimitives.kcall and gPrimitives.kexec exactly
 * like Dopamine's arm64_kcall_init() / fugu14_kcall_init().
 */

#ifndef SWORD_KCALL_H
#define SWORD_KCALL_H

#include <stdbool.h>
#include <stdint.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#endif

#include "SwordCore.h"

/* Signs the freshly created kcall thread's state on arm64e (PAC). Provided by
 * the PAC-bypass layer; on non-arm64e targets it is not called. */
typedef int (*sword_thread_signer)(uint32_t threadPort);

/* Build the kcall primitive. use_fugu14 selects the Fugu14-style signed
 * mechanism (arm64e + PAC bypass); otherwise the plain arm64 mechanism is
 * used. Returns 0 on success, -1 on failure. */
int sword_kcall_init(bool use_fugu14, sword_thread_signer threadSigner);

#endif
