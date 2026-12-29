/*
 * SwordKernel.h - kernel object access: proc/task/ucred/csflags/mac labels,
 * pmap wrappers and kcall availability.
 *
 * Port of Dopamine's kernel.c/kernel.h (proc, task, ucred, csflags,
 * mac_label, pmap_enter/pmap_remove) and the host_is_arm64e /
 * is_kcall_available() checks. Block-based iteration is replaced with plain
 * C callbacks so the module stays host-compilable and unit-testable.
 */

#ifndef SWORD_KERNEL_H
#define SWORD_KERNEL_H

#include <stdbool.h>
#include <stdint.h>

#if defined(__APPLE__)
#include <mach/mach.h>
typedef kern_return_t sword_kern_return_t;
#else
typedef uint32_t sword_kern_return_t;
#define KERN_SUCCESS 0
#define KERN_RESOURCE_SHORTAGE 15
#endif

#include "SwordCore.h"
#include "SwordSupport.h"

/* Callback used by sword_proc_iterate; set *stop to stop iterating. */
typedef void (*sword_proc_iterate_cb)(uint64_t proc, bool *stop, void *ctx);

/* proc / task / ucred */
uint64_t sword_proc_find(int32_t pid_to_find);
void sword_proc_iterate(sword_proc_iterate_cb cb, void *ctx);
uint64_t sword_proc_self(void);
/* proc_find does not take a reference; nothing to release (Dopamine's
 * proc_rele is a no-op returning -1). */
int sword_proc_rele(uint64_t proc);
uint64_t sword_proc_task(uint64_t proc);
uint64_t sword_proc_ucred(uint64_t proc);

/* csflags (via proc_ro on iOS 15.2+, direct on earlier) */
uint32_t sword_proc_getcsflags(uint64_t proc);
void sword_proc_csflags_update(uint64_t proc, uint32_t flags);
void sword_proc_csflags_set(uint64_t proc, uint32_t flags);
void sword_proc_csflags_clear(uint64_t proc, uint32_t flags);

/* task / vm_map / pmap */
uint64_t sword_task_self(void);
uint64_t sword_vm_map_self(void);
uint64_t sword_pmap_self(void);

/* mac label (sandbox label) get/set; see Dopamine mac_label_get/set */
uint64_t sword_mac_label_get(uint64_t label, int slot);
void sword_mac_label_set(uint64_t label, int slot, uint64_t value);

/* kcall availability (arm64e PAC-bypass kcall vs iOS<16 arm64 kcall) */
bool sword_host_is_arm64e(void);
bool sword_is_kcall_available(void);
/* Test seams: host tests cannot query sysctls; force both answers. */
void sword_kernel_set_arm64e(bool v);
void sword_kernel_set_kcall_available(bool v);

/* pmap wrappers (kernel kcall on arm64e / iOS<16; see Dopamine) */
sword_kern_return_t sword_pmap_enter_options_addr(uint64_t pmap, uint64_t pa,
                                                  uint64_t va);
uint64_t sword_pmap_remove_options(uint64_t pmap, uint64_t start, uint64_t end);
void sword_pmap_remove(uint64_t pmap, uint64_t start, uint64_t end);

/* kauth credential reference counting (used by callers that bump ucred) */
uint64_t sword_kauth_cred_rw(uint64_t cred);
void sword_kauth_cred_ref(uint64_t ucred);
void sword_kauth_cred_unref(uint64_t ucred);

/* PAC signing of a pointer for a given kernel address + salt, via the pacda
 * gadget executed with gPrimitives.kexec (Dopamine util.c kptr_sign/kpacda).
 * Returns 0 when the signing primitive is unavailable. */
uint64_t sword_kptr_sign(uint64_t kaddr, uint64_t pointer, uint16_t salt);
uint64_t sword_kpacda(uint64_t pointer, uint64_t modifier);

#endif
