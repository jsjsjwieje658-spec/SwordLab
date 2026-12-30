// SwordLab compatibility layer
// Derived from Dopamine's public libjailbreak interfaces (MIT).
//
// Shared types (kernel_primitives, gSystemInfo, kconstant/koffsetof/ksymbol)
// live in SwordCore.h so that the physrw / page-table / kernel-object /
// escape modules can also be built and tested on a plain host. This header
// keeps the SwordLab-specific surface.

#ifndef SWORD_SUPPORT_H
#define SWORD_SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "SwordCore.h"

#ifdef __cplusplus
extern "C" {
#endif

// Initialise the small, version-dependent offset set used by the DarkSword and
// ClearSword exploits, plus the escape stack. Returns 0 on success and -1 when
// the running Darwin version is outside the table.
int sword_support_init(void);
// Darwin-version gate for kernel-layout decisions, read straight from
// kern.osrelease. iOS release -> Darwin major: 15 -> 21, 16 -> 22, 17 -> 23,
// 18 -> 24, 26 -> 25.
int sword_support_darwin_at_least(unsigned major, unsigned minor,
                                  unsigned patch);
const char *sword_support_offsets_description(void);
int sword_device_supported(char *reason, size_t reason_size);
void sword_support_set_krw_socket(uint64_t socket_kaddr);
// Publish both the KRW socket and its inpcb. The inpcb lets the offset prober
// validate the inpcb-level fields directly; passing 0 restricts the probe to
// the socket object.
void sword_support_set_krw_socket_pair(uint64_t socket_kaddr, uint64_t pcb_kaddr);
void sword_support_set_ppl_bypass_ready(int ready);
// Mark the PAC bypass as ready (arm64e only). Selects the kcall path in
// mac_label_set and the kcall branch of pmap_expand_range.
void sword_support_set_pac_bypass_ready(int ready);

// Kernel read/write routing. After the physrw primitive is installed these
// dispatch through the physical backend exactly like Dopamine's
// primitives.c: kreadbuf/kwritebuf first, then the phys backends.
uint64_t kread64(uint64_t va);
uint64_t kread_ptr(uint64_t va);
uint32_t kread32(uint64_t va);
uint16_t kread16(uint64_t va);
uint8_t kread8(uint64_t va);
int kwrite64(uint64_t va, uint64_t v);
int kwrite32(uint64_t va, uint32_t v);
int kwrite16(uint64_t va, uint16_t v);
int kwrite8(uint64_t va, uint8_t v);
int kreadbuf(uint64_t kaddr, void *output, size_t size);
int kwritebuf(uint64_t kaddr, const void *input, size_t size);

// Physical read/write through gPrimitives.physreadbuf/physwritebuf, with the
// virtual fallback (phystokv + kreadbuf) exactly as Dopamine's primitives.c
// does when only a kernel read/write backend is present.
int physreadbuf(uint64_t physaddr, void *output, size_t size);
int physwritebuf(uint64_t physaddr, const void *input, size_t size);
uint64_t physread64(uint64_t pa);
uint64_t physread_ptr(uint64_t pa);
uint32_t physread32(uint64_t pa);
uint16_t physread16(uint64_t pa);
uint8_t physread8(uint64_t pa);
int physwrite64(uint64_t pa, uint64_t v);
int physwrite32(uint64_t pa, uint32_t v);
int physwrite16(uint64_t pa, uint16_t v);
int physwrite8(uint64_t pa, uint8_t v);

// PAC-aware pointer write: on arm64e with a PAC bypass the value is signed
// with the kernel's pacda gadget before the write, exactly as Dopamine's
// kwrite_ptr. Returns -1 when the bypass is unavailable.
int kwrite_ptr(uint64_t kaddr, uint64_t pointer, uint16_t salt);

// Invoke a kernel function through the gPrimitives.kcall slot, exactly like
// Dopamine's kcall(): writes the return value to *result. Returns 0 on
// success, -1 when no kcall backend is installed.
int kcall(uint64_t *result, uint64_t func, int argc, const uint64_t *argv);

// Run fn(ptr) with the physical region [physaddr, physaddr+size) mapped in
// the caller's address space, then unmap. Routes to the physrw/physrw_pte
// backend's physaccess_mapped slot; returns 0 on success, -1 when no
// physical backend is installed.
int sword_physaccess_mapped(uint64_t physaddr, size_t size,
                            void (*fn)(void *ptr));

/*
 * Resolve this process's kernel task address WITHOUT any kernel symbol, by
 * walking the Mach task port the kernel hands out. mach_task_self() returns
 * the port name, which on iOS is the kernel address of the ipc_port; the
 * ipc_port's inline kobject (ipc_port.kobject offset) holds ko_task at +8
 * (kobject.ko_ops at +0, ko_task at +8 on arm64). This is the symbol-free
 * route to the task struct that sword_physrw_pte_handoff needs, and it works
 * on iOS 16.7 where the kernel symtab is unmapped and ksymbol(allproc) is 0.
 */
uint64_t sword_task_self_via_port(void);

// Resolve a kernel symbol address from the live kernel image (LC_SYMTAB).
// Returns the slid address, or 0 when the symbol or the symbol table is
// unavailable. SPTM-image symbols are resolved too (see sword_sptm_init).
uint64_t sword_ksym(const char *name);

// Fill base/slide kernel constants (base, virtBase, physBase, physSize,
// cpuTTEP, and the SPTM/TXM bases + slides) from live kernel symbols, the
// port of Dopamine's jbinfo_initialize_boot_constants(). Requires the kernel
// image to be parsed; call once at exploit init after the slide is known.
void sword_init_boot_constants(void);

// Convert the upstream modules' fatal exit() paths into a failed run so the
// log remains visible in the test app.
typedef int (*sword_exploit_init_fn)(const char *flavor);
int sword_call_protected(sword_exploit_init_fn fn, const char *flavor);
void sword_abort(int code) __attribute__((noreturn));

// The iOS 15 DarkSword IOSurface fallback needs this helper. The test app
// currently focuses on the socket primitive used by iOS 16 and later, so a
// best-effort implementation is provided and logs when it is unavailable.
#if defined(__APPLE__)
uint64_t task_get_ipc_port_kobject(uint64_t task, mach_port_t port);
#else
uint64_t task_get_ipc_port_kobject(uint64_t task, uint32_t port);
#endif

// Kernel task kptr of the current task (Dopamine's task_self helper). Used by
// the kcall module to resolve thread kobjects; returns 0 on hosts.
uint64_t task_self(void);

#ifdef __cplusplus
}
#endif

#endif
