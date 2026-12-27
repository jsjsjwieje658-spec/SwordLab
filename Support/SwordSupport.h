// SwordLab compatibility layer
// Derived from Dopamine's public libjailbreak interfaces (MIT).
// Only the primitives required by the DarkSword / ClearSword test modules are
// implemented here; this is not a replacement for Dopamine's full jailbreak
// runtime.

#ifndef SWORD_SUPPORT_H
#define SWORD_SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <mach/mach.h>
#include <mach/machine.h>
#include <dispatch/dispatch.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t unk;
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint64_t other[70];
} kRegisterState;

#if defined(__APPLE__)
typedef void (^kernel_map_accessor)(void *ptr);
#else
// Blocks are an Apple extension. The host-side syntax check uses a plain
// function-pointer stand-in so the header stays parseable by a non-clang
// compiler; nothing on the iOS build path changes.
typedef void (*kernel_map_accessor)(void *ptr);
#endif

struct kernel_primitives {
    int (*kreadbuf)(uint64_t kaddr, void *output, size_t size);
    int (*kwritebuf)(uint64_t kaddr, const void *input, size_t size);
    int (*physreadbuf)(uint64_t physaddr, void *output, size_t size);
    int (*physwritebuf)(uint64_t physaddr, const void *input, size_t size);
    unsigned krwMinSafeReadSize;
    uint64_t (*kcall)(uint64_t func, int argc, const uint64_t *argv);
    void (*kexec)(kRegisterState *state);
    int (*kalloc_global)(uint64_t *addr, uint64_t size);
    int (*kalloc_local)(uint64_t *addr, uint64_t size);
    int (*kfree_global)(uint64_t addr, uint64_t size);
    int (*kmap)(uint64_t pa, uint64_t size, void **uaddr);
    int (*physaccess_mapped)(uint64_t pa, uint64_t size, kernel_map_accessor accessorBlock);
    uint64_t (*vtophys)(uint64_t ttep, uint64_t va);
    uint64_t (*phystokv)(uint64_t pa);
};

extern struct kernel_primitives gPrimitives;

typedef struct {
    struct {
        uint64_t slide;
        uint64_t staticBase;
        uint64_t pointer_mask;
        uint64_t smrBase;
        uint64_t T1SZ_BOOT;
    } kernelConstant;
    struct {
        struct {
            uint64_t list_next;
            uint64_t list_prev;
            uint64_t pcbinfo;
            uint64_t socket;
            uint64_t icmp6filt;
        } inpcb;
        struct {
            uint64_t ipi_zone;
        } inpcbinfo;
        struct {
            uint64_t kt_zv_zv_name;
        } kalloc_type_view;
        struct {
            uint64_t proto;
            uint64_t usecount;
        } socket;
        struct {
            uint64_t input;
        } protosw;
    } kernelStruct;
} sword_system_info_t;

extern sword_system_info_t gSystemInfo;

#define kconstant(name) (gSystemInfo.kernelConstant.name)
#define koffsetof(structname, member) (gSystemInfo.kernelStruct.structname.member)

#define BIT(b) (1ULL << (b))
#define SIGN(p) ((p) & BIT(55))
#define UNSIGN_PTR(p) (SIGN(p) ? ((p) | kconstant(pointer_mask)) : ((p) & ~kconstant(pointer_mask)))

// Initialise the small, version-dependent offset set used by these two
// exploits. Returns 0 on success and -1 when the running Darwin version is
// outside the table.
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

// Convert the upstream modules' fatal exit() paths into a failed run so the
// log remains visible in the test app.
typedef int (*sword_exploit_init_fn)(const char *flavor);
int sword_call_protected(sword_exploit_init_fn fn, const char *flavor);
void sword_abort(int code) __attribute__((noreturn));

// The iOS 15 DarkSword IOSurface fallback needs this helper. The test app
// currently focuses on the socket primitive used by iOS 16 and later, so a
// best-effort implementation is provided and logs when it is unavailable.
uint64_t task_get_ipc_port_kobject(uint64_t task, mach_port_t port);

#ifdef __cplusplus
}
#endif

#endif