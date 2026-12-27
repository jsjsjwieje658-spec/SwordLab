#include "SwordSupport.h"

#include <mach/machine.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

struct kernel_primitives gPrimitives = {0};
sword_system_info_t gSystemInfo = {0};

static int g_offsets_ready = 0;
static char g_offsets_description[256] = "offsets not initialized";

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

void sword_abort(int code)
{
    fflush(stdout);
    fflush(stderr);
    if (g_abort_jmp_active && pthread_equal(pthread_self(), g_abort_thread)) {
        longjmp(g_abort_jmp, code == 0 ? 1 : code);
    }
    _exit(code);
}

static void set_default_offsets(void)
{
    // Common across all currently supported versions.
    gSystemInfo.kernelStruct.inpcb.list_next = 0x20;
    gSystemInfo.kernelStruct.inpcb.list_prev = 0x28;
    gSystemInfo.kernelStruct.inpcb.pcbinfo = 0x38;
    gSystemInfo.kernelStruct.inpcb.socket = 0x40;
    gSystemInfo.kernelStruct.inpcb.icmp6filt = 0x150;

    gSystemInfo.kernelStruct.inpcbinfo.ipi_zone = 0x68;
    gSystemInfo.kernelStruct.kalloc_type_view.kt_zv_zv_name = 0x10;

    gSystemInfo.kernelStruct.socket.proto = 0x18;
    gSystemInfo.kernelStruct.socket.usecount = 0x228;
    gSystemInfo.kernelStruct.protosw.input = 0x28;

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

    set_default_offsets();

    // Values mirror Dopamine's jbinfo_initialize_hardcoded_offsets() for the
    // subset used by DarkSword / ClearSword. Darwin versions are compared as
    // complete tuples; a plain `major >= 23 && minor >= 1` check would be wrong
    // for every Darwin 24.0.x or 25.0.x release.
    if (version_at_least(major, minor, patch, 22, 0, 0)) {
        gSystemInfo.kernelStruct.socket.usecount = 0x22c;
    }
    if (version_at_least(major, minor, patch, 23, 1, 0)) {
        gSystemInfo.kernelStruct.inpcb.icmp6filt = 0x148;
        gSystemInfo.kernelStruct.socket.usecount = 0x24c;
    }
    if (version_at_least(major, minor, patch, 23, 4, 0)) {
        gSystemInfo.kernelStruct.socket.proto = 0x20;
        gSystemInfo.kernelStruct.socket.usecount = 0x254;
    }
    if (version_at_least(major, minor, patch, 25, 0, 0)) {
        gSystemInfo.kernelStruct.socket.usecount = 0x23c;
    }

    cpu_subtype_t cpu_subtype = 0;
    size_t len = sizeof(cpu_subtype);
    if (sysctlbyname("hw.cpusubtype", &cpu_subtype, &len, NULL, 0) == 0 &&
        (cpu_subtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E) {
        gSystemInfo.kernelConstant.pointer_mask = 0xffffff8000000000ULL;
    } else {
        gSystemInfo.kernelConstant.pointer_mask = 0;
    }

    snprintf(g_offsets_description, sizeof(g_offsets_description),
             "Darwin %s (%s %s): inpcb.icmp6filt=%#llx socket.usecount=%#llx "
             "socket.proto=%#llx staticBase=%#llx",
             name.release, name.machine,
             gSystemInfo.kernelConstant.pointer_mask ? "arm64e" : "arm64",
             (unsigned long long)gSystemInfo.kernelStruct.inpcb.icmp6filt,
             (unsigned long long)gSystemInfo.kernelStruct.socket.usecount,
             (unsigned long long)gSystemInfo.kernelStruct.socket.proto,
             (unsigned long long)gSystemInfo.kernelConstant.staticBase);

    fprintf(stderr, "[sword] %s\n", g_offsets_description);
    g_offsets_ready = 1;
    return 0;
}

const char *sword_support_offsets_description(void)
{
    return g_offsets_description;
}

int kreadbuf(uint64_t kaddr, void *output, size_t size)
{
    if (!gPrimitives.kreadbuf) {
        return -1;
    }
    return gPrimitives.kreadbuf(kaddr, output, size);
}

int kwritebuf(uint64_t kaddr, const void *input, size_t size)
{
    if (!gPrimitives.kwritebuf) {
        return -1;
    }
    return gPrimitives.kwritebuf(kaddr, input, size);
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
    // The full Dopamine helper resolves the kernel task address. The only
    // standalone caller is the iOS 15 fallback, whose IPC-port lookup is not
    // implemented here; returning the user Mach port keeps this path inert.
    return (uint64_t)mach_task_self();
}

uint64_t task_get_ipc_port_kobject(uint64_t task, mach_port_t port)
{
    (void)task;
    (void)port;
    fprintf(stderr, "[sword] task_get_ipc_port_kobject is not available in "
                    "standalone mode (only needed by the iOS 15 fallback)\n");
    return 0;
}