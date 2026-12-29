#ifndef SWORD_OFFSETS_H
#define SWORD_OFFSETS_H

#include <stddef.h>
#include <stdint.h>

#include "SwordCore.h"

#ifdef __cplusplus
extern "C" {
#endif

// Resolved kernel structure offsets for one (device, OS build) pair.
//
// The values are seeded from the built-in version/chip table and then, when a
// kernel read primitive is available, validated and corrected against the live
// kernel. Every field that the prober cannot confirm keeps its table value, so
// a failed probe can never make a working configuration worse.
typedef struct {
    // struct inpcb
    uint64_t inpcb_list_next;
    uint64_t inpcb_list_prev;
    uint64_t inpcb_pcbinfo;
    uint64_t inpcb_socket;
    uint64_t inpcb_icmp6filt;

    // struct inpcbinfo / struct kalloc_type_view
    uint64_t inpcbinfo_ipi_zone;
    uint64_t kalloc_type_view_kt_zv_zv_name;

    // struct socket
    uint64_t socket_proto;
    uint64_t socket_usecount;
    uint64_t socket_cred;
    uint64_t socket_last_pid;
    uint64_t socket_background_thread;

    // struct protosw
    uint64_t protosw_input;

    // struct thread / thread_ro / proc / proc_ro
    uint64_t thread_ro;
    uint64_t thread_ro_proc;
    uint64_t proc_pid;
    uint64_t proc_svuid;
    uint64_t proc_svgid;
    uint64_t proc_flag;
    uint64_t proc_ro;
    uint64_t proc_ro_ucred;
    uint64_t proc_ro_csflags;

    // Unslid kernel base used for the slide calculation.
    uint64_t static_base;
} sword_offset_set_t;

typedef struct {
    uint32_t darwin_major;
    uint32_t darwin_minor;
    uint32_t darwin_patch;
    int is_arm64e;
    char machine[64];

    uint64_t kernel_base;
    uint64_t rw_socket;      // struct socket * of the KRW socket
    uint64_t rw_socket_pcb;  // struct inpcb * of the KRW socket
    uint32_t pid;
    uint32_t uid;
    uint32_t gid;
} sword_offset_env_t;

typedef int (*sword_mem_read_fn)(uint64_t address, void *buffer, size_t size,
                                 void *context);

// Objects resolved while probing. `proc_found` is only set when the whole
// socket -> thread -> thread_ro -> proc -> proc_ro -> ucred chain validated
// against the process id and the socket credential.
typedef struct {
    int proc_found;
    uint64_t proc;
    uint64_t proc_ro;
    uint64_t ucred;
} sword_offset_runtime_t;

// Seed `out` from the built-in table for this exact OS version and chip.
// Returns 0 on success, -1 when the version is outside the table.
int sword_offsets_select(const sword_offset_env_t *env, sword_offset_set_t *out,
                         char *reason, size_t reason_size);

// Validate/correct `set` against the live kernel. `read` may be NULL, in which
// case only the table is returned. On return, `confirmed` counts the fields
// that matched a live-kernel invariant and `corrected` counts the fields whose
// value was replaced by a discovered one. Returns 0 on success.
int sword_offsets_probe(const sword_offset_env_t *env,
                        sword_mem_read_fn read, void *read_context,
                        sword_offset_set_t *set,
                        sword_offset_runtime_t *runtime,
                        unsigned *confirmed, unsigned *corrected,
                        char *report, size_t report_size);

// Best-effort persistence of a resolved set, keyed by the exact
// machine/Darwin/cpu-subtype tuple. Returns 0 when a cache was read or written.
int sword_offsets_cache_load(const sword_offset_env_t *env,
                             sword_offset_set_t *set, int *cache_hit,
                             char *reason, size_t reason_size);
int sword_offsets_cache_store(const sword_offset_env_t *env,
                              const sword_offset_set_t *set);

// Human readable one-line description of the fields the exploit depends on.
void sword_offsets_describe(const sword_offset_set_t *set, char *buffer,
                            size_t buffer_size);

// Target context for sword_offsets_set_defaults().
typedef struct {
    int is_arm64e;    /* host_is_arm64e(): arm64e PAC pointers in the kernel */
    int has_jitbox;   /* A15+/M2+ CPU families (BLIZZARD_AVALANCHE and up) */
    int is_a11;       /* CPUFAMILY_ARM_MONSOON_MISTRAL */
    int is_a13_a14;   /* CPUFAMILY_ARM_LIGHTNING_THUNDER / FIRESTORM_ICESTORM */
    int has_sptm;     /* ksymbol(SPTMArgs) != 0: SPTM/TXM kernel */
    int kernel_el;    /* kconstant(kernel_el): EL1 or EL2 pmap layout */
    uint32_t proc_struct_size; /* sizeof(struct proc), iOS 16.4-only check */
    uint32_t darwin_major;
    uint32_t darwin_minor;
    uint32_t darwin_patch;
} sword_offset_defaults_ctx_t;

// Seed `info` with the Dopamine jbinfo_initialize_hardcoded_offsets() table:
// the version/chip-gated kernelStruct offsets and kernelConstant values,
// translated faithfully from Dopamine's info.c. Version gates compare the
// Darwin release numerically, exactly like Dopamine's string comparisons on
// well-formed releases. Does not touch fields Dopamine leaves at their zero
// default (notably kernelStruct.thread.*, which the kernel-side XPF component
// supplies at runtime in Dopamine).
void sword_offsets_set_defaults(sword_system_info_t *info,
                                const sword_offset_defaults_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif
