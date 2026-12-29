/*
 * SwordCore.h - host-compilable shared types for the SwordLab escape stack.
 *
 * This header carries the pieces every module of the new escape stack needs and
 * nothing that is Apple-only: the kernel_primitives table, the kernel
 * structure/constant/symbol description, and the kconstant()/koffsetof()/
 * ksymbol() accessors. Keeping it free of <mach/...> and <Foundation/...>
 * imports is what allows Tests/ ... to compile and exercise the physrw,
 * page-table, kernel-object and escape-orchestration logic on a Linux host
 * with a mocked gPrimitives / gSystemInfo / kernel memory.
 *
 * Ported from Dopamine's BaseBin/libjailbreak (MIT): primitives.h, info.h.
 */

#ifndef SWORD_CORE_H
#define SWORD_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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

/* Maps a physical region into the caller's address space, runs fn(ptr) with
 * the mapped virtual pointer, then unmaps. Plain function pointer (no block)
 * so the same call sites compile on the device and in the host tests. */
typedef void (*kernel_map_accessor)(void *ptr);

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

/* ---------------------------------------------------------------------------
 * Kernel description
 *
 * kernelStruct mirrors the subset of XNU structures the escape stack touches.
 * Values are kernel structure offsets (in bytes) as in Dopamine's
 * jbinfo_initialize_hardcoded_offsets(); a 0 field means "not present on this
 * kernel" (for pointer fields) or "unresolved".
 *
 * kernelSymbol holds kernel symbol addresses resolved at runtime from the live
 * kernel image's LC_SYMTAB (see SwordSupport.c sword_ksym()). Values are the
 * fully slid addresses already; 0 means "symbol absent on this kernel".
 * --------------------------------------------------------------------------- */
typedef struct {
    struct {
        uint32_t list_next;
        uint32_t list_prev;
        uint32_t task;       /* 0 on iOS 16+: task lives at proc + sizeof(proc) */
        uint32_t pptr;
        uint32_t proc_ro;
        uint32_t svuid;
        uint32_t svgid;
        uint32_t pid;
        uint32_t fd;
        uint32_t flag;
        uint32_t textvp;
        uint32_t ucred;       /* 0 on iOS 16+: moved to proc_ro */
        uint32_t csflags;     /* 0 on iOS 16+: moved to proc_ro */
        uint32_t syscall_filter_mask;
        uint32_t struct_size; /* sizeof(struct proc), for the iOS 16+ task arithmetic */
    } proc;

    /* struct trustcache (iOS 18.1+ layout; fields below are gated in the
     * version table). */
    struct {
        uint32_t nextptr;
        uint32_t prevptr;
        uint32_t type;
        uint32_t size;
        uint32_t fileptr;
        uint32_t struct_size;
    } trustcache;

    struct {
        uint32_t list_next;
        uint32_t list_prev;
        uint32_t pcbinfo;
        uint32_t socket;
        uint32_t icmp6filt;
        uint32_t chksum;
    } inpcb;

    struct {
        bool exists;
        uint32_t ucred;
        uint32_t csflags;
        uint32_t syscall_filter_mask;
        uint32_t mach_trap_filter_mask;
        uint32_t mach_kobj_filter_mask;
        uint32_t t_flags_ro;
        uint32_t task_tokens;
    } proc_ro;

    struct {
        uint32_t map;
        uint32_t threads;
        uint32_t itk_space;
        uint32_t flags;
        uint32_t task_can_transfer_memory_ownership;
        uint32_t mach_trap_filter_mask;
        uint32_t mach_kobj_filter_mask;
        uint32_t security_config;
    } task;

    struct {
        uint32_t recover;
        uint32_t machine_kstackptr;
        uint32_t machine_CpuDatap;
        uint32_t machine_contextData;
    } thread;

    struct {
        uint32_t rw;
        uint32_t ref;
        uint32_t uid;
        uint32_t ruid;
        uint32_t svuid;
        uint32_t groups;
        uint32_t rgid;
        uint32_t svgid;
        uint32_t label;
    } ucred;

    struct {
        bool exists;
        uint32_t weak_ref;
    } ucred_rw;

    struct {
        uint32_t hdr;
        uint32_t pmap;
        uint32_t flags;
    } vm_map;

    struct {
        uint32_t tte;
        uint32_t ttep;
        uint32_t pmap_cs_main;
        uint32_t wx_allowed;
        uint32_t type;
        uint32_t sw_asid;   /* non-SPTM/TXM */
        uint32_t asid;      /* SPTM/TXM */
        uint32_t txm_address_space;
    } pmap;

    struct {
        uint32_t pmap;
        uint32_t va;
        uint32_t ptd_info;
    } pt_desc;

    struct {
        uint32_t type;
        uint32_t level;
        uint32_t nested_refcnt;
        uint32_t mapping_refcnt;
    } sptm_frame;

    struct {
        uint32_t type;
        uint32_t struct_size;
    } sptm_frame_type_descriptor;

    struct {
        uint32_t ipi_zone;
    } inpcbinfo;

    struct {
        uint32_t kt_zv_zv_name;
    } kalloc_type_view;

    struct {
        uint32_t usecount;
        uint32_t proto;
    } socket;

    struct {
        uint32_t input;
    } protosw;

    struct {
        uint32_t memoryDescriptor;
        uint32_t ranges;
        uint32_t rangeCount;
    } IOSurface;

    struct {
        uint32_t object;
    } IOMachPort;

    struct {
        uint32_t audit_token;
    } task_token_ro_data;

    struct {
        uint64_t ofiles_start;
    } filedesc;

    struct {
        uint64_t glob;
    } fileproc;

    struct {
        uint64_t data;
    } fileglob;

    struct {
        uint64_t un;
    } vnode;

    struct {
        uint64_t cs_blobs;
    } ubc_info;

    struct {
        uint64_t next;
        uint64_t cpu_type;
        uint64_t cpu_subtype;
        uint64_t base_offset;
    } cs_blob;

    struct {
        uint32_t table;
        bool table_uses_smr;
    } ipc_space;

    struct {
        uint32_t object;
        uint32_t struct_size;
    } ipc_entry;

    struct {
        uint32_t kobject;
    } ipc_port;

    struct {
        uint32_t first;
        uint32_t last;
        uint32_t min_offset;
        uint32_t max_offset;
        uint32_t nentries;
    } vm_map_header;

    struct {
        uint32_t prev;
        uint32_t next;
        uint32_t start;
        uint32_t end;
        uint32_t flags;
        uint32_t flags_prot;
        uint32_t flags_maxprot;
        uint32_t flags_xnu_user_debug;
    } vm_map_entry;

    struct {
        uint32_t pv_head;
        uint32_t struct_size;
    } vm_page;

    struct {
        uint32_t pmap_cs_region_next;
        uint32_t cd_entry;
    } pmap_cs_region;

    struct {
        uint32_t pmap_cs_code_directory_next;
        uint32_t main_binary;
        uint32_t trust;
    } pmap_cs_code_directory;

    struct {
        uint32_t allowsInvalidCode;
        uint32_t codeRegions;
    } TXMAddressSpace;

    struct {
        uint32_t active;
        uint32_t type;
        uint32_t nestedSpace;
        uint32_t codeSignature;
        uint32_t startAddr;
        uint32_t endAddr;
        uint32_t RBLink;
    } TXMCodeRegion;

    struct {
        uint32_t rbe_left;
        uint32_t rbe_right;
        uint32_t rbe_parent;
    } RBLink;
} sword_kernel_structs_t;

typedef struct {
    struct {
        uint64_t slide;
        uint64_t staticBase;
        uint64_t staticSptmBase;
        uint64_t staticTxmBase;
        uint64_t base;          /* staticBase + slide */
        uint64_t virtSize;
        uint64_t pointer_mask;
        uint64_t smrBase;
        uint64_t T1SZ_BOOT;
        uint64_t ARM_TT_L1_INDEX_MASK;
        uint64_t PT_INDEX_MAX;
        uint64_t PVH_HIGH_FLAGS;
        uint64_t PVH_TYPE_MASK;
        uint64_t SPTM_FRAME_TYPE_DESCRIPTOR_SIZE;
        uint64_t VM_PAGE_PACKED_PTR_SHIFT;
        uint64_t VM_PAGE_PACKED_PTR_BASE;
        uint64_t TFRO_PLATFORM;
        uint64_t TFRO_HARDENED;
        uint64_t nsysent;
        uint64_t mach_trap_count;
        uint64_t kernel_el;
        /* Filled at runtime from live kernel symbols (0 until resolved). */
        uint64_t cpuTTEP;
        uint64_t physBase;
        uint64_t physSize;
        uint64_t virtBase;
        uint64_t sptmBase;
        uint64_t sptmSlide;
        uint64_t txmBase;
        uint64_t txmSlide;
    } kernelConstant;

    sword_kernel_structs_t kernelStruct;

    struct {
        /* Kernel image (non-SPTM) symbols. */
        uint64_t perfmon_dev_open;
        uint64_t vn_kqfilter;
        uint64_t proc_find;
        uint64_t proc_rele;
        uint64_t kalloc_data_external;
        uint64_t kfree_data_external;
        uint64_t ml_sign_thread_state;
        uint64_t pmap_alloc_page_for_kern;
        uint64_t pmap_create_options;
        uint64_t pmap_enter_options_addr;
        uint64_t pmap_mark_page_as_ppl_page;
        uint64_t pmap_nest;
        uint64_t pmap_remove_options;
        uint64_t pmap_set_nested;
        uint64_t hw_lck_ticket_reserve_orig_allow_invalid;
        uint64_t exception_return;
        uint64_t mac_label_set;
        uint64_t perfmon_devices;
        uint64_t cdevsw;
        uint64_t allproc;
        uint64_t gPhysBase;
        uint64_t gPhysSize;
        uint64_t gVirtBase;
        uint64_t cpu_ttep;
        uint64_t vm_first_phys;
        uint64_t vm_first_phys_ppnum;
        uint64_t vm_last_phys;
        uint64_t pv_head_table;
        uint64_t pp_attr_table;
        uint64_t vm_page_array_beginning_addr;
        uint64_t vm_page_array_ending_addr;
        uint64_t pmap_image4_trust_caches;
        uint64_t mach_kobj_count;
        uint64_t pmap_first_pnum;
        uint64_t vm_pages_radix_root;
        uint64_t ptov_table;
        uint64_t developer_mode_enabled;
        uint64_t ppl_trust_cache_rt;
        uint64_t SPTMArgs;
        uint64_t txm_developer_mode_storage;
        uint64_t txm_trustcache_root;
        /* Kernel gadgets (arm64e PAC signing and the kcall bootstrap chain).
         * Resolved like any other kernel symbol; 0 means unavailable. */
        uint64_t pacda;
        uint64_t str_x8_x0;
        uint64_t str_x8_x9;
        uint64_t str_x0_x19_ldr_x20;
        uint64_t br_x22;
        uint64_t kcall_return;
        uint64_t exception_return_after_check;
        /* SPTM image symbols (resolved from the SPTM kernelcache, if present). */
        uint64_t libsptm_frame_table;
        uint64_t libsptm_papt_ranges;
        uint64_t libsptm_n_papt_ranges;
        uint64_t libsptm_frame_type_params;
        uint64_t n_papt_ranges_compressed;
        uint64_t papt_ranges_compressed;
    } kernelSymbol;

    struct {
        int usesPACBypass;
    } jailbreakInfo;
} sword_system_info_t;

extern sword_system_info_t gSystemInfo;

#define kconstant(name) (gSystemInfo.kernelConstant.name)
#define koffsetof(structname, member) (gSystemInfo.kernelStruct.structname.member)
#define ksymbol(name) (gSystemInfo.kernelSymbol.name)

/* Size of a kernel struct as seeded from the version-gated offset table
 * (e.g. sizeof(struct proc) for the iOS 16+ "task at proc + sizeof(proc)"
 * arithmetic). structs without a seeded size do not use this macro. */
#define ksizeof(structname) (gSystemInfo.kernelStruct.structname.struct_size)

/* Symbols that live in the SPTM image rather than the kernel image. */
#define ksymbol_sptm(name) (gSystemInfo.kernelSymbol.name)

/* Kernel gadgets, as slid kernel symbol addresses (0 when unresolved). */
#define kgadget(name) ksymbol(name)

#define BIT(b) (1ULL << (b))
#define SIGN(p) ((p) & BIT(55))
#define UNSIGN_PTR(p) (SIGN(p) ? ((p) | kconstant(pointer_mask)) : ((p) & ~kconstant(pointer_mask)))

/* XNU proc flag bits (proc.h). The iOS SDK's <sys/stat.h> already defines
 * P_SUGID, so guard against redefinition when both headers are in scope. */
#ifndef P_SUGID
#define P_SUGID 0x00000100u
#endif

#ifdef __cplusplus
}
#endif

#endif /* SWORD_CORE_H */
