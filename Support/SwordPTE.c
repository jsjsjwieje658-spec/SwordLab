/*
 * SwordPTE.c - kernel page-table translation and pmap helpers.
 *
 * Faithful port of Dopamine's translation.c and the page-table half of
 * util.c/kernel.c. The translation walk (vtophys_lvl) is the exact algorithm
 * Dopamine uses to walk the kernel TTEP: TTEs at physical addresses are read
 * through the physical backend, TTEs at virtual addresses through the kernel
 * read backend, and table pointers in the virtual branch are converted with
 * phystokv before the next level.
 */

#include "SwordPTE.h"
#include "SwordCore.h"
#include "SwordKernel.h"

#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <sys/sysctl.h>
#endif

#define min(a, b) (((a) < (b)) ? (a) : (b))

/* Page-table geometry, from Dopamine's info.c get_l1_block_size() etc. */
#define SWORD_L1_BLOCK_SIZE_16K 0x100000000ULL
#define SWORD_L1_BLOCK_COUNT_16K 8u
#define SWORD_L2_BLOCK_SIZE_16K 0x200000ULL
#define SWORD_L2_BLOCK_COUNT_16K 2048u
#define SWORD_L1_BLOCK_SIZE_4K  0x40000000ULL
#define SWORD_L1_BLOCK_COUNT_4K 256u
#define SWORD_L2_BLOCK_SIZE_4K  0x200000ULL
#define SWORD_L2_BLOCK_COUNT_4K 512u

#define SWORD_FAKE_PHYSPAGE_TO_MAP 0x13370000

static sword_tt_level arm_tt_level[4];
static uint64_t g_real_page_size = 0;

uint64_t sword_pte_real_page_size(void)
{
    if (g_real_page_size) {
        return g_real_page_size;
    }
#if defined(__APPLE__)
    /* vm_kernel_page_size from the SDK is wrong on A8X (4K kernel pages);
     * query hw.cpufamily and override. */
    uint32_t cpuFamily = 0;
    size_t len = sizeof(cpuFamily);
    sysctlbyname("hw.cpufamily", &cpuFamily, &len, NULL, 0);
    uint64_t size = P_PAGE_SIZE;
    if (cpuFamily == 0x0000000d /* CPUFAMILY_ARM_TYPHOON (A8) */) {
        size = 0x1000;
    }
    g_real_page_size = size;
    return size;
#else
    g_real_page_size = P_PAGE_SIZE;
    return g_real_page_size;
#endif
}

void sword_pte_set_real_page_size(uint64_t size)
{
    g_real_page_size = size;
}

uint64_t sword_pte_l1_block_size(void)
{
    return sword_pte_real_page_size() == 0x4000 ? SWORD_L1_BLOCK_SIZE_16K
                                               : SWORD_L1_BLOCK_SIZE_4K;
}

uint64_t sword_pte_l1_block_mask(void)
{
    return sword_pte_l1_block_size() - 1;
}

uint64_t sword_pte_l1_block_count(void)
{
    return sword_pte_real_page_size() == 0x4000 ? SWORD_L1_BLOCK_COUNT_16K
                                                : SWORD_L1_BLOCK_COUNT_4K;
}

uint64_t sword_pte_l2_block_size(void)
{
    return sword_pte_real_page_size() == 0x4000 ? SWORD_L2_BLOCK_SIZE_16K
                                               : SWORD_L2_BLOCK_SIZE_4K;
}

uint64_t sword_pte_l2_block_mask(void)
{
    return sword_pte_l2_block_size() - 1;
}

uint64_t sword_pte_l2_block_count(void)
{
    return sword_pte_real_page_size() == 0x4000 ? SWORD_L2_BLOCK_COUNT_16K
                                                : SWORD_L2_BLOCK_COUNT_4K;
}

/* ---------------------------------------------------------------------------
 * Address translation (Dopamine translation.c)
 * --------------------------------------------------------------------------- */

static uint64_t sptm_phystokv(uint64_t pa)
{
    uint64_t papt_table = ksymbol(libsptm_papt_ranges);
    if (!papt_table) {
        return 0;
    }
    uint64_t papt_table_n = kread32(ksymbol(libsptm_n_papt_ranges));

    if (papt_table_n > 64) {
        return 0;
    }

    struct sptm_papt_entry {
        uint64_t paddr_start;
        uint64_t papt_start;
        uint64_t num_mappings;
    } sptm_papt_table[64];

    if (kreadbuf(papt_table, &sptm_papt_table[0],
                 sizeof(sptm_papt_table[0]) * (size_t)papt_table_n) != 0) {
        return 0;
    }

    for (uint64_t i = 0; i < papt_table_n; i++) {
        struct sptm_papt_entry *curEntry = &sptm_papt_table[i];
        uint64_t len = curEntry->num_mappings * sword_pte_real_page_size();
        if ((pa >= curEntry->paddr_start) &&
            (pa < (curEntry->paddr_start + len))) {
            return pa - curEntry->paddr_start + curEntry->papt_start;
        }
    }
    return 0;
}

#define PTOV_TABLE_SIZE 8

uint64_t sword_pte_phystokv(uint64_t pa)
{
    if (ksymbol(ptov_table)) {
        struct ptov_table_entry {
            uint64_t pa;
            uint64_t va;
            uint64_t len;
        } ptov_table[PTOV_TABLE_SIZE];

        if (kreadbuf(ksymbol(ptov_table), &ptov_table[0],
                     sizeof(ptov_table)) == 0) {
            for (uint64_t i = 0; (i < PTOV_TABLE_SIZE) && (ptov_table[i].len != 0); i++) {
                if ((pa >= ptov_table[i].pa) &&
                    (pa < (ptov_table[i].pa + ptov_table[i].len))) {
                    return pa - ptov_table[i].pa + ptov_table[i].va;
                }
            }
        }
        return pa - kconstant(physBase) + kconstant(virtBase);
    }
    else if (ksymbol(libsptm_papt_ranges)) {
        return sptm_phystokv(pa);
    }
    return 0;
}

uint64_t sword_pte_vtophys_lvl(uint64_t tte_ttep, uint64_t va,
                               uint64_t *leaf_level, uint64_t *leaf_tte_ttep)
{
    errno = 0;
    const uint64_t ROOT_LEVEL = PMAP_TT_L1_LEVEL;
    const uint64_t LEAF_LEVEL = *leaf_level;

    bool physical = !(bool)(tte_ttep & 0xf000000000000000);

    for (uint64_t curLevel = ROOT_LEVEL; curLevel <= LEAF_LEVEL; curLevel++) {
        if (curLevel > PMAP_TT_L3_LEVEL) {
            errno = SWORD_ERR_TT_LEVEL_OVERFLOW;
            return 0;
        }

        sword_tt_level *lvlp = &arm_tt_level[curLevel];
        uint64_t tteIndex = (va & lvlp->indexMask) >> lvlp->shift;
        uint64_t tteEntry = 0;
        if (physical) {
            uint64_t tte_pa = tte_ttep + (tteIndex * sizeof(uint64_t));
            tteEntry = physread64(tte_pa);
            if (leaf_tte_ttep) *leaf_tte_ttep = tte_pa;
            if (leaf_level) *leaf_level = curLevel;
        }
        else if (gPrimitives.kreadbuf && !physical) {
            uint64_t tte_va = tte_ttep + (tteIndex * sizeof(uint64_t));
            tteEntry = kread64(tte_va);
            if (leaf_tte_ttep) *leaf_tte_ttep = tte_va;
            if (leaf_level) *leaf_level = curLevel;
        }
        else {
            errno = SWORD_ERR_NO_TRANSLATION;
            return 0;
        }

        if ((tteEntry & lvlp->validMask) != lvlp->validMask) {
            errno = SWORD_ERR_TTE_INVALID;
            return 0;
        }

        if ((tteEntry & lvlp->typeMask) == lvlp->typeBlock) {
            return ((tteEntry & ARM_TTE_PA_MASK & ~lvlp->offMask) |
                    (va & lvlp->offMask));
        }

        if (physical) {
            tte_ttep = tteEntry & ARM_TTE_TABLE_MASK;
        }
        else {
            tte_ttep = sword_pte_phystokv(tteEntry & ARM_TTE_TABLE_MASK);
        }
    }

    /* No block mapping found: return the last page table address walked. */
    return tte_ttep;
}

uint64_t sword_pte_vtophys(uint64_t tte_ttep, uint64_t va)
{
    uint64_t level = PMAP_TT_L3_LEVEL;
    return sword_pte_vtophys_lvl(tte_ttep, va, &level, NULL);
}

uint64_t sword_pte_kvtophys(uint64_t va)
{
    return sword_pte_vtophys(kconstant(cpuTTEP), va);
}

int sword_pte_init(uint64_t real_kernel_page_size)
{
    if (real_kernel_page_size == 0) {
        real_kernel_page_size = sword_pte_real_page_size();
    }
    if (real_kernel_page_size != 0x4000 && real_kernel_page_size != 0x1000) {
        return -1;
    }
    g_real_page_size = real_kernel_page_size;

    if (real_kernel_page_size == 0x4000) {
        arm_tt_level[0] = (sword_tt_level){
            .offMask = ARM_16K_TT_L0_OFFMASK,
            .shift = ARM_16K_TT_L0_SHIFT,
            .indexMask = ARM_16K_TT_L0_INDEX_MASK,
            .validMask = ARM_TTE_VALID,
            .typeMask = ARM_TTE_TYPE_MASK,
            .typeBlock = ARM_TTE_TYPE_BLOCK,
        };
        arm_tt_level[1] = (sword_tt_level){
            .offMask = ARM_16K_TT_L1_OFFMASK,
            .shift = ARM_16K_TT_L1_SHIFT,
            .indexMask = ARM_16K_TT_L1_INDEX_MASK,
            .validMask = ARM_TTE_VALID,
            .typeMask = ARM_TTE_TYPE_MASK,
            .typeBlock = ARM_TTE_TYPE_BLOCK,
        };
        arm_tt_level[2] = (sword_tt_level){
            .offMask = ARM_16K_TT_L2_OFFMASK,
            .shift = ARM_16K_TT_L2_SHIFT,
            .indexMask = ARM_16K_TT_L2_INDEX_MASK,
            .validMask = ARM_TTE_VALID,
            .typeMask = ARM_TTE_TYPE_MASK,
            .typeBlock = ARM_TTE_TYPE_BLOCK,
        };
        arm_tt_level[3] = (sword_tt_level){
            .offMask = ARM_16K_TT_L3_OFFMASK,
            .shift = ARM_16K_TT_L3_SHIFT,
            .indexMask = ARM_16K_TT_L3_INDEX_MASK,
            .validMask = ARM_TTE_VALID,
            .typeMask = ARM_TTE_TYPE_MASK,
            .typeBlock = ARM_TTE_TYPE_L3BLOCK,
        };
    }
    else {
        arm_tt_level[0] = (sword_tt_level){
            .offMask = ARM_4K_TT_L0_OFFMASK,
            .shift = ARM_4K_TT_L0_SHIFT,
            .indexMask = ARM_4K_TT_L0_INDEX_MASK,
            .validMask = ARM_TTE_VALID,
            .typeMask = ARM_TTE_TYPE_MASK,
            .typeBlock = ARM_TTE_TYPE_BLOCK,
        };
        arm_tt_level[1] = (sword_tt_level){
            .offMask = ARM_4K_TT_L1_OFFMASK,
            .shift = ARM_4K_TT_L1_SHIFT,
            .indexMask = ARM_4K_TT_L1_INDEX_MASK,
            .validMask = ARM_TTE_VALID,
            .typeMask = ARM_TTE_TYPE_MASK,
            .typeBlock = ARM_TTE_TYPE_BLOCK,
        };
        arm_tt_level[2] = (sword_tt_level){
            .offMask = ARM_4K_TT_L2_OFFMASK,
            .shift = ARM_4K_TT_L2_SHIFT,
            .indexMask = ARM_4K_TT_L2_INDEX_MASK,
            .validMask = ARM_TTE_VALID,
            .typeMask = ARM_TTE_TYPE_MASK,
            .typeBlock = ARM_TTE_TYPE_BLOCK,
        };
        arm_tt_level[3] = (sword_tt_level){
            .offMask = ARM_4K_TT_L3_OFFMASK,
            .shift = ARM_4K_TT_L3_SHIFT,
            .indexMask = ARM_4K_TT_L3_INDEX_MASK,
            .validMask = ARM_TTE_VALID,
            .typeMask = ARM_TTE_TYPE_MASK,
            .typeBlock = ARM_TTE_TYPE_L3BLOCK,
        };
    }

    gPrimitives.phystokv = sword_pte_phystokv;
    gPrimitives.vtophys = sword_pte_vtophys;
    return 0;
}

/* ---------------------------------------------------------------------------
 * Page-table allocation (Dopamine util.c)
 *
 * The Mach allocation side (vm_allocate / task_info / mlock) only exists on
 * the device; the refcount leak and table-unlink logic is portable and is
 * exercised on the host with a mocked VM allocator (see the test suite).
 * --------------------------------------------------------------------------- */

uint64_t sword_pte_alloc_page_table_range_vm(void)
{
#if defined(__APPLE__)
    task_vm_info_data_t data = {0};
    task_info_t info = (task_info_t)(&data);
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    task_info(mach_task_self(), TASK_VM_INFO, info, &count);

    vm_address_t l2Size = sword_pte_l2_block_size();
    for (vm_address_t curBlock =
             ((data.min_address + l2Size - 1) & ~(l2Size - 1));
         curBlock < ((data.max_address) & ~(l2Size - 1));
         curBlock += l2Size) {
        vm_address_t thisAllocation = curBlock;
        if (vm_allocate(mach_task_self(), &thisAllocation, l2Size,
                        VM_FLAGS_FIXED) == KERN_SUCCESS) {
            return (uint64_t)thisAllocation;
        }
    }
#endif
    return 0;
}

int sword_pte_mlock_range(uint64_t va, uint64_t size)
{
#if defined(__APPLE__)
    return mlock((void *)va, size) == 0 ? 0 : -1;
#else
    (void)va;
    (void)size;
    return -1;
#endif
}

int sword_pte_munlock_range(uint64_t va, uint64_t size)
{
#if defined(__APPLE__)
    return munlock((void *)va, size) == 0 ? 0 : -1;
#else
    (void)va;
    (void)size;
    return -1;
#endif
}

int sword_pte_free_page_table_range(uint64_t va)
{
#if defined(__APPLE__)
    return vm_deallocate(mach_task_self(), (vm_address_t)va,
                        sword_pte_l2_block_size()) == KERN_SUCCESS ? 0 : -1;
#else
    (void)va;
    return -1;
#endif
}

uint64_t sword_pte_pagetable_get_refcnt(uint64_t pt_pa)
{
    if (ksymbol(libsptm_frame_table)) {
        uint64_t sptmFrame = sword_pte_pa_to_sptm_frame(pt_pa);
        uint64_t refcntOff = sword_pte_sptm_frame_get_refcnt_off(sptmFrame);
        if (!refcntOff) {
            return 0;
        }
        return kread16(sptmFrame + refcntOff);
    }
    else {
        uint64_t pvh = sword_pte_pai_to_pvh(sword_pte_pa_index(pt_pa));
        uint64_t ptdp = sword_pte_pvh_ptd(pvh);
        uint64_t pinfo = kread64(ptdp + koffsetof(pt_desc, ptd_info));
        return kread16(pinfo + 0x0);
    }
}

void sword_pte_pagetable_set_refcnt(uint64_t pt_pa, uint16_t refcnt)
{
    if (ksymbol(libsptm_frame_table)) {
        uint64_t sptmFrame = sword_pte_pa_to_sptm_frame(pt_pa);
        uint64_t refcntOff = sword_pte_sptm_frame_get_refcnt_off(sptmFrame);
        if (!refcntOff) {
            return;
        }
        physwrite16(sword_pte_kvtophys(sptmFrame + refcntOff), refcnt);
    }
    else {
        uint64_t pvh = sword_pte_pai_to_pvh(sword_pte_pa_index(pt_pa));
        uint64_t ptdp = sword_pte_pvh_ptd(pvh);
        uint64_t pinfo = kread64(ptdp + koffsetof(pt_desc, ptd_info));
        physwrite16(sword_pte_kvtophys(pinfo + 0x0), refcnt);
    }
}

static int g_refcnt_delta = 0;

static void sword_pte_refcnt_atomic(void *ptr)
{
    _Atomic(uint16_t) *uintPtr = ptr;
    if (g_refcnt_delta > 0) {
        atomic_fetch_add(uintPtr, g_refcnt_delta);
    }
    else if (g_refcnt_delta < 0) {
        atomic_fetch_sub(uintPtr, -g_refcnt_delta);
    }
}

void sword_pte_pagetable_modify_refcount(uint64_t pt_pa, int32_t delta)
{
    if (delta == 0) {
        return;
    }

    uint64_t refcntPtr = 0;

    if (ksymbol(libsptm_frame_table)) {
        uint64_t sptmFrame = sword_pte_pa_to_sptm_frame(pt_pa);
        uint64_t refcntOff = sword_pte_sptm_frame_get_refcnt_off(sptmFrame);
        if (!refcntOff) {
            return;
        }
        refcntPtr = sword_pte_kvtophys(sptmFrame + refcntOff);
    }
    else {
        uint64_t pvh = sword_pte_pai_to_pvh(sword_pte_pa_index(pt_pa));
        uint64_t ptdp = sword_pte_pvh_ptd(pvh);
        uint64_t pinfo = kread64(ptdp + koffsetof(pt_desc, ptd_info));
        refcntPtr = sword_pte_kvtophys(pinfo + 0x0);
    }

    g_refcnt_delta = delta;
    if (gPrimitives.physaccess_mapped) {
        gPrimitives.physaccess_mapped(refcntPtr, sizeof(uint16_t),
                                      sword_pte_refcnt_atomic);
    }
    else {
        physwrite16(refcntPtr, physread16(refcntPtr) + delta);
    }
}

void sword_pte_pagetable_set_pmap(uint64_t pt_pa, uint64_t pmap)
{
    uint64_t pvh = sword_pte_pai_to_pvh(sword_pte_pa_index(pt_pa));
    uint64_t ptdp = sword_pte_pvh_ptd(pvh);
    uint64_t ptdp_pa = sword_pte_kvtophys(ptdp);

    physwrite64(ptdp_pa + koffsetof(pt_desc, pmap), pmap);
}

void sword_pte_pagetable_set_vas(uint64_t pt_pa, uint64_t va_start)
{
    uint64_t pvh = sword_pte_pai_to_pvh(sword_pte_pa_index(pt_pa));
    uint64_t ptdp = sword_pte_pvh_ptd(pvh);
    uint64_t ptdp_pa = sword_pte_kvtophys(ptdp);

    /* On A14+ PT_INDEX_MAX is 4, but only the first slot is used in practice. */
    for (uint64_t po = 0; po < P_PAGE_SIZE; po += sword_pte_real_page_size()) {
        physwrite64(ptdp_pa + koffsetof(pt_desc, va) + (po / P_PAGE_SIZE),
                    va_start + po);
    }
}

void sword_pte_pagetable_set_level(uint64_t pt_pa, uint8_t level)
{
    if (ksymbol(libsptm_frame_table)) {
        uint64_t sptmFrame = sword_pte_pa_to_sptm_frame(pt_pa);
        physwrite8(sword_pte_kvtophys(sptmFrame + koffsetof(sptm_frame, level)),
                   level);
    }
}

uint64_t sword_pte_alloc_page_table_unassigned(void)
{
    uint64_t pmap = sword_pmap_self();
    uint64_t ttep = kread64(pmap + koffsetof(pmap, ttep));

    uint64_t free_lvl2 = 0;
    uint64_t ttep_lvl2 = 0;
    uint64_t allocatedPT = 0;

    while (true) {
        free_lvl2 = sword_pte_alloc_page_table_range_vm();
        if (free_lvl2 == 0) {
            return 0;
        }
        sword_pte_mlock_range(free_lvl2, 0x4000);

        uint64_t lvl = PMAP_TT_L2_LEVEL;
        allocatedPT = sword_pte_vtophys_lvl(ttep, free_lvl2, &lvl, &ttep_lvl2);

        uint16_t refcnt = sword_pte_pagetable_get_refcnt(allocatedPT);
        if (refcnt != 1) {
            sword_pte_munlock_range(free_lvl2, 0x4000);
            sword_pte_free_page_table_range(free_lvl2);
            continue;
        }
        break;
    }

    /* Bump the reference count of our allocated page table so it survives the
     * address-range deallocation below. */
    sword_pte_pagetable_set_refcnt(allocatedPT, 0x1337);

    sword_pte_munlock_range(free_lvl2, 0x4000);
    sword_pte_free_page_table_range(free_lvl2);

    /* Leak the table: remove our PTE from its original location. */
    physwrite64(ttep_lvl2, 0);

    /* The new table's own PTEs are not part of the pmap layer, so the
     * reference count must be 0. */
    sword_pte_pagetable_set_refcnt(allocatedPT, 0);

    if (ksymbol(libsptm_frame_table)) {
        sword_pte_pagetable_modify_refcount(ttep_lvl2, -1);
    }

    return allocatedPT;
}

uint64_t sword_pte_pmap_alloc_page_table(uint64_t pmap, uint8_t level,
                                         uint64_t va_start)
{
    if (!pmap) {
        pmap = sword_pmap_self();
    }

    uint64_t pt_pa = sword_pte_alloc_page_table_unassigned();
    if (!pt_pa) {
        return 0;
    }

    sword_pte_pagetable_set_pmap(pt_pa, pmap);
    sword_pte_pagetable_set_vas(pt_pa, va_start);
    sword_pte_pagetable_set_level(pt_pa, level);

    return pt_pa;
}

/* ---------------------------------------------------------------------------
 * pmap range expansion / mapping (Dopamine util.c pmap_expand_range etc.)
 * --------------------------------------------------------------------------- */

int sword_pte_pmap_expand_range(uint64_t pmap, uint64_t vaStart, uint64_t size)
{
    uint64_t ttep = kread64(pmap + koffsetof(pmap, ttep));

    if (sword_is_kcall_available()) {
        uint64_t unmappedStart = 0, unmappedSize = 0;

        uint64_t l2Start = vaStart & ~sword_pte_l2_block_mask();
        uint64_t l2End = (vaStart + (size - 1)) & ~sword_pte_l2_block_mask();
        uint64_t l2Count = ((l2End - l2Start) / sword_pte_l2_block_size()) + 1;

        for (uint64_t i = 0; i <= l2Count; i++) {
            uint64_t curL2 = l2Start + (i * sword_pte_l2_block_size());

            uint64_t leafLevel = PMAP_TT_L3_LEVEL;
            uint64_t pt3 = 0;
            sword_pte_vtophys_lvl(ttep, curL2, &leafLevel, &pt3);
            if (leafLevel == PMAP_TT_L3_LEVEL || i == l2Count) {
                for (uint64_t l2Off = 0; l2Off < unmappedSize;
                     l2Off += sword_pte_l2_block_size()) {
                    sword_kern_return_t kr = sword_pmap_enter_options_addr(pmap,
                                                                     SWORD_FAKE_PHYSPAGE_TO_MAP,
                                                                     unmappedStart + l2Off);
                    if (kr != KERN_SUCCESS) {
                        return -7;
                    }
                }

                physwrite8(sword_pte_kvtophys(pmap + koffsetof(pmap, type)), 3);
                sword_pmap_remove(pmap, unmappedStart, unmappedStart + unmappedSize);
                physwrite8(sword_pte_kvtophys(pmap + koffsetof(pmap, type)), 0);

                unmappedStart = 0;
                unmappedSize = 0;
                continue;
            }
            else {
                if (unmappedStart == 0) {
                    unmappedStart = curL2;
                }
                unmappedSize += sword_pte_l2_block_size();
            }
        }
    }
    else {
        uint64_t l2Start = (vaStart & ~sword_pte_l2_block_mask());
        uint64_t l2End   = (((vaStart + size) + (sword_pte_l2_block_size() - 1)) &
                            ~sword_pte_l2_block_mask());
        for (uint64_t va = l2Start; va < l2End; va += sword_pte_l2_block_size()) {
            uint64_t leafLevel;
            do {
                leafLevel = PMAP_TT_L3_LEVEL;
                uint64_t pte = 0;
                sword_pte_vtophys_lvl(ttep, va, &leafLevel, &pte);
                if (leafLevel != PMAP_TT_L3_LEVEL) {
                    uint64_t pt_va = 0;
                    switch (leafLevel) {
                        case PMAP_TT_L1_LEVEL: {
                            pt_va = va & ~sword_pte_l1_block_mask();
                            break;
                        }
                        case PMAP_TT_L2_LEVEL: {
                            pt_va = va & ~sword_pte_l2_block_mask();
                            break;
                        }
                    }
                    leafLevel++;
                    uint64_t newTable = sword_pte_pmap_alloc_page_table(pmap,
                                                                        leafLevel,
                                                                        pt_va);
                    if (newTable) {
                        uint64_t oldEntry = physread64(pte);
                        physwrite64(pte, newTable | ARM_TTE_VALID |
                                             ARM_TTE_TYPE_TABLE);
                        if (ksymbol(libsptm_frame_table) && !oldEntry) {
                            uint64_t parentPt = 0;
                            uint64_t parentLevel = leafLevel - 1;

                            if (parentLevel == 1) {
                                parentPt = ttep;
                            }
                            else {
                                parentPt = pte & ~0x3fffULL;
                            }

                            sword_pte_pagetable_modify_refcount(parentPt, 1);
                        }
                    }
                    else {
                        return -2;
                    }
                }
            } while (leafLevel < PMAP_TT_L3_LEVEL);
        }
    }
    return 0;
}

int sword_pte_pmap_map_in_with_flags(uint64_t pmap, uint64_t uaStart,
                                     uint64_t paStart, uint64_t size,
                                     uint64_t flags)
{
    uint64_t ttep = kread64(pmap + koffsetof(pmap, ttep));

    uint64_t uaEnd = uaStart + size;

    uint64_t uaL2Start = uaStart & ~sword_pte_l2_block_mask();
    uint64_t uaL2End   = ((uaStart + size - 1) + sword_pte_l2_block_size()) &
                         ~sword_pte_l2_block_mask();

    uint64_t l2Count = (((uaL2End - uaL2Start) - 1) / sword_pte_l2_block_size()) + 1;

    /* Sanity check: the whole area to be mapped must be unmapped. */
    for (uint64_t ua = uaStart; ua < uaEnd;
         ua += sword_pte_real_page_size()) {
        uint64_t leafLevel = PMAP_TT_L3_LEVEL;
        if (sword_pte_vtophys_lvl(ttep, ua, &leafLevel, NULL) != 0) {
            return -1;
        }
        else {
            if (leafLevel == PMAP_TT_L1_LEVEL) {
                ua = (((ua + sword_pte_l1_block_size()) & ~sword_pte_l1_block_mask()) -
                      sword_pte_real_page_size());
            }
            else if (leafLevel == PMAP_TT_L2_LEVEL) {
                ua = (((ua + sword_pte_l2_block_size()) & ~sword_pte_l2_block_mask()) -
                      sword_pte_real_page_size());
            }
        }

        if (sword_pte_vtophys(ttep, ua)) {
            return -2;
        }
    }

    if (sword_pte_pmap_expand_range(pmap, uaStart, size) != 0) {
        return -3;
    }

    /* Insert L3 entries. */
    uint64_t curPA = paStart;
    for (uint64_t i = 0; i < l2Count; i++) {
        uint64_t uaL2Cur = uaL2Start + (i * sword_pte_l2_block_size());

        uint64_t uaL2CurStart = uaL2Cur;
        uint64_t uaL2CurEnd = uaL2Cur + sword_pte_l2_block_size();

        if (uaStart > uaL2CurStart) {
            uaL2CurStart = uaStart;
        }
        if (uaEnd < uaL2CurEnd) {
            uaL2CurEnd = uaEnd;
        }

        uint64_t pageSize = sword_pte_real_page_size();
        uint64_t entries = sword_pte_l2_block_size() / pageSize;
        uint64_t *tableToWrite = calloc(entries, sizeof(uint64_t));
        if (!tableToWrite) {
            return -5;
        }
        for (uint64_t curUA = uaL2CurStart; curUA < uaL2CurEnd;
             curUA += pageSize, curPA += pageSize) {
            int idx = (int)((curUA - uaL2Cur) / pageSize);
            tableToWrite[idx] = curPA | flags;
        }

        uint64_t leafLevel = PMAP_TT_L2_LEVEL;
        uint64_t level2Table = sword_pte_vtophys_lvl(ttep, uaL2Cur, &leafLevel,
                                                     NULL);
        if (!level2Table) {
            free(tableToWrite);
            return -4;
        }
        physwritebuf(level2Table, tableToWrite, pageSize);
        free(tableToWrite);
    }

    return 0;
}

int sword_pte_pmap_map_in(uint64_t pmap, uint64_t uaStart, uint64_t paStart,
                          uint64_t size)
{
    return sword_pte_pmap_map_in_with_flags(
        pmap, uaStart, paStart, size,
        PERM_TO_PTE(KRW_URW_PERM) | PTE_NON_GLOBAL | PTE_OUTER_SHAREABLE |
            PTE_LEVEL3_ENTRY);
}

/* ---------------------------------------------------------------------------
 * Physical-address helpers (Dopamine kernel.c)
 * --------------------------------------------------------------------------- */

uint64_t sword_pte_pa_index(uint64_t pa)
{
    return pa - kread64(ksymbol(vm_first_phys));
}

uint64_t sword_pte_pai_to_pvh(uint64_t pai)
{
    return kread64(ksymbol(pv_head_table)) + (pai * 8);
}

uint64_t sword_pte_pvh_ptd(uint64_t pvh)
{
    return ((kread64(pvh) & ~kconstant(PVH_TYPE_MASK)) |
            kconstant(PVH_HIGH_FLAGS));
}

uint64_t sword_pte_sptm_frame_get_refcnt_off(uint64_t frame)
{
    uint8_t typeIdx = kread8(frame + koffsetof(sptm_frame, type));
    uint32_t refcnt_off = 0;

    if (ksymbol(libsptm_frame_type_params)) {
        uint64_t typeDescriptor = kread64(ksymbol(libsptm_frame_type_params)) +
                                  (sizeof(struct { uint32_t type; uint32_t struct_size; }) * typeIdx);
        uint8_t type = kread8(typeDescriptor + koffsetof(sptm_frame_type_descriptor, type));

        if (type == 1) {
            refcnt_off = koffsetof(sptm_frame, nested_refcnt);
        }
        else if (type == 2) {
            refcnt_off = koffsetof(sptm_frame, mapping_refcnt);
        }
    }
    else {
        if (typeIdx == 8 || typeIdx == 17 || typeIdx == 18 || typeIdx == 31) {
            refcnt_off = koffsetof(sptm_frame, nested_refcnt);
        }
        else if (typeIdx == 9 || typeIdx == 19 || typeIdx == 20 || typeIdx == 32) {
            refcnt_off = koffsetof(sptm_frame, mapping_refcnt);
        }
    }

    return refcnt_off;
}

uint64_t sword_pte_pa_to_sptm_frame(uint64_t pa)
{
    uint64_t candidate = kread64(ksymbol(libsptm_frame_table)) +
                         (sword_pte_pa_index(pa) * 16);
    /* Root-frame type handling (type 41/40/17/38) needs the compressed range
     * table; without it the plain frame entry is the best available answer. */
    return candidate;
}
