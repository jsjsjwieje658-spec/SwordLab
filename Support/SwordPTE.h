/*
 * SwordPTE.h - kernel page-table translation and pmap helpers.
 *
 * Port of the parts of Dopamine's BaseBin/libjailbreak that the physrw
 * primitive is built on: translation.c (vtophys_lvl / kvtophys / phystokv and
 * the arm_tt_level geometry) and the page-table half of util.c / kernel.c
 * (pmap_expand_range, pmap_map_in, pagetable_* refcount and descriptor
 * helpers, PVH and SPTM frame lookups).
 *
 * Everything here is plain C with no Apple headers so the walk logic can be
 * unit-tested on a host against a mocked gPrimitives/gSystemInfo.
 */

#ifndef SWORD_PTE_H
#define SWORD_PTE_H

#include <stdint.h>
#include <stdbool.h>
#include <errno.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Page-table geometry, from Dopamine's pte.h. */
#define PTE_NON_GLOBAL      (1 << 11)
#define PTE_VALID           (1 << 10)
#define PTE_OUTER_SHAREABLE (2 << 8)
#define PTE_INNER_SHAREABLE (3 << 8)
#define PTE_LEVEL2_BLOCK    PTE_VALID
#define PTE_LEVEL3_ENTRY    PTE_VALID | 0x3

#define KRW_URW_PERM        (0x60000000000040)
#define KRW_UR_PERM         (0x600000000000C0)

/* XNU permission bits (Dopamine kernel.h): R/W for kernel and user. */
#define PERM_KRW_URW 0x7

#define PTE_RESERVED        (0x3)
#define PTE_REUSEABLE       (0x1)
#define PTE_UNUSED          (0x0)

#define P_PAGE_SIZE 0x4000
#define P_PAGE_MASK 0x3FFF

#define PTE_TO_PERM(pte)  ((((pte) >> 4ULL) & 0xC) | (((pte) >> 52ULL) & 2) | (((pte) >> 54ULL) & 1))
#define _PERM_TO_PTE(perm) ((((perm) & 0xC) << 4ULL) | (((perm) & 2) << 52ULL) | (((perm) & 1) << 54ULL))
#define PERM_TO_PTE(perm) _PERM_TO_PTE((uint64_t)(perm))

#define ARM_PTE_TYPE              0x0000000000000003ull
#define ARM_PTE_TYPE_VALID        0x0000000000000003ull
#define ARM_PTE_TYPE_MASK         0x0000000000000002ull
#define ARM_TTE_TYPE_L3BLOCK      0x0000000000000002ull
#define ARM_TTE_VALID         0x0000000000000001ull
#define ARM_TTE_TYPE_MASK     0x0000000000000002ull
#define ARM_TTE_TYPE_TABLE    0x0000000000000002ull
#define ARM_TTE_TYPE_BLOCK    0x0000000000000000ull
#define ARM_TTE_TABLE_MASK    0x0000fffffffff000ull
#define ARM_TTE_PA_MASK       0x0000fffffffff000ull

#define PMAP_TT_L0_LEVEL    0x0
#define PMAP_TT_L1_LEVEL    0x1
#define PMAP_TT_L2_LEVEL    0x2
#define PMAP_TT_L3_LEVEL    0x3

#define ARM_16K_TT_L0_SIZE          0x0000800000000000ull
#define ARM_16K_TT_L0_OFFMASK       0x00007fffffffffffull
#define ARM_16K_TT_L0_SHIFT         47
#define ARM_16K_TT_L0_INDEX_MASK    0x0000800000000000ull

#define ARM_16K_TT_L1_SIZE          0x0000001000000000ull
#define ARM_16K_TT_L1_OFFMASK       0x0000000fffffffffull
#define ARM_16K_TT_L1_SHIFT         36
#define ARM_16K_TT_L1_INDEX_MASK    0x0000007000000000ull

#define ARM_16K_TT_L2_SIZE          0x0000000002000000ull
#define ARM_16K_TT_L2_OFFMASK       0x0000000001ffffffull
#define ARM_16K_TT_L2_SHIFT         25
#define ARM_16K_TT_L2_INDEX_MASK    0x0000000ffe000000ull

#define ARM_16K_TT_L3_SIZE          0x0000000000004000ull
#define ARM_16K_TT_L3_OFFMASK       0x0000000000003fffull
#define ARM_16K_TT_L3_SHIFT         14
#define ARM_16K_TT_L3_INDEX_MASK    0x0000000001ffc000ull

#define ARM_4K_TT_L0_SIZE           0x0000008000000000ULL
#define ARM_4K_TT_L0_OFFMASK        0x0000007fffffffffULL
#define ARM_4K_TT_L0_SHIFT          39
#define ARM_4K_TT_L0_INDEX_MASK     0x0000ff8000000000ULL

#define ARM_4K_TT_L1_SIZE           0x0000000040000000ULL
#define ARM_4K_TT_L1_OFFMASK        0x000000003fffffffULL
#define ARM_4K_TT_L1_SHIFT          30
#define ARM_4K_TT_L1_INDEX_MASK     0x0000003fc0000000ULL

#define ARM_4K_TT_L2_SIZE           0x0000000000200000ULL
#define ARM_4K_TT_L2_OFFMASK        0x00000000001fffffULL
#define ARM_4K_TT_L2_SHIFT          21
#define ARM_4K_TT_L2_INDEX_MASK     0x000000003fe00000ULL

#define ARM_4K_TT_L3_SIZE           0x0000000000001000ULL
#define ARM_4K_TT_L3_OFFMASK        0x0000000000000fffULL
#define ARM_4K_TT_L3_SHIFT          12
#define ARM_4K_TT_L3_INDEX_MASK     0x00000000001ff000ULL

/* errno values used by the walk (mirrors Dopamine). */
#define SWORD_ERR_TT_LEVEL_OVERFLOW 1041
#define SWORD_ERR_TTE_INVALID       1042
#define SWORD_ERR_NO_TRANSLATION    1043

typedef struct {
    uint64_t offMask;
    uint64_t shift;
    uint64_t indexMask;
    uint64_t validMask;
    uint64_t typeMask;
    uint64_t typeBlock;
} sword_tt_level;

/* Fill the tt_level table for the given real kernel page size (0x4000 or
 * 0x1000) and publish gPrimitives.vtophys/phystokv. Returns 0 on success. */
int sword_pte_init(uint64_t real_kernel_page_size);

uint64_t sword_pte_vtophys_lvl(uint64_t tte_ttep, uint64_t va,
                               uint64_t *leaf_level, uint64_t *leaf_tte_ttep);
uint64_t sword_pte_vtophys(uint64_t tte_ttep, uint64_t va);
uint64_t sword_pte_kvtophys(uint64_t va);
uint64_t sword_pte_phystokv(uint64_t pa);

/* Page-table allocation and descriptor helpers (Dopamine util.c). */
uint64_t sword_pte_alloc_page_table_unassigned(void);
uint64_t sword_pte_pagetable_get_refcnt(uint64_t pt_pa);
void sword_pte_pagetable_set_refcnt(uint64_t pt_pa, uint16_t refcnt);
void sword_pte_pagetable_modify_refcount(uint64_t pt_pa, int32_t delta);
void sword_pte_pagetable_set_pmap(uint64_t pt_pa, uint64_t pmap);
void sword_pte_pagetable_set_vas(uint64_t pt_pa, uint64_t va_start);
void sword_pte_pagetable_set_level(uint64_t pt_pa, uint8_t level);

uint64_t sword_pte_pmap_alloc_page_table(uint64_t pmap, uint8_t level,
                                         uint64_t va_start);
int sword_pte_pmap_expand_range(uint64_t pmap, uint64_t vaStart, uint64_t size);
int sword_pte_pmap_map_in_with_flags(uint64_t pmap, uint64_t uaStart,
                                     uint64_t paStart, uint64_t size,
                                     uint64_t flags);
int sword_pte_pmap_map_in(uint64_t pmap, uint64_t uaStart, uint64_t paStart,
                          uint64_t size);

/* Physical-address helpers (Dopamine kernel.c / util.c). */
uint64_t sword_pte_pa_index(uint64_t pa);
uint64_t sword_pte_pai_to_pvh(uint64_t pai);
uint64_t sword_pte_pvh_ptd(uint64_t pvh);
uint64_t sword_pte_pa_to_sptm_frame(uint64_t pa);
uint64_t sword_pte_sptm_frame_get_refcnt_off(uint64_t frame);

/* The real kernel page size (16K on A9+, 4K on A8). */
uint64_t sword_pte_real_page_size(void);
void sword_pte_set_real_page_size(uint64_t size); /* host tests / override */

/* L1/L2 block geometry (from the real page size, see info.c). */
uint64_t sword_pte_l1_block_size(void);
uint64_t sword_pte_l1_block_mask(void);
uint64_t sword_pte_l1_block_count(void);
uint64_t sword_pte_l2_block_size(void);
uint64_t sword_pte_l2_block_mask(void);
uint64_t sword_pte_l2_block_count(void);

/* VM-allocator hooks used by sword_pte_alloc_page_table_unassigned. On the
 * device these map/unmap a single L2 block in the caller's address space
 * (Dopamine uses vm_allocate + mlock + vm_deallocate); the host tests provide
 * their own implementation over a plain buffer. */
uint64_t sword_pte_alloc_page_table_range_vm(void);
int sword_pte_mlock_range(uint64_t va, uint64_t size);
int sword_pte_munlock_range(uint64_t va, uint64_t size);
int sword_pte_free_page_table_range(uint64_t va);

#ifdef __cplusplus
}
#endif

#endif /* SWORD_PTE_H */
