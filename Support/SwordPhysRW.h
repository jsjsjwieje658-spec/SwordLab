/*
 * SwordPhysRW.h - physical memory read/write backends.
 *
 * Port of Dopamine's physrw.c (PPL-mapped whole-physical-space backend, the
 * A8 fallback) and physrw_pte.c (magic page table backend, the default on
 * everything else). Exactly like Dopamine, the chosen init installs
 * gPrimitives.physreadbuf/physwritebuf/physaccess_mapped and NULLs
 * gPrimitives.kreadbuf/kwritebuf, after which all kernel read/write traffic
 * flows through the physical backend (see SwordSupport.c routing).
 */

#ifndef SWORD_PHYSRW_H
#define SWORD_PHYSRW_H

#include <stdbool.h>
#include <stdint.h>

/* physrw.c backend: maps the whole kernel physical space into this process
 * at PPLRW_USER_MAPPING_OFFSET via pmap_map_in (needs the PPL bypass). */
int sword_physrw_init(bool received_handoff);

/* physrw_pte.c backend: allocates a magic page table at MAGIC_PT_ADDRESS
 * and windows physical pages through it. asid_ptr receives the user address
 * of the pmap's asid field when the handoff is performed in-process. */
int sword_physrw_pte_init(bool received_handoff, uint64_t asid_ptr);

/* False only on CPUFAMILY_ARM_TYPHOON (A8): the magic PT causes unexplained
 * watchdog resets there, so physrw must be used instead. */
bool sword_device_supports_physrw_pte(void);

/* Host-test seams: redirect the fixed device addresses to host buffers.
 * On the device these keep their Dopamine-identical values. */
void sword_physrw_set_user_mapping_base(uint64_t base);
void sword_physrw_pte_set_magic_pt_base(uint64_t base);

#endif
