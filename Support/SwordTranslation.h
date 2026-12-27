#ifndef SWORD_TRANSLATION_H
#define SWORD_TRANSLATION_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// The static addresses and page-table geometry in SwordTranslation.c are for
// this one kernelcache only. Callers must select this profile explicitly.
#define SWORD_TRANSLATION_PROFILE_IPHONE10_5_16_7_16 1u
#define SWORD_TRANSLATION_MAX_EXPECTED 0x100u

typedef int (*sword_translation_read_fn)(uint64_t address, void *buffer,
                                         size_t size, void *context);

typedef struct {
    uint32_t profile;
    uint64_t slide;
    uint64_t pointer_mask;
    uint64_t target_va;
    const uint8_t *expected;
    size_t expected_size;
    sword_translation_read_fn read;
    void *read_context;
} sword_translation_request_t;

typedef struct {
    int loaded;
    int original_walk_ok;
    int original_readback_ok;
    int alias_mapping_ok;
    int alias_walk_ok;
    int alias_readback_ok;
    int alias_distinct;
    int alias_ap_writable;
    int write_candidate;

    uint64_t pmap;
    uint64_t pmap_tte;
    uint64_t pmap_ttep;
    uint64_t pmap_min;
    uint64_t pmap_max;
    uint64_t target_pa;
    uint64_t target_alias;
    uint64_t target_pte;
    uint64_t alias_pte;
    unsigned target_level;
    unsigned alias_level;

    uint64_t ptov[8][3];
    unsigned ptov_count;
    uint64_t level_info[4][7];
    uint64_t g_virt_base;
    uint64_t g_phys_base;
    uint64_t g_phys_size;
    uint64_t real_phys_size;
} sword_translation_result_t;

// Read-only analysis for the supplied iPhone10,5 arm64/iOS 16.7.16
// kernelcache. The callback is the only way to access target memory; this
// function never calls a write primitive. Return 0 only when a write alias has
// passed every check, 1 when analysis completes without a safe candidate, and
// -1 for invalid metadata or a failed read. `write_candidate` means only that
// the alias mapping/AP/readback checks passed; it does not establish that the
// read-only-zone update sequence is safe and does not authorize a write.
int sword_translation_probe(const sword_translation_request_t *request,
                            sword_translation_result_t *result,
                            char *report, size_t report_size);

#ifdef __cplusplus
}
#endif

#endif
