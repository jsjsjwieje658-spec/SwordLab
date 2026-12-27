#include "SwordTranslation.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Keep these in sync with the target-specific constants in the module. A
// mismatch makes the mock read fail rather than silently testing another target.
#define TEST_SLIDE             0x1000ULL
#define TEST_KERNEL_PMAP       (0xfffffff00715eb98ULL + TEST_SLIDE)
#define TEST_PTOV_TABLE        (0xfffffff00710b0b8ULL + TEST_SLIDE)
#define TEST_GVIRT_BASE        (0xfffffff007156368ULL + TEST_SLIDE)
#define TEST_GPHYS_BASE        (0xfffffff007158170ULL + TEST_SLIDE)
#define TEST_GPHYS_SIZE        (0xfffffff007158178ULL + TEST_SLIDE)
#define TEST_REAL_PHYS_SIZE    (0xfffffff00710b178ULL + TEST_SLIDE)
#define TEST_LEVEL_INFO        (0xfffffff00700cc30ULL + TEST_SLIDE)

#define TEST_PHYS_BASE         0x100000000ULL
#define TEST_DIRECT_BASE       0xfffffe0000000000ULL
#define TEST_DIRECT_SIZE       0x100000ULL
#define TEST_ROOT_PA           (TEST_PHYS_BASE + 0x1000ULL)
#define TEST_L2_POOL_PA        (TEST_PHYS_BASE + 0x20000ULL)
#define TEST_L3_POOL_PA        (TEST_PHYS_BASE + 0x40000ULL)
#define TEST_PMAP_PA           (TEST_PHYS_BASE + 0x80000ULL)
#define TEST_TARGET_PA_PAGE    (TEST_PHYS_BASE + 0x10000ULL)
#define TEST_TARGET_VA         0xfffffff012345100ULL
#define TEST_PAGE_SIZE         0x4000ULL
#define TEST_PAGE_MASK         (TEST_PAGE_SIZE - 1)
#define TEST_PA_MASK           0x0000fffffffff000ULL
#define TEST_EXPECTED_SIZE     0x80u
#define TEST_MAX_TABLES        8
#define TEST_TABLE_ENTRIES     2048
#define TEST_MAX_REGIONS       128

static int g_checks;

#define CHECK(condition) do { \
    g_checks++; \
    if (!(condition)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", \
                __FILE__, __LINE__, #condition); \
        exit(1); \
    } \
} while (0)

typedef struct {
    uint64_t start;
    size_t size;
    uint8_t *data;
} mock_region_t;

typedef struct {
    mock_region_t regions[TEST_MAX_REGIONS];
    size_t count;
    size_t reads;
    int fail_all;
} mock_t;

typedef struct {
    mock_t mock;
    uint64_t levels[4][7];
    uint64_t ptov[8][3];
    uint64_t g_virt_base;
    uint64_t g_phys_base;
    uint64_t g_phys_size;
    uint64_t real_phys_size;
    uint64_t kernel_pmap;
    uint64_t pmap_fields[4];
    uint64_t root[TEST_TABLE_ENTRIES / 256];
    uint64_t l2_tables[TEST_MAX_TABLES][TEST_TABLE_ENTRIES];
    uint64_t l3_tables[TEST_MAX_TABLES][TEST_TABLE_ENTRIES];
    uint64_t l2_pa[TEST_MAX_TABLES];
    uint64_t l3_pa[TEST_MAX_TABLES];
    unsigned l2_count;
    unsigned l3_count;
    uint8_t expected[TEST_EXPECTED_SIZE];
    uint8_t target_data[TEST_EXPECTED_SIZE];
    uint8_t alias_data[TEST_EXPECTED_SIZE];
    uint64_t target_va;
    uint64_t alias_va;
    uint64_t target_pa;
} fixture_t;

static const uint64_t expected_levels[4][7] = {
    { 0x0000800000000000ULL, 0x00007fffffffffffULL, 0x2f,
      0x0000800000000000ULL, 0x1, 0x2, 0x0 },
    { 0x0000001000000000ULL, 0x00000fffffffffULL, 0x24,
      0x0000007000000000ULL, 0x1, 0x2, 0x0 },
    { 0x0000000002000000ULL, 0x0000000001ffffffULL, 0x19,
      0x0000000ffe000000ULL, 0x1, 0x2, 0x0 },
    { 0x0000000000004000ULL, 0x0000000000003fffULL, 0xe,
      0x0000000001ffc000ULL, 0x3, 0x2, 0x2 },
};

static uint64_t phys_to_va(uint64_t pa)
{
    CHECK(pa >= TEST_PHYS_BASE);
    CHECK(pa - TEST_PHYS_BASE < TEST_DIRECT_SIZE);
    return TEST_DIRECT_BASE + (pa - TEST_PHYS_BASE);
}

static void mock_add(mock_t *mock, uint64_t start, void *data, size_t size)
{
    CHECK(mock->count < TEST_MAX_REGIONS);
    mock->regions[mock->count].start = start;
    mock->regions[mock->count].size = size;
    mock->regions[mock->count].data = data;
    mock->count++;
}

static int mock_read(uint64_t address, void *buffer, size_t size, void *context)
{
    mock_t *mock = context;
    if (mock->fail_all || size == 0 || size - 1 > UINT64_MAX - address) {
        return -1;
    }
    mock->reads++;
    for (size_t i = 0; i < mock->count; i++) {
        mock_region_t *region = &mock->regions[i];
        if (address < region->start) continue;
        uint64_t offset = address - region->start;
        if (offset >= region->size) continue;
        if ((uint64_t)size > region->size - offset) continue;
        memcpy(buffer, region->data + offset, size);
        return 0;
    }
    return -1;
}

static int mock_silent_read(uint64_t address, void *buffer, size_t size,
                            void *context)
{
    (void)address;
    (void)buffer;
    (void)size;
    (void)context;
    // Models a legacy wrapper that reports success without producing data.
    return 0;
}

static uint64_t l1_index(uint64_t va)
{
    return (va & 0x0000007000000000ULL) >> 36;
}

static uint64_t l2_index(uint64_t va)
{
    return (va & 0x0000000ffe000000ULL) >> 25;
}

static uint64_t l3_index(uint64_t va)
{
    return (va & 0x0000000001ffc000ULL) >> 14;
}

static int find_l2(fixture_t *f, uint64_t pa)
{
    for (unsigned i = 0; i < f->l2_count; i++) {
        if (f->l2_pa[i] == pa) return (int)i;
    }
    return -1;
}

static int find_l3(fixture_t *f, uint64_t pa)
{
    for (unsigned i = 0; i < f->l3_count; i++) {
        if (f->l3_pa[i] == pa) return (int)i;
    }
    return -1;
}

static int alloc_l2(fixture_t *f)
{
    CHECK(f->l2_count < TEST_MAX_TABLES);
    unsigned slot = f->l2_count++;
    f->l2_pa[slot] = TEST_L2_POOL_PA + (uint64_t)slot * TEST_PAGE_SIZE;
    mock_add(&f->mock, phys_to_va(f->l2_pa[slot]), f->l2_tables[slot],
             sizeof(f->l2_tables[slot]));
    return (int)slot;
}

static int alloc_l3(fixture_t *f)
{
    CHECK(f->l3_count < TEST_MAX_TABLES);
    unsigned slot = f->l3_count++;
    f->l3_pa[slot] = TEST_L3_POOL_PA + (uint64_t)slot * TEST_PAGE_SIZE;
    mock_add(&f->mock, phys_to_va(f->l3_pa[slot]), f->l3_tables[slot],
             sizeof(f->l3_tables[slot]));
    return (int)slot;
}

static void add_mapping(fixture_t *f, uint64_t va, uint64_t pa_page,
                        uint64_t pte_flags)
{
    CHECK((pa_page & TEST_PAGE_MASK) == 0);
    uint64_t i1 = l1_index(va);
    uint64_t i2 = l2_index(va);
    uint64_t i3 = l3_index(va);
    CHECK(i1 < sizeof(f->root) / sizeof(f->root[0]));
    CHECK(i2 < TEST_TABLE_ENTRIES && i3 < TEST_TABLE_ENTRIES);

    int l2_slot;
    if (f->root[i1] == 0) {
        l2_slot = alloc_l2(f);
        f->root[i1] = f->l2_pa[l2_slot] | 0x3ULL;
    }
    else {
        l2_slot = find_l2(f, f->root[i1] & TEST_PA_MASK);
        CHECK(l2_slot >= 0);
    }

    uint64_t *l2 = f->l2_tables[l2_slot];
    int l3_slot;
    if (l2[i2] == 0) {
        l3_slot = alloc_l3(f);
        l2[i2] = f->l3_pa[l3_slot] | 0x3ULL;
    }
    else {
        l3_slot = find_l3(f, l2[i2] & TEST_PA_MASK);
        CHECK(l3_slot >= 0);
    }

    // L3 leaf descriptors use valid bits 0 and 1; AP bits remain in 6 and 7.
    f->l3_tables[l3_slot][i3] = (pa_page & ~TEST_PAGE_MASK) |
                                0x3ULL | pte_flags;
}

// Convert only the alias's existing L2 entry into a block descriptor. The
// direct-map fixture keeps the low 25 bits of the alias VA and target PA
// equal, so the block still resolves to the same physical address.
static void make_alias_l2_block(fixture_t *f)
{
    uint64_t i1 = l1_index(f->alias_va);
    uint64_t i2 = l2_index(f->alias_va);
    const uint64_t offmask = 0x1ffffffULL;

    CHECK(i1 < sizeof(f->root) / sizeof(f->root[0]));
    CHECK(i2 < TEST_TABLE_ENTRIES);
    CHECK((f->root[i1] & 0x3ULL) == 0x3ULL);
    int slot = find_l2(f, f->root[i1] & TEST_PA_MASK);
    CHECK(slot >= 0);
    CHECK((f->alias_va & offmask) == (f->target_pa & offmask));
    f->l2_tables[slot][i2] =
        ((f->target_pa & TEST_PA_MASK) & ~offmask) | 0x1ULL;
}

static void fixture_init(fixture_t *f, uint64_t target_va,
                         int alias_read_only, int alias_mismatch)
{
    memset(f, 0, sizeof(*f));
    memcpy(f->levels, expected_levels, sizeof(f->levels));
    f->g_virt_base = TEST_DIRECT_BASE;
    f->g_phys_base = TEST_PHYS_BASE;
    f->g_phys_size = TEST_DIRECT_SIZE;
    f->real_phys_size = TEST_DIRECT_SIZE;
    f->kernel_pmap = phys_to_va(TEST_PMAP_PA);
    f->pmap_fields[0] = phys_to_va(TEST_ROOT_PA);
    f->pmap_fields[1] = TEST_ROOT_PA;
    f->pmap_fields[2] = TEST_DIRECT_BASE;
    f->pmap_fields[3] = UINT64_MAX;

    mock_add(&f->mock, TEST_LEVEL_INFO, f->levels, sizeof(f->levels));
    mock_add(&f->mock, TEST_PTOV_TABLE, f->ptov, sizeof(f->ptov));
    mock_add(&f->mock, TEST_GVIRT_BASE, &f->g_virt_base,
             sizeof(f->g_virt_base));
    mock_add(&f->mock, TEST_GPHYS_BASE, &f->g_phys_base,
             sizeof(f->g_phys_base));
    mock_add(&f->mock, TEST_GPHYS_SIZE, &f->g_phys_size,
             sizeof(f->g_phys_size));
    mock_add(&f->mock, TEST_REAL_PHYS_SIZE, &f->real_phys_size,
             sizeof(f->real_phys_size));
    mock_add(&f->mock, TEST_KERNEL_PMAP, &f->kernel_pmap,
             sizeof(f->kernel_pmap));
    mock_add(&f->mock, phys_to_va(TEST_PMAP_PA), f->pmap_fields,
             sizeof(f->pmap_fields));
    mock_add(&f->mock, phys_to_va(TEST_ROOT_PA), f->root, sizeof(f->root));

    for (size_t i = 0; i < sizeof(f->expected); i++) {
        f->expected[i] = (uint8_t)(i * 3 + 1);
    }
    memcpy(f->target_data, f->expected, sizeof(f->expected));
    memcpy(f->alias_data, f->expected, sizeof(f->expected));
    if (alias_mismatch) f->alias_data[7] ^= 0xff;

    f->target_va = target_va;
    f->target_pa = TEST_TARGET_PA_PAGE + (target_va & TEST_PAGE_MASK);
    f->alias_va = phys_to_va(f->target_pa);
    mock_add(&f->mock, target_va, f->target_data, sizeof(f->target_data));
    mock_add(&f->mock, f->alias_va, f->alias_data, sizeof(f->alias_data));

    add_mapping(f, target_va, TEST_TARGET_PA_PAGE, 0);
    add_mapping(f, f->alias_va, TEST_TARGET_PA_PAGE,
                alias_read_only ? 0x80ULL : 0);
}

static sword_translation_request_t request_for(fixture_t *f)
{
    sword_translation_request_t request;
    memset(&request, 0, sizeof(request));
    request.profile = SWORD_TRANSLATION_PROFILE_IPHONE10_5_16_7_16;
    request.slide = TEST_SLIDE;
    request.pointer_mask = 0;
    request.target_va = f->target_va;
    request.expected = f->expected;
    request.expected_size = sizeof(f->expected);
    request.read = mock_read;
    request.read_context = &f->mock;
    return request;
}

static int run_probe(fixture_t *f, sword_translation_result_t *result,
                     char *report, size_t report_size)
{
    sword_translation_request_t request = request_for(f);
    return sword_translation_probe(&request, result, report, report_size);
}

static void test_valid_alias(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 0, 0);
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = run_probe(f, &result, report, sizeof(report));
    if (rc != 0) fprintf(stderr, "valid alias report:\n%s\n", report);
    CHECK(rc == 0);
    CHECK(result.loaded && result.original_walk_ok);
    CHECK(result.original_readback_ok && result.alias_mapping_ok);
    CHECK(result.alias_walk_ok && result.alias_readback_ok);
    CHECK(result.alias_distinct && result.alias_ap_writable);
    CHECK(result.write_candidate);
    CHECK(result.target_pa == f->target_pa);
    CHECK(result.target_alias == f->alias_va);
    CHECK(result.target_level == 3 && result.alias_level == 3);
    CHECK(strstr(report, "write_candidate is diagnostic only") != NULL);
    free(f);
}

static void test_read_only_alias_is_not_candidate(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 1, 0);
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = run_probe(f, &result, report, sizeof(report));
    if (rc != 1) fprintf(stderr, "read-only alias report:\n%s\n", report);
    CHECK(rc == 1);
    CHECK(result.alias_readback_ok && result.alias_walk_ok);
    CHECK(!result.alias_ap_writable && !result.write_candidate);
    free(f);
}

static void test_l2_block_alias_is_rejected_with_diagnostic(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 0, 0);
    make_alias_l2_block(f);
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = run_probe(f, &result, report, sizeof(report));
    CHECK(rc == 1);
    CHECK(result.original_walk_ok && result.alias_walk_ok);
    CHECK(result.alias_mapping_ok && result.alias_readback_ok);
    CHECK(result.target_level == 3 && result.alias_level == 2);
    CHECK(!result.alias_ap_writable && !result.write_candidate);
    CHECK(strstr(report, "levels: original=3 alias=2") != NULL);
    CHECK(strstr(report, "alias is not an L3 leaf mapping") != NULL);
    free(f);
}

static void test_alias_mismatch_is_rejected(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 0, 1);
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = run_probe(f, &result, report, sizeof(report));
    CHECK(rc == 1);
    CHECK(result.original_readback_ok);
    CHECK(!result.alias_readback_ok && !result.write_candidate);
    free(f);
}

static void test_cross_page_read_is_rejected(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, 0xfffffff012343fc0ULL, 0, 0);
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = run_probe(f, &result, report, sizeof(report));
    CHECK(rc == 1);
    CHECK(!result.original_readback_ok && !result.write_candidate);
    free(f);
}

static void test_geometry_mismatch_fails_closed(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 0, 0);
    f->levels[3][4] ^= 1;
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = run_probe(f, &result, report, sizeof(report));
    CHECK(rc == -1);
    CHECK(!result.loaded && !result.write_candidate);
    CHECK(strstr(report, "geometry") != NULL);
    free(f);
}

static void test_bad_root_alias_fails_closed(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 0, 0);
    f->pmap_fields[1] += TEST_PAGE_SIZE;
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = run_probe(f, &result, report, sizeof(report));
    CHECK(rc == -1);
    CHECK(!result.loaded && !result.write_candidate);
    free(f);
}

static void test_invalid_profile_performs_no_reads(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 0, 0);
    sword_translation_request_t request = request_for(f);
    request.profile = 999;
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = sword_translation_probe(&request, &result, report, sizeof(report));
    CHECK(rc == -1);
    CHECK(f->mock.reads == 0 && !result.write_candidate);

    request = request_for(f);
    request.pointer_mask = 0xffffff8000000000ULL;
    rc = sword_translation_probe(&request, &result, report, sizeof(report));
    CHECK(rc == -1);
    CHECK(f->mock.reads == 0 && !result.write_candidate);
    free(f);
}

static void test_read_failure_fails_closed(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 0, 0);
    f->mock.fail_all = 1;
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = run_probe(f, &result, report, sizeof(report));
    CHECK(rc == -1);
    CHECK(!result.loaded && !result.write_candidate);
    free(f);
}

static void test_silent_read_cannot_fake_metadata(void)
{
    fixture_t *f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    fixture_init(f, TEST_TARGET_VA, 0, 0);
    sword_translation_request_t request = request_for(f);
    request.read = mock_silent_read;
    request.read_context = NULL;
    sword_translation_result_t result;
    char report[8192] = {0};
    int rc = sword_translation_probe(&request, &result, report, sizeof(report));
    CHECK(rc == -1);
    CHECK(!result.loaded && !result.write_candidate);
    free(f);
}

int main(void)
{
    test_valid_alias();
    test_read_only_alias_is_not_candidate();
    test_l2_block_alias_is_rejected_with_diagnostic();
    test_alias_mismatch_is_rejected();
    test_cross_page_read_is_rejected();
    test_geometry_mismatch_fails_closed();
    test_bad_root_alias_fails_closed();
    test_invalid_profile_performs_no_reads();
    test_read_failure_fails_closed();
    test_silent_read_cannot_fake_metadata();
    printf("%s host tests: %d checks passed\n", "SwordTranslation", g_checks);
    return 0;
}
