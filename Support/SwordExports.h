#ifndef SWORD_EXPORTS_H
#define SWORD_EXPORTS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int ppl_required;
    int ppl_bypass_ready;
    int can_attempt_post_exploitation;
    char reason[192];
} sword_post_caps_t;

int sword_run_exploit(const char *flavor);
int sword_get_kernel_info(uint64_t *base, uint64_t *slide);
int sword_read_kernel(uint64_t address, void *buffer, size_t size);

// Post-KRW, self-only helpers. These are intentionally limited to the
// process that loaded the framework; there is no arbitrary-pid interface.
int sword_post_get_caps(sword_post_caps_t *caps);
int sword_post_inspect_self(char *report, size_t report_size);
int sword_post_unsandbox_self(char *report, size_t report_size);
int sword_post_restore_self(char *report, size_t report_size);

#ifdef __cplusplus
}
#endif

#endif