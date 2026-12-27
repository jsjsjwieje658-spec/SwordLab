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
// Value-preserving-free write attempt that reports failure instead of aborting the
// running action. *err carries the errno of whichever step failed. Returns 0 on
// success, -2 plant, -3 data write, -4 window read.
int sword_kwrite_try(uint64_t address, const void *buffer, size_t size, int *err);
// The two descriptors the icmp6 transport is driving, 0 when unset.
int sword_rw_socket_fd(void);
int sword_control_socket_fd(void);

// Post-KRW, self-only helpers. These are intentionally limited to the
// process that loaded the framework; there is no arbitrary-pid interface.
// Identifies the escape logic revision compiled into the loaded module.
const char *sword_support_build_id(void);

int sword_post_get_caps(sword_post_caps_t *caps);
int sword_post_inspect_self(char *report, size_t report_size);
int sword_post_unsandbox_self(char *report, size_t report_size);
int sword_post_restore_self(char *report, size_t report_size);
int sword_post_verify_self(char *report, size_t report_size);
// Read-only: print the credential and label layout measured from live memory.
int sword_post_map_self(char *report, size_t report_size);
// Report which kernel address classes accept a 32-byte write, and map the zone
// element that holds the label pointer. Value-preserving only.
int sword_post_diagnose_self(char *report, size_t report_size);
int sword_post_mac_flag_test_self(char *report, size_t report_size);
int sword_post_label_slot0_self(char *report, size_t report_size);

// Run one post-KRW action behind the same abort-to-error boundary used by the
// exploit. A socket-transport failure must not terminate the app.
enum {
    SWORD_POST_ACTION_INSPECT = 1,
    SWORD_POST_ACTION_UNSANDBOX = 2,
    SWORD_POST_ACTION_RESTORE = 3,
    SWORD_POST_ACTION_VERIFY = 4,
    SWORD_POST_ACTION_MAP = 5,
    // Read geometry + write-class diagnostics; writes nothing but what it reads.
    SWORD_POST_ACTION_DIAG = 6,
    // Zero one MAC per-class enable int in writable kernel data at a time, probe /var, and
    // write it back. This is the only elevation idea the measured write map leaves open, and
    // unlike the credential writes it targets memory proven writable - so it is deliberately
    // behind its own button rather than part of the automatic sequence.
    SWORD_POST_ACTION_MACFLAG = 7,
    // Follow mac_label slot 0 (which points outside the read-only zone region) and measure that
    // object's writability with a value-changing write and an immediate restore. Explicit action
    // rather than part of DIAG because following a pointer is the step that has cost panics.
    SWORD_POST_ACTION_SLOT0 = 8,
};
int sword_post_run_protected(int action, char *report, size_t report_size);

// Bits returned by sword_post_verify_self / SWORD_POST_ACTION_VERIFY.
enum {
    SWORD_VERIFY_UCRED_FOUND = 1 << 0,
    SWORD_VERIFY_ROOT_IDS    = 1 << 1,
    SWORD_VERIFY_VAR_READ    = 1 << 2,
    SWORD_VERIFY_VAR_WRITE   = 1 << 3,
    SWORD_VERIFY_LABEL_CLEAR = 1 << 4,
};

#ifdef __cplusplus
}
#endif

#endif