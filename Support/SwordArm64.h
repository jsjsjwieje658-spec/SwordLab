/*
 * SwordArm64.h - classify a single ARM64 instruction word well enough to tell a
 * routine entry from table data, without a disassembler on the device.
 *
 * Why this exists: the escape core scans writable kernel objects for pointers whose
 * target looks like code, because the write map measured on the A11 / iOS 16.7.16 test
 * device shows stores landing in the socket and inpcb zones while every copy into the
 * credential and MAC-label zones returns EFAULT. Getting the kernel to perform such a
 * store means calling something of our choosing, so the first requirement is knowing
 * which of the pointers we can reach are entry points at all.
 *
 * Why it is a separate module with its own test: an earlier version of this classifier
 * got the register-field masks wrong - it required Rn == 0 instead of Rn == 31 for
 * "sub sp, sp, #imm", so every genuine prologue in the device log (0xd10343ff,
 * 0xd100c3ff, 0xd10103ff, 0xd10143ff) was reported as "data, not code". The encodings
 * below were produced by llvm-mc for triple arm64 and each class is asserted in
 * Tests/test_sword_arm64.c, so the same class of mistake is caught on the host.
 */

#ifndef SWORD_ARM64_H
#define SWORD_ARM64_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Classes are ordered roughly by how strongly the word suggests "start of a routine". */
enum {
    SWORD_ARM64_UNKNOWN = 0,     /* no claim: could be data, could be mid-function */
    SWORD_ARM64_FRAME_SUB_SP,    /* sub  xd, sp, #imm   (Rd or Rn is sp) - stack frame */
    SWORD_ARM64_FRAME_ADD_SP,    /* add  xd, sp, #imm   - frame slot address */
    SWORD_ARM64_PAIR_SP,         /* ldp/stp x29-x30 or callee pair with [sp, ...] */
    SWORD_ARM64_RETURN,          /* ret */
    SWORD_ARM64_RETURN_ZERO,     /* mov w0, #0 - a leaf that returns 0 */
    SWORD_ARM64_LOAD_FROM_X0,    /* ldr/str x?, [x0, #imm] - touches the first argument */
    SWORD_ARM64_BRANCH           /* b / bl - a thunk or tail call */
};

/*
 * Return the class of one 32-bit instruction word, or SWORD_ARM64_UNKNOWN.
 * The classes that indicate a routine entry are FRAME_SUB_SP, FRAME_ADD_SP, PAIR_SP,
 * RETURN, RETURN_ZERO and BRANCH. LOAD_FROM_X0 is reported separately because it is
 * extremely common at function entry in the BSD layer (getters, wrappers) but is also
 * common mid-function, so it is a hint and not a proof.
 */
int sword_arm64_word_class(uint32_t insn);

/* Non-NULL for every class except SWORD_ARM64_UNKNOWN. */
const char *sword_arm64_word_class_name(int cls);

/* 1 when the word looks like the first instruction of a routine. */
int sword_arm64_word_is_entry_hint(uint32_t insn);

#ifdef __cplusplus
}
#endif

#endif /* SWORD_ARM64_H */
