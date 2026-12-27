/*
 * test_sword_arm64.c - host test for the ARM64 word classifier.
 *
 * Build: gcc -std=c11 -Wall -Wextra -Werror -pedantic -ISupport \
 *            Tests/test_sword_arm64.c Support/SwordArm64.c -o /tmp/a && /tmp/a
 *
 * The instruction words are not invented: every positive sample below was assembled with
 * llvm-mc -triple=arm64 -assemble -show-encoding, and the "device" group is the set of
 * words the A11 / iOS 16.7.16 test device actually returned when the escape core read the
 * first word at each pointer found inside our own socket and inpcb (writemap-12 and
 * protosw-13b logs). The device group is the regression test for the specific bug that
 * made four real kernel function entries look like table data.
 */

#include "SwordArm64.h"

#include <stdio.h>

static int checks = 0;
static int failures = 0;

static void expect_class(const char *why, uint32_t insn, int want)
{
    int got = sword_arm64_word_class(insn);
    checks++;
    if (got != want) {
        failures++;
        printf("FAIL %s: word %#010x classified as %d, want %d\n", why, insn, got, want);
    }
}

static void expect_hint(const char *why, uint32_t insn, int want)
{
    int got = sword_arm64_word_is_entry_hint(insn);
    checks++;
    if (got != want) {
        failures++;
        printf("FAIL %s: word %#010x entry hint %d, want %d\n", why, insn, got, want);
    }
}

int main(void)
{
    /* llvm-mc: sub sp, sp, #208 / #16 ; sub x9, sp, #48 */
    expect_class("sub sp,sp,#208", 0xd10343ff, SWORD_ARM64_FRAME_SUB_SP);
    expect_class("sub sp,sp,#16", 0xd10043ff, SWORD_ARM64_FRAME_SUB_SP);
    expect_class("sub x9,sp,#48", 0xd100c3e9, SWORD_ARM64_FRAME_SUB_SP);

    /* llvm-mc: add x3, sp, #32 ; add x0, sp, #0 */
    expect_class("add x3,sp,#32", 0x910083e3, SWORD_ARM64_FRAME_ADD_SP);
    expect_class("add x0,sp,#0", 0x910003e0, SWORD_ARM64_FRAME_ADD_SP);

    /* llvm-mc: stp/ldp against sp, any register pair, any addressing mode */
    expect_class("stp x29,x30,[sp,#-16]!", 0xa9bf7bfd, SWORD_ARM64_PAIR_SP);
    expect_class("stp x20,x19,[sp,#16]", 0xa9014ff4, SWORD_ARM64_PAIR_SP);
    expect_class("ldp x29,x30,[sp],#16", 0xa8c17bfd, SWORD_ARM64_PAIR_SP);
    expect_class("ldp x19,x20,[sp,#32]", 0xa94253f3, SWORD_ARM64_PAIR_SP);

    /* llvm-mc: ret ; mov w0,#0 ; b 4 ; bl -8 */
    expect_class("ret", 0xd65f03c0, SWORD_ARM64_RETURN);
    expect_class("mov w0,#0", 0x52800000, SWORD_ARM64_RETURN_ZERO);
    expect_class("b 4", 0x14000001, SWORD_ARM64_BRANCH);
    expect_class("bl -8", 0x97fffffe, SWORD_ARM64_BRANCH);

    /* llvm-mc: ldr/str through x0 */
    expect_class("ldr x8,[x0,#480]", 0xf940f008, SWORD_ARM64_LOAD_FROM_X0);
    expect_class("ldr x1,[x0]", 0xf9400001, SWORD_ARM64_LOAD_FROM_X0);
    expect_class("str x8,[x0]", 0xf9000008, SWORD_ARM64_LOAD_FROM_X0);
    expect_class("str x2,[x0,#16]", 0xf9000802, SWORD_ARM64_LOAD_FROM_X0);

    /* Words that must NOT be claimed as anything. mov x21,x0 (ORR) and cbz are ordinary
       code but say nothing about being an entry; the last three are table contents. */
    expect_class("mov x21,x0", 0xaa0003f5, SWORD_ARM64_UNKNOWN);
    expect_class("cbz x22,16", 0xb4000096, SWORD_ARM64_UNKNOWN);
    expect_class("ldrb w8,[x1,#4]", 0x39400428, SWORD_ARM64_UNKNOWN);
    expect_class("ldr x8,[sp,#..]", 0xf94017e8, SWORD_ARM64_UNKNOWN);
    expect_class("pointer low word", 0x21ca3cc8, SWORD_ARM64_UNKNOWN);
    expect_class("small integer", 0x0000001e, SWORD_ARM64_UNKNOWN);
    expect_class("zero", 0x00000000, SWORD_ARM64_UNKNOWN);

    /* A load through x1 must not satisfy the x0 test. */
    expect_class("ldr x8,[x1,#8]", 0xf9400428, SWORD_ARM64_UNKNOWN);
    /* A 64-bit add against x0 rather than sp must not satisfy the frame test. */
    expect_class("add x0,x0,#1", 0x91000000, SWORD_ARM64_UNKNOWN);

    /*
     * The device group: the first word read at each pointer the escape core found in our
     * own writable objects, iPhone10,5 / Darwin 22.6.0 / kernel 0xfffffff021458000.
     * Four of these are struct protosw members of our raw socket and are real prologues;
     * the old classifier called every one of them data.
     */
    expect_class("protosw +0x5211c4 pr_input", 0xd10343ff, SWORD_ARM64_FRAME_SUB_SP);
    expect_class("protosw +0x5470c8", 0xd100c3ff, SWORD_ARM64_FRAME_SUB_SP);
    expect_class("protosw +0x51fdf8", 0xd10103ff, SWORD_ARM64_FRAME_SUB_SP);
    expect_class("protosw +0x4b6a48", 0xd10143ff, SWORD_ARM64_FRAME_SUB_SP);
    expect_class("protosw +0x5251d0", 0xf940f008, SWORD_ARM64_LOAD_FROM_X0);
    expect_class("protosw +0x56e388", 0x39400428, SWORD_ARM64_UNKNOWN);
    expect_class("protosw +0x84bcc8", 0x21ca3d70, SWORD_ARM64_UNKNOWN);
    expect_class("socket+0x260 -> +0x650934", 0x52800000, SWORD_ARM64_RETURN_ZERO);
    expect_class("socket+0x248 -> +0x640378", 0xaa0003f5, SWORD_ARM64_UNKNOWN);
    expect_class("socket+0x240 -> +0x6508f8", 0xb40000b6, SWORD_ARM64_UNKNOWN);
    expect_class("socket+0x278 -> +0x636524", 0xf94017e8, SWORD_ARM64_UNKNOWN);

    /* Entry-hint policy: prologues yes, the arg-load alone no. */
    expect_hint("protosw pr_input prologue", 0xd10343ff, 1);
    expect_hint("mov w0,#0 leaf", 0x52800000, 1);
    expect_hint("ret", 0xd65f03c0, 1);
    expect_hint("ldr through x0", 0xf940f008, 0);
    expect_hint("cbz", 0xb40000b6, 0);
    expect_hint("table word", 0x21ca3cc8, 0);

    /* Names must exist for every classified value and be NULL for unknown. */
    checks++;
    if (!sword_arm64_word_class_name(SWORD_ARM64_FRAME_SUB_SP)) {
        failures++;
        printf("FAIL missing class name\n");
    }
    checks++;
    if (sword_arm64_word_class_name(SWORD_ARM64_UNKNOWN) != NULL) {
        failures++;
        printf("FAIL unknown should have no name\n");
    }

    if (failures) {
        printf("SwordArm64 host tests: %d of %d checks FAILED\n", failures, checks);
        return 1;
    }
    printf("SwordArm64 host tests: %d checks passed\n", checks);
    return 0;
}
