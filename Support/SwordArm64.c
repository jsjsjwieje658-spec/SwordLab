/*
 * SwordArm64.c - see SwordArm64.h.
 *
 * Every mask below was checked against real encodings emitted by llvm-mc for
 * triple arm64 (the same LLVM family as the Theos cross toolchain), and each one is
 * asserted in Tests/test_sword_arm64.c. Two properties are tested for every class:
 * all the positive samples match, and no other assembled sample matches. That second
 * direction is what the previous in-tree classifier got wrong in the other sense - its
 * "sub sp, sp, #imm" test was (insn & 0xff0003e0) == 0xd1000000, which requires Rn == 0,
 * while "sub sp, sp, #imm" has Rn == 31, so it never matched a single real prologue. Four
 * genuine function entries in the device log (0xd10343ff, 0xd100c3ff, 0xd10103ff,
 * 0xd10143ff) were reported to the user as "data, not code".
 */

#include "SwordArm64.h"

#include <stddef.h>

/* Bit layout reminders for the forms used here:
 *   SUB/ADD (immediate) 64-bit: bits 31:23 opcode, 22:21 shift, 20:9 imm12, 8:5? ->
 *       Rn = bits 9:5, Rd = bits 4:0, so 0xff0003e0 selects opcode+Rn and leaves
 *       imm12 and Rd free.
 *   LDP/STP 64-bit:  bits 31:30 = 10, 29:25 = 01010, then addressing mode bits 24:23,
 *       imm7 = 21:15, Rt2 = 14:10, Rn = 9:5, Rt = 4:0. 0x3e0003e0 keeps the class bits
 *       and Rn only, so 32-bit pair forms and any Rt/Rt2 are included by design.
 *   LDR/STR (unsigned offset): bits 31:22 opcode with bit 22 = load/store, imm12 = 21:10,
 *       Rn = 9:5, Rt = 4:0. 0xff8003e0 keeps the opcode apart from bit 22 and keeps Rn.
 *   B/BL: bits 31:30 = 0/1, 29:26 = 0101, imm26 = 25:0 -> 0x7c000000 selects the class.
 *   RET: 0xd65f03c0 exactly (RET X30); a RET on another register is not a function
 *       return in compiler output, so the match is exact rather than masked.
 */

int sword_arm64_word_class(uint32_t insn)
{
    if ((insn & 0xFF0003E0u) == 0xD10003E0u) {
        return SWORD_ARM64_FRAME_SUB_SP;   /* sub xd, sp, #imm  - reserve a frame */
    }
    if ((insn & 0xFF0003E0u) == 0x910003E0u) {
        return SWORD_ARM64_FRAME_ADD_SP;   /* add xd, sp, #imm  - address a slot */
    }
    if ((insn & 0x3E0003E0u) == 0x280003E0u) {
        return SWORD_ARM64_PAIR_SP;        /* ldp/stp ..., [sp, ...] - save registers */
    }
    if (insn == 0xD65F03C0u) {
        return SWORD_ARM64_RETURN;         /* ret */
    }
    /* One test covers both widths: bit 31 selects 32-bit MOVZ from 64-bit MOVZ and the
       mask deliberately ignores it. */
    if ((insn & 0x7FFFFFFFu) == 0x52800000u) {
        return SWORD_ARM64_RETURN_ZERO;    /* mov w0/x0, #0 - leaf returning 0 */
    }
    if ((insn & 0xFF8003E0u) == 0xF9000000u) {
        return SWORD_ARM64_LOAD_FROM_X0;      /* ldr/str x?, [x0, #imm] */
    }
    if ((insn & 0x7C000000u) == 0x14000000u) {
        return SWORD_ARM64_BRANCH;         /* b / bl - thunk or tail call */
    }
    return SWORD_ARM64_UNKNOWN;
}

const char *sword_arm64_word_class_name(int cls)
{
    switch (cls) {
    case SWORD_ARM64_FRAME_SUB_SP: return "sub/add on sp: stack frame";
    case SWORD_ARM64_FRAME_ADD_SP: return "add from sp: frame slot";
    case SWORD_ARM64_PAIR_SP:      return "ldp/stp with sp: register save";
    case SWORD_ARM64_RETURN:       return "ret";
    case SWORD_ARM64_RETURN_ZERO:  return "mov w0, #0: leaf returning 0";
    case SWORD_ARM64_LOAD_FROM_X0:    return "ldr/str through x0: touches arg 1";
    case SWORD_ARM64_BRANCH:       return "branch: thunk or tail call";
    case SWORD_ARM64_UNKNOWN:      return NULL;
    default:                       return NULL;
    }
}

int sword_arm64_word_is_entry_hint(uint32_t insn)
{
    int cls = sword_arm64_word_class(insn);

    /* ACCESS_X0 is deliberately not an entry hint: "ldr x8, [x0, #imm]" is extremely
       common in the middle of a function as well. It is still worth reporting, because
       when it is the first word at a target the function takes a pointer in x0, which is
       exactly the shape a hijacked socket/pcb function pointer would need. */
    return cls == SWORD_ARM64_FRAME_SUB_SP || cls == SWORD_ARM64_FRAME_ADD_SP ||
           cls == SWORD_ARM64_PAIR_SP || cls == SWORD_ARM64_RETURN ||
           cls == SWORD_ARM64_RETURN_ZERO || cls == SWORD_ARM64_BRANCH;
}
