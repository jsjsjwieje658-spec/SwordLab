// Host test for sword_offsets_set_defaults(): verifies the ported Dopamine
// jbinfo_initialize_hardcoded_offsets() table against representative Darwin
// versions, for both SPTM and non-SPTM kernels and arm64e/arm64 targets.
//
// The checked values are the ones Dopamine's info.c assigns at each version
// gate; a mismatch means the port drifted from the reference.
#include "SwordOffsets.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks;

#define CHECK(condition) do { \
    g_checks++; \
    if (!(condition)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", \
                __FILE__, __LINE__, #condition); \
        exit(1); \
    } \
} while (0)

static sword_system_info_t g_info;

static void run_case(const char *label, uint32_t major, uint32_t minor,
                     uint32_t patch, int is_arm64e, int has_jitbox,
                     int is_a11, int is_a13_a14, int has_sptm,
                     int kernel_el, uint32_t proc_struct_size)
{
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.is_arm64e = is_arm64e;
    ctx.has_jitbox = has_jitbox;
    ctx.is_a11 = is_a11;
    ctx.is_a13_a14 = is_a13_a14;
    ctx.has_sptm = has_sptm;
    ctx.kernel_el = kernel_el;
    ctx.proc_struct_size = proc_struct_size;
    ctx.darwin_major = major;
    ctx.darwin_minor = minor;
    ctx.darwin_patch = patch;
    sword_offsets_set_defaults(&g_info, &ctx);

    // Fields common to every version.
    CHECK(g_info.kernelConstant.PVH_TYPE_MASK == (major >= 27 ? 0x7 : 0x3));
    CHECK(g_info.kernelConstant.VM_PAGE_PACKED_PTR_SHIFT == 6);
    // VM_PAGE_PACKED_PTR_BASE is rewritten from 22.3.0 up; checked per case.
    CHECK(g_info.kernelStruct.proc.list_next == 0x0);
    CHECK(g_info.kernelStruct.proc.list_prev == 0x8);
    CHECK(g_info.kernelStruct.proc.pptr == (major >= 22 ? 0x10 : 0x18));
    CHECK(g_info.kernelStruct.proc.pid == (major >= 22 ? 0x60 : 0x68));
    CHECK(g_info.kernelStruct.task.map == 0x28);
    CHECK(g_info.kernelStruct.task.threads == 0x60);
    CHECK(g_info.kernelStruct.pmap.tte == 0x0);
    CHECK(g_info.kernelStruct.pmap.ttep == 0x8);
    CHECK(g_info.kernelStruct.ucred.rw == 0x0);
    CHECK(g_info.kernelStruct.ucred.ref == 0x10);
    CHECK(g_info.kernelStruct.ucred.label == 0x78);
    CHECK(g_info.kernelStruct.RBLink.rbe_left == 0x0);
    CHECK(g_info.kernelStruct.RBLink.rbe_right == 0x8);
    CHECK(g_info.kernelStruct.RBLink.rbe_parent == 0x10);
    // Dopamine computes ptd_info from the pre-gate pt_desc.va (0x18): the
    // assignment precedes the iOS 17+ SPTM gate that rewrites pt_desc.va.
    CHECK(g_info.kernelStruct.pt_desc.ptd_info ==
          0x18 + g_info.kernelConstant.PT_INDEX_MAX * sizeof(uint64_t));

    (void)label;
}

static void check_arm64e_sptm_18(void)
{
    // Darwin 24.1.0, arm64e, SPTM, jitbox family (taskJitboxAdjust = 0x18):
    // iOS 18.1+ trustcache + 18+ pmap/task gates.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.has_jitbox = 1;
    ctx.has_sptm = 1;
    ctx.darwin_major = 24;
    ctx.darwin_minor = 1;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelConstant.TFRO_HARDENED == 0x100); // 17.4+
    CHECK(g_info.kernelConstant.PVH_HIGH_FLAGS == 0x7440000000000000ULL);
    CHECK(g_info.kernelStruct.pmap.txm_address_space == 0xA8); // 18+
    CHECK(g_info.kernelStruct.pmap.asid == 0x88);
    CHECK(g_info.kernelStruct.pmap.type == 0x94);
    CHECK(g_info.kernelStruct.vm_map.flags == 0xD8); // 18+
    CHECK(g_info.kernelStruct.task.task_can_transfer_memory_ownership ==
          0x568 + 0x18); // arm64e + jitbox adjust
    CHECK(g_info.kernelStruct.trustcache.size == 0x0);      // 18.1+
    CHECK(g_info.kernelStruct.trustcache.fileptr == 0x18);
    CHECK(g_info.kernelStruct.trustcache.struct_size == 0x28);
    CHECK(g_info.kernelStruct.inpcb.icmp6filt == 0x148);   // 17.1+
    CHECK(g_info.kernelStruct.inpcb.chksum == 0x150);
    CHECK(g_info.kernelStruct.socket.usecount == 0x254);   // 17.4+
    CHECK(g_info.kernelStruct.socket.proto == 0x20);
    CHECK(g_info.kernelStruct.IOSurface.memoryDescriptor == 0x30); // 17.4+
}

static void check_arm64e_sptm_18_4(void)
{
    // Darwin 24.4.0: 18.4+ PVH flags, proc_ro += 0x8, sptm descriptor.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.has_jitbox = 1;
    ctx.has_sptm = 1;
    ctx.darwin_major = 24;
    ctx.darwin_minor = 4;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelConstant.PVH_HIGH_FLAGS == 0x74C0000000000000ULL);
    CHECK(g_info.kernelStruct.task.task_can_transfer_memory_ownership ==
          0x588 + 0x20); // 18.4+ jitbox adjust
    CHECK(g_info.kernelStruct.trustcache.prevptr == 0x0); // 18.4+
    CHECK(g_info.kernelStruct.sptm_frame_type_descriptor.type == 0x1);
    CHECK(g_info.kernelStruct.proc.svuid == 0x38);
    CHECK(g_info.kernelStruct.proc.svgid == 0x3C);
    // proc_ro fields shifted by the 18.4 p_orig_ppid insertion.
    CHECK(g_info.kernelStruct.proc_ro.ucred == 0x20 + 0x8);
    CHECK(g_info.kernelStruct.proc_ro.csflags == 0x1C + 0x8);
    CHECK(g_info.kernelStruct.proc_ro.syscall_filter_mask == 0x28 + 0x8);
    CHECK(g_info.kernelStruct.proc_ro.mach_trap_filter_mask == 0x68 + 0x8);
    CHECK(g_info.kernelStruct.proc_ro.mach_kobj_filter_mask == 0x70 + 0x8);
    CHECK(g_info.kernelStruct.proc_ro.t_flags_ro == 0x78 + 0x8);
    CHECK(g_info.kernelStruct.proc_ro.task_tokens == 0x40 + 0x8);
}

static void check_arm64e_sptm_26(void)
{
    // Darwin 25.0.0 (iOS 26.0), arm64e, SPTM: TFRO rework, pmap 0x98,
    // ipc_space/ipc_port/IOMachPort gates.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.has_jitbox = 1;
    ctx.has_sptm = 1;
    ctx.darwin_major = 25;
    ctx.darwin_minor = 0;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelConstant.TFRO_HARDENED == 0x0);
    CHECK(g_info.kernelConstant.TFRO_PLATFORM == 0x80);
    CHECK(g_info.kernelStruct.socket.usecount == 0x23c);
    CHECK(g_info.kernelStruct.task.task_can_transfer_memory_ownership ==
          0x560 + 0x18); // arm64e + jitbox adjust (24.4+ only bumps to 0x20)
    CHECK(g_info.kernelStruct.pmap.txm_address_space == 0x98);
    CHECK(g_info.kernelStruct.TXMAddressSpace.codeRegions == 0x28);
    CHECK(g_info.kernelStruct.TXMAddressSpace.allowsInvalidCode == 0x30);
    CHECK(g_info.kernelStruct.ipc_space.table == 0x48);
    CHECK(g_info.kernelStruct.ipc_port.kobject == 0x50);
    CHECK(g_info.kernelStruct.vm_map_entry.flags_xnu_user_debug == 27);
    CHECK(g_info.kernelStruct.IOMachPort.object == 0x20);
}

static void check_arm64e_nonsptm_26(void)
{
    // Darwin 25.0.0, non-SPTM: PVH_HIGH_FLAGS takes the non-SPTM value.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.darwin_major = 25;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelConstant.PVH_HIGH_FLAGS == 0x7FC0000000000000ULL);
    // Non-SPTM keeps the sw_asid pmap layout.
    CHECK(g_info.kernelStruct.pmap.sw_asid == 0xBE + 0);
    CHECK(g_info.kernelStruct.pmap.wx_allowed == 0xC2);
    CHECK(g_info.kernelStruct.pmap.type == 0xC9);
}

static void check_arm64e_sptm_26_4_27(void)
{
    // Darwin 25.4.0 (iOS 26.4): vm_map_header/vm_map_entry rework.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.has_sptm = 1;
    ctx.darwin_major = 25;
    ctx.darwin_minor = 4;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.vm_map.hdr == 0x18);
    CHECK(g_info.kernelStruct.vm_map.flags == 0xE8);
    CHECK(g_info.kernelStruct.vm_map_header.first == 0x0);
    CHECK(g_info.kernelStruct.vm_map_header.last == 0x8);
    CHECK(g_info.kernelStruct.vm_map_header.nentries == 0x28);
    CHECK(g_info.kernelStruct.vm_map_entry.next == 0x0);
    CHECK(g_info.kernelStruct.vm_map_entry.prev == 0x8);
    CHECK(g_info.kernelStruct.vm_map_entry.flags == 0x38);

    // Darwin 27.0.0: PVH_TYPE_MASK, vm_map/vm_map_entry rework, proc_ro += 0x8.
    memset(&g_info, 0, sizeof(g_info));
    ctx.darwin_major = 27;
    ctx.darwin_minor = 0;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelConstant.PVH_TYPE_MASK == 0x7);
    CHECK(g_info.kernelConstant.PVH_HIGH_FLAGS == 0x64C0000000000000ULL);
    CHECK(g_info.kernelStruct.vm_map.hdr == 0x0);
    CHECK(g_info.kernelStruct.vm_map.flags == 0xB0);
    CHECK(g_info.kernelStruct.vm_map_entry.prev == 0x4);
    CHECK(g_info.kernelStruct.vm_map_entry.next == 0x8);
    CHECK(g_info.kernelStruct.vm_map_entry.start == 0x10);
    CHECK(g_info.kernelStruct.vm_map_entry.end == 0x18);
    CHECK(g_info.kernelStruct.vm_map_entry.flags_prot == 4);
    CHECK(g_info.kernelStruct.vm_map_entry.flags_maxprot == 8);
    CHECK(g_info.kernelStruct.vm_map_entry.flags_xnu_user_debug == 23);
    CHECK(g_info.kernelStruct.proc.flag == 0x444);
    // proc_ro got the 27.0 +0x8 shift on top of the 18.4 shift.
    CHECK(g_info.kernelStruct.proc_ro.ucred == 0x20 + 0x8 + 0x8);
    CHECK(g_info.kernelStruct.vm_page.pv_head == 0x30);
    CHECK(g_info.kernelStruct.vm_page.struct_size == 0x40);
}

static void check_arm64e_sptm_26_5(void)
{
    // Darwin 25.5.0 (iOS 26.5): proc_ro.task_tokens removed, masks -= 0x28.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.has_sptm = 1;
    ctx.darwin_major = 25;
    ctx.darwin_minor = 5;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.proc_ro.task_tokens == 0);
    CHECK(g_info.kernelStruct.proc_ro.mach_trap_filter_mask ==
          0x68 + 0x8 - 0x28);
    CHECK(g_info.kernelStruct.proc_ro.mach_kobj_filter_mask ==
          0x70 + 0x8 - 0x28);
    CHECK(g_info.kernelStruct.proc_ro.t_flags_ro == 0x78 + 0x8 - 0x28);
}

static void check_ios15_arm64e(void)
{
    // Darwin 21.2.0 (iOS 15.2), arm64e: proc_ro exists, cs_blob moved.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.darwin_major = 21;
    ctx.darwin_minor = 2;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.proc.ucred == 0x0);      // moved to proc_ro
    CHECK(g_info.kernelStruct.proc.csflags == 0x0);    // moved to proc_ro
    CHECK(g_info.kernelStruct.proc.proc_ro == 0x20);
    CHECK(g_info.kernelStruct.proc_ro.exists);
    CHECK(g_info.kernelStruct.proc_ro.csflags == 0x1C);
    CHECK(g_info.kernelStruct.proc_ro.ucred == 0x20);
    CHECK(g_info.kernelStruct.proc_ro.task_tokens == 0x40);
    CHECK(g_info.kernelStruct.cs_blob.cpu_type == 0x18);
    CHECK(g_info.kernelStruct.cs_blob.base_offset == 0x28);
    CHECK(g_info.kernelStruct.ucred_rw.exists);
    CHECK(g_info.kernelStruct.ucred_rw.weak_ref == 0x18);
    CHECK(g_info.kernelStruct.task.task_can_transfer_memory_ownership == 0x580);
    CHECK(g_info.kernelStruct.trustcache.struct_size == 0x10);
    CHECK(g_info.kernelStruct.socket.usecount == 0x228);
}

static void check_ios15_arm64e_15_0(void)
{
    // Darwin 21.0.0 (iOS 15.0): before the 15.2 proc_ro split, ucred/csflags
    // still live in proc and proc_ro does not exist.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.darwin_major = 21;
    ctx.darwin_minor = 0;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.proc.ucred == 0xD8);
    CHECK(g_info.kernelStruct.proc.csflags == 0x300);
    CHECK(!g_info.kernelStruct.proc_ro.exists);
    CHECK(!g_info.kernelStruct.ucred_rw.exists);
    CHECK(g_info.kernelStruct.task.task_can_transfer_memory_ownership == 0x5B0);
    CHECK(g_info.kernelStruct.ipc_port.kobject == 0x58);
    CHECK(g_info.kernelStruct.vm_map.flags == 0x11C);
}

static void check_ios16_arm64e_16_4_beta(void)
{
    // Darwin 22.4.0 with the old proc struct (16.4 beta 1-3): the
    // struct_size check reverts proc.flag/textvp to the pre-16.4 values.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.darwin_major = 22;
    ctx.darwin_minor = 4;
    ctx.proc_struct_size = 0x700; // not 0x730: old proc layout
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.proc.flag == 0x25C);
    CHECK(g_info.kernelStruct.proc.textvp == 0x350);

    // With the new struct the 16.4 values stick.
    memset(&g_info, 0, sizeof(g_info));
    ctx.proc_struct_size = 0x730;
    sword_offsets_set_defaults(&g_info, &ctx);
    CHECK(g_info.kernelStruct.proc.flag == 0x454);
    CHECK(g_info.kernelStruct.proc.textvp == 0x548);
}

static void check_ios16_arm64e_16_3(void)
{
    // Darwin 22.3.0: smrBase 2, packed ptr base change.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.darwin_major = 22;
    ctx.darwin_minor = 3;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelConstant.smrBase == 2);
    CHECK(g_info.kernelConstant.VM_PAGE_PACKED_PTR_BASE ==
          0xFFFFFFDC00000000ULL);
    CHECK(g_info.kernelStruct.ipc_space.table_uses_smr);
    CHECK(g_info.kernelStruct.proc_ro.t_flags_ro == 0x78);
}

static void check_packed_ptr_base_before_16_3(void)
{
    // Below Darwin 22.3.0 the packed pointer base keeps its initial value.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.darwin_major = 22;
    ctx.darwin_minor = 2;
    sword_offsets_set_defaults(&g_info, &ctx);
    CHECK(g_info.kernelConstant.VM_PAGE_PACKED_PTR_BASE ==
          0xFFFFFFE000000000ULL);
}

static void check_arm64_non_arm64e(void)
{
    // Darwin 24.0.0, non-arm64e (plain arm64), SPTM: the iOS 17+ SPTM pmap
    // layout applies regardless of arm64e; the non-arm64e task offsets and
    // the 17.4+ SPTM PVH flags apply.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 0;
    ctx.has_sptm = 1;
    ctx.darwin_major = 24;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.pmap.sw_asid == 0);
    CHECK(g_info.kernelStruct.pmap.wx_allowed == 0); // SPTM branch leaves it
    CHECK(g_info.kernelStruct.pmap.txm_address_space == 0xA8); // 18+
    CHECK(g_info.kernelStruct.pmap.asid == 0x88);
    CHECK(g_info.kernelStruct.pmap.type == 0x94);
    CHECK(g_info.kernelStruct.task.task_can_transfer_memory_ownership == 0x548);
    CHECK(g_info.kernelConstant.PVH_HIGH_FLAGS == 0x7440000000000000ULL);
}

static void check_a11_pmap_adjust(void)
{
    // Darwin 22.0.0, A11 (MONSOON_MISTRAL): pmapA11Adjust = 2 on the
    // non-arm64e pmap.type.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 0;
    ctx.is_a11 = 1;
    ctx.darwin_major = 22;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.pmap.type == 0x94 + 2);
}

static void check_a13_a14_ios27_adjust(void)
{
    // Darwin 27.0.0, A13/A14 SPTM: asid/txm_address_space shift by -8.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.is_a13_a14 = 1;
    ctx.has_sptm = 1;
    ctx.darwin_major = 27;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.pmap.asid == 0x6c - 8);
    CHECK(g_info.kernelStruct.pmap.txm_address_space == 0x88 - 8);
}

static void check_kernel_el2_adjust(void)
{
    // kernel_el == 2 adds 8 to the arm64e non-SPTM pmap fields.
    memset(&g_info, 0, sizeof(g_info));
    sword_offset_defaults_ctx_t ctx = {0};
    ctx.is_arm64e = 1;
    ctx.kernel_el = 2;
    ctx.darwin_major = 21;
    sword_offsets_set_defaults(&g_info, &ctx);

    CHECK(g_info.kernelStruct.pmap.sw_asid == 0xBE + 8);
    CHECK(g_info.kernelStruct.pmap.wx_allowed == 0xC2 + 8);
    CHECK(g_info.kernelStruct.pmap.type == 0xC8 + 8);
}

int main(void)
{
    // Structural smoke tests across the version matrix.
    run_case("21.0.0 arm64e", 21, 0, 0, 1, 0, 0, 0, 0, 1, 0);
    run_case("22.6.0 arm64e", 22, 6, 0, 1, 0, 0, 0, 0, 1, 0);
    run_case("23.4.0 arm64e", 23, 4, 0, 1, 0, 0, 0, 1, 1, 0);
    run_case("24.4.0 arm64e", 24, 4, 0, 1, 1, 0, 0, 1, 1, 0);
    run_case("25.0.0 arm64e", 25, 0, 0, 1, 1, 0, 0, 1, 1, 0);
    run_case("27.0.0 arm64e", 27, 0, 0, 1, 1, 0, 1, 1, 1, 0);
    run_case("24.0.0 arm64", 24, 0, 0, 0, 0, 0, 0, 1, 1, 0);

    check_arm64e_sptm_18();
    check_arm64e_sptm_18_4();
    check_arm64e_sptm_26();
    check_arm64e_nonsptm_26();
    check_arm64e_sptm_26_4_27();
    check_arm64e_sptm_26_5();
    check_ios15_arm64e();
    check_ios15_arm64e_15_0();
    check_ios16_arm64e_16_4_beta();
    check_ios16_arm64e_16_3();
    check_packed_ptr_base_before_16_3();
    check_arm64_non_arm64e();
    check_a11_pmap_adjust();
    check_a13_a14_ios27_adjust();
    check_kernel_el2_adjust();

    printf("test_sword_defaults: %d checks passed\n", g_checks);
    return 0;
}
