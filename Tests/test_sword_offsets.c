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

#define KS            0xfffffff000000000ULL
#define BLOB_SIZE     0x20000u

#define A_TEXT        (KS + 0x1000ULL)
#define A_SOCK        (KS + 0x10000ULL)
#define A_RWPCB       (KS + 0x12000ULL)
#define A_CTRLPCB     (KS + 0x13000ULL)
#define A_PCBINFO     (KS + 0x14000ULL)
#define A_ZONE        (KS + 0x15000ULL)
#define A_ZNAME       (KS + 0x15f00ULL)
#define A_PROTOSW     (KS + 0x16000ULL)
#define A_THREAD      (KS + 0x18000ULL)
#define A_UCRED       (KS + 0x1a000ULL)
#define A_LABEL       (KS + 0x1b000ULL)

#define T_PID         1234u
#define T_UID         501u
#define T_GID         502u

// Which geometry the fake kernel uses: either the values the table predicts for
// Darwin 22.6.0, or a layout shifted away from every one of them.
typedef struct {
    uint64_t usecount;
    uint64_t cred;
    uint64_t proto;
    uint64_t protosw_input;
    uint64_t background_thread;
    uint64_t thread_ro;
    uint64_t thread_ro_proc;
    uint64_t proc_pid;
    uint64_t proc_svuid;
    uint64_t proc_svgid;
    uint64_t list_next;
    uint64_t list_prev;
    uint64_t inpcb_socket;
    uint64_t icmp6filt_delta;
    uint64_t ipi_zone;
    uint64_t kt_name;
    uint64_t pid_off;   // 0 = the socket carries no pid field at all
} layout_t;

// Everything at the position the Darwin 22.6.0 table predicts. so_pid is left
// absent because the table's hint for it (so_cred + 4) falls inside the 8-byte
// credential pointer, which is exactly the kind of guess the prober must confirm
// by value rather than trust.
static const layout_t LAYOUT_TABLE = {
    0x22c, 0x1e0, 0x18, 0x28, 0x288, 0x350, 0x10, 0x68, 0x3c, 0x40,
    0x20, 0x28, 0x40, 0x150, 0x68, 0x10, 0x0,
};

// Every field moved, including a so_pid at an offset the table never suggests.
static const layout_t LAYOUT_SHIFTED = {
    0x230, 0x1d0, 0x20, 0x30, 0x290, 0x318, 0x10, 0x60, 0x38, 0x3c,
    0x18, 0x20, 0x48, 0x160, 0x70, 0x18, 0x2a0,
};

static uint8_t *g_blob;

static void put64(uint64_t addr, uint64_t value)
{
    memcpy(g_blob + (addr - KS), &value, sizeof(value));
}

static void put32(uint64_t addr, uint32_t value)
{
    memcpy(g_blob + (addr - KS), &value, sizeof(value));
}

static void build_kernel(const layout_t *l)
{
    memset(g_blob, 0, BLOB_SIZE);

    // struct ucred. The field positions below are the ones XNU has kept stable
    // since iOS 15 and that SwordSupport.c relies on.
    put32(A_UCRED + 0x10, 1);          // cr_ref
    put32(A_UCRED + 0x18, T_UID);
    put32(A_UCRED + 0x1c, T_UID);
    put32(A_UCRED + 0x20, T_UID);
    put32(A_UCRED + 0x28, T_GID);      // cr_groups[0]
    put32(A_UCRED + 0x68, T_GID);
    put32(A_UCRED + 0x6c, T_GID);
    put64(A_UCRED + 0x78, A_LABEL);

    // struct mac_label: slot 0 at +0x08, sandbox slot 1 at +0x10.
    put64(A_LABEL + 0x08, 0x1000);
    put64(A_LABEL + 0x10, 0x2000);

    // struct socket
    put64(A_SOCK + l->proto, A_PROTOSW);
    put64(A_SOCK + l->usecount, 0x0000100100001001ULL);
    put64(A_SOCK + l->cred, A_UCRED);
    if (l->pid_off) {
        put32(A_SOCK + l->pid_off, T_PID);
    }
    put64(A_SOCK + l->background_thread, A_THREAD);

    // struct protosw (pr_domain-like pointer in the head, so the span gate is
    // allowed to claim more than 0x20 bytes for it)
    put64(A_PROTOSW + 0x00, A_TEXT + 0x80);
    put64(A_PROTOSW + l->protosw_input, A_TEXT + 0x100);

    // struct inpcb pair
    put64(A_RWPCB + l->list_next, A_CTRLPCB);
    put64(A_RWPCB + l->inpcb_socket, A_SOCK);
    put64(A_RWPCB + 0x38, A_PCBINFO);
    put64(A_CTRLPCB + l->list_prev, A_RWPCB + l->list_next);
    put64(A_CTRLPCB + 0x108, A_RWPCB + l->icmp6filt_delta);

    // struct inpcbinfo -> kalloc_type_view -> zone name string
    put64(A_PCBINFO + l->ipi_zone, A_ZONE);
    put64(A_ZONE + l->kt_name, A_ZNAME);
    memcpy(g_blob + (A_ZNAME - KS), "IN PCB", 7);

    // thread -> thread_ro -> proc -> proc_ro -> ucred
    uint64_t thread_ro_obj = A_THREAD + 0x800;
    uint64_t proc = A_THREAD + 0x1000;
    // struct thread starts with th_* queue links and struct proc with p_list. The
    // prober refuses to place a window at thread+0x350 (which is what panicked the
    // device five times) until that mutual link is present, so the model has to
    // carry it.
    uint64_t thread_link = A_THREAD + 0x1c00;
    uint64_t proc_link = proc + 0x600;
    put64(A_THREAD + 0x00, thread_link);
    put64(A_THREAD + 0x08, thread_link);
    put64(thread_link + 0x00, A_THREAD);
    put64(thread_link + 0x08, A_THREAD);
    put64(proc + 0x00, proc_link);
    put64(proc + 0x08, proc_link);
    put64(proc_link + 0x00, proc);
    put64(proc_link + 0x08, proc);
    uint64_t proc_ro_obj = A_THREAD + 0x1400;
    put64(A_THREAD + l->thread_ro, thread_ro_obj);
    put64(thread_ro_obj + l->thread_ro_proc, proc);
    put32(proc + l->proc_pid, T_PID);
    put32(proc + l->proc_svuid, T_UID);
    put32(proc + l->proc_svgid, T_GID);
    put64(proc + 0x18, proc_ro_obj);
    put64(proc_ro_obj + 0x20, A_UCRED);
}

// Tracks how far past the credential element the prober ever reaches: a window
// starting inside the credential must never run past its 0x90 byte end.
static uint64_t g_cred_window_end;

static int fake_read(uint64_t address, void *buffer, size_t size, void *context)
{
    (void)context;
    if (address < KS || address - KS + size > BLOB_SIZE) {
        memset(buffer, 0, size);
        return -1;
    }
    if (address >= A_UCRED && address < A_UCRED + 0x90 &&
        address + size > g_cred_window_end) {
        g_cred_window_end = address + size;
    }
    memcpy(buffer, g_blob + (address - KS), size);
    return 0;
}

static void make_env(sword_offset_env_t *env)
{
    memset(env, 0, sizeof(*env));
    env->darwin_major = 22;
    env->darwin_minor = 6;
    env->darwin_patch = 0;
    env->is_arm64e = 0;
    snprintf(env->machine, sizeof(env->machine), "iPhone10,5");
    env->kernel_base = KS;
    env->rw_socket = A_SOCK;
    env->rw_socket_pcb = A_RWPCB;
    env->pid = T_PID;
    env->uid = T_UID;
    env->gid = T_GID;
}

static void test_table_selection(void)
{
    sword_offset_env_t env;
    memset(&env, 0, sizeof(env));
    env.darwin_major = 22;
    env.darwin_minor = 6;
    env.darwin_patch = 0;

    sword_offset_set_t s;
    char why[128];
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    CHECK(s.socket_usecount == 0x22c);
    CHECK(s.socket_cred == 0x1e0);
    CHECK(s.socket_last_pid == 0x1e4);
    CHECK(s.inpcb_icmp6filt == 0x150);
    CHECK(s.socket_proto == 0x18);
    CHECK(s.socket_background_thread == 0x288);
    CHECK(s.proc_svuid == 0x3c);
    CHECK(s.proc_flag == 0x454);

    env.darwin_major = 23;
    env.darwin_minor = 4;
    env.darwin_patch = 0;
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    CHECK(s.socket_usecount == 0x254);
    CHECK(s.socket_cred == 0x208);
    CHECK(s.inpcb_icmp6filt == 0x148);
    CHECK(s.socket_proto == 0x20);

    env.darwin_major = 24;
    env.darwin_minor = 4;
    env.darwin_patch = 0;
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    CHECK(s.proc_svuid == 0x38);
    CHECK(s.proc_svgid == 0x3c);
    CHECK(s.proc_ro_ucred == 0x28);
    CHECK(s.proc_ro_csflags == 0x24);
    CHECK(s.socket_usecount == 0x254);

    env.darwin_major = 25;
    env.darwin_minor = 1;
    env.darwin_patch = 0;
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    CHECK(s.socket_usecount == 0x23c);

    env.darwin_major = 21;
    env.darwin_minor = 6;
    env.darwin_patch = 0;
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == -1);
}

static void test_probe_without_reader_keeps_table(void)
{
    sword_offset_env_t env;
    sword_offset_set_t s;
    sword_offset_runtime_t rt;
    unsigned confirmed = 12345, corrected = 12345;
    char report[512];
    memset(&rt, 0, sizeof(rt));

    make_env(&env);
    char why[128];
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    CHECK(sword_offsets_probe(&env, NULL, NULL, &s, &rt, &confirmed, &corrected,
                              report, sizeof(report)) == 0);
    CHECK(confirmed == 0 && corrected == 0);
    CHECK(!rt.proc_found);
    CHECK(s.socket_usecount == 0x22c);
}

static void run_probe_case(const layout_t *layout, int expect_corrections)
{
    sword_offset_env_t env;
    sword_offset_set_t s;
    sword_offset_runtime_t rt;
    unsigned confirmed = 0, corrected = 0;
    char report[2048];
    char why[128];
    memset(&rt, 0, sizeof(rt));

    build_kernel(layout);
    make_env(&env);
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    CHECK(sword_offsets_probe(&env, fake_read, NULL, &s, &rt, &confirmed,
                              &corrected, report, sizeof(report)) == 0);

    CHECK(s.socket_usecount == layout->usecount);
    CHECK(s.socket_cred == layout->cred);
    if (layout->pid_off) {
        CHECK(s.socket_last_pid == layout->pid_off);
    } else {
        CHECK(s.socket_last_pid == 0x1e4);
    }
    CHECK(s.socket_proto == layout->proto);
    CHECK(s.protosw_input == layout->protosw_input);
    CHECK(s.inpcb_socket == layout->inpcb_socket);
    CHECK(s.inpcb_list_next == layout->list_next);
    CHECK(s.inpcb_list_prev == layout->list_prev);
    CHECK(s.inpcb_icmp6filt == layout->icmp6filt_delta);
    CHECK(s.inpcb_pcbinfo == 0x38);
    CHECK(s.inpcbinfo_ipi_zone == layout->ipi_zone);
    CHECK(s.kalloc_type_view_kt_zv_zv_name == layout->kt_name);
    CHECK(s.socket_background_thread == layout->background_thread);
    CHECK(s.thread_ro == layout->thread_ro);
    CHECK(s.thread_ro_proc == layout->thread_ro_proc);
    CHECK(s.proc_pid == layout->proc_pid);
    CHECK(s.proc_svuid == layout->proc_svuid);
    CHECK(s.proc_svgid == layout->proc_svgid);
    CHECK(s.proc_ro == 0x18);
    CHECK(s.proc_ro_ucred == 0x20);

    CHECK(rt.proc_found == 1);
    CHECK(rt.ucred == A_UCRED);
    CHECK(rt.proc == A_THREAD + 0x1000);
    CHECK(rt.proc_ro == A_THREAD + 0x1400);

    if (expect_corrections) {
        CHECK(corrected > 8);
    } else {
        CHECK(corrected == 0);
        CHECK(confirmed >= 12);
    }
    CHECK(strlen(report) > 0);
}

static void test_probe_finds_shifted_layout(void)
{
    run_probe_case(&LAYOUT_SHIFTED, 1);
}

static void test_probe_confirms_known_layout(void)
{
    run_probe_case(&LAYOUT_TABLE, 0);
}

static void test_unreadable_memory_fails_closed(void)
{
    sword_offset_env_t env;
    sword_offset_set_t s;
    sword_offset_runtime_t rt;
    unsigned confirmed = 0, corrected = 0;
    char report[1024];
    char why[128];
    memset(&rt, 0, sizeof(rt));

    memset(g_blob, 0, BLOB_SIZE);
    make_env(&env);
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    CHECK(sword_offsets_probe(&env, fake_read, NULL, &s, &rt, &confirmed,
                              &corrected, report, sizeof(report)) == 0);
    CHECK(corrected == 0);
    CHECK(!rt.proc_found);
}

// Regression test for five device panics. Every one of them was
//
//   zone bound checks: buffer <cred>+0x80 of length 32 overflows object <cred>
//   of size 144 in zone ...[cred]
//
// reached from this prober: a candidate socket field held a credential instead of
// a thread_t, and the prober placed its 32-byte window at cred+0x350 chasing
// thread_t_ro. The span gate must make that impossible even when the chain is
// poisoned, so this case feeds the prober a credential where the thread pointer
// belongs and asserts nothing was ever read past the end of the credential element.
static void test_cred_element_never_overrun(void)
{
    sword_offset_env_t env;
    sword_offset_set_t s;
    sword_offset_runtime_t rt;
    unsigned confirmed = 0, corrected = 0;
    char report[2048];
    char why[128];

    build_kernel(&LAYOUT_TABLE);
    // Poison every background_thread candidate with our own credential.
    for (uint64_t off = 0x280; off <= 0x2a0; off += 8) {
        put64(A_SOCK + off, A_UCRED);
    }
    memset(&rt, 0, sizeof(rt));
    make_env(&env);
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    g_cred_window_end = 0;
    CHECK(sword_offsets_probe(&env, fake_read, NULL, &s, &rt, &confirmed,
                              &corrected, report, sizeof(report)) == 0);
    CHECK(g_cred_window_end != 0);
    CHECK(g_cred_window_end <= A_UCRED + 0x90);
    // The bogus chain has to be rejected rather than accepted, and the socket
    // fields must still be resolved from the bounded reads.
    CHECK(!rt.proc_found);
    CHECK(s.socket_cred == LAYOUT_TABLE.cred);
    CHECK(s.thread_ro == 0x350 || s.thread_ro == 0);
    CHECK(strstr(report, "refused") != NULL);
}

static void test_cache_round_trip(void)
{
    sword_offset_env_t env;
    sword_offset_set_t s, back;
    int hit = 1;
    char why[128] = {0};
    make_env(&env);
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);

#if defined(__APPLE__)
    // On the CI macOS runner the Darwin temp directory exists, so the cache is
    // a real round trip: what the prober resolved must come back unchanged.
    CHECK(sword_offsets_cache_store(&env, &s) == 0);
    memset(&back, 0, sizeof(back));
    hit = 0;
    CHECK(sword_offsets_cache_load(&env, &back, &hit, why, sizeof(why)) == 0);
    CHECK(hit == 1);
    CHECK(back.socket_usecount == s.socket_usecount);
    CHECK(back.socket_cred == s.socket_cred);
    CHECK(back.socket_last_pid == s.socket_last_pid);
    CHECK(back.socket_background_thread == s.socket_background_thread);
    CHECK(back.inpcb_icmp6filt == s.inpcb_icmp6filt);
    CHECK(back.proc_ro_ucred == s.proc_ro_ucred);
    CHECK(back.proc_svuid == s.proc_svuid);
    CHECK(back.kalloc_type_view_kt_zv_zv_name ==
          s.kalloc_type_view_kt_zv_zv_name);
    // static_base is deliberately not cached; the caller restores it.
    CHECK(back.static_base == 0);
#else
    // Off target there is no Darwin temp directory, so both calls must report
    // "unavailable" rather than pretend a cache was read.
    CHECK(sword_offsets_cache_store(&env, &s) == -1);
    memset(&back, 0, sizeof(back));
    CHECK(sword_offsets_cache_load(&env, &back, &hit, why, sizeof(why)) == -1);
    CHECK(hit == 0);
#endif
}

static void test_describe_reports_fields(void)
{
    sword_offset_set_t s;
    sword_offset_env_t env;
    char why[128];
    char text[512];
    memset(&env, 0, sizeof(env));
    env.darwin_major = 22;
    env.darwin_patch = 0;
    env.darwin_minor = 6;
    CHECK(sword_offsets_select(&env, &s, why, sizeof(why)) == 0);
    memset(text, 0, sizeof(text));
    sword_offsets_describe(&s, text, sizeof(text));
    CHECK(strstr(text, "usecount=0x22c") != NULL);
    CHECK(strstr(text, "cred=0x1e0") != NULL);
    CHECK(strstr(text, "staticBase=0xfffffff007004000") != NULL);
}

int main(void)
{
    g_blob = calloc(1, BLOB_SIZE);
    CHECK(g_blob != NULL);

    test_table_selection();
    test_probe_without_reader_keeps_table();
    test_probe_finds_shifted_layout();
    test_probe_confirms_known_layout();
    test_unreadable_memory_fails_closed();
    test_cred_element_never_overrun();
    test_cache_round_trip();
    test_describe_reports_fields();

    free(g_blob);
    printf("%s host tests: %d checks passed\n", "SwordOffsets", g_checks);
    return 0;
}
