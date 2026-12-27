# Sandbox escape: what was actually broken, and how it is fixed now

## Short answer

`KRW verification succeeded` only proves the kernel read/write primitive works.
The escape itself lives in the app layer (`Support/SwordSupport.c`), the same
place Dopamine keeps it in `-[DOJailbreaker elevatePrivileges]`. It was never
implemented in `DarkSword.m` or `ClearSword.m`, and editing those files could
not have fixed anything: diffed against upstream Dopamine they only add a
device gate, an abort boundary and three read-only exports.

Three independent defects made the escape path always stop before writing:

### 1. The credential was never found

`find_self_ucred()` located the socket's credential by first searching for
`so_last_pid`, and it searched in the wrong place:

```c
int pid_hint = (int)usecount_off - 0x20;   // 0x22c - 0x20 = 0x20c
...
for (int off = 0x1e8; off <= 0x260; off += 4)   // fallback
```

On iOS 16 the value it was looking for sits immediately after `so_cred` at
`0x1e0`, and both searches skipped it (`0x20c` is not a pid field, and the
fallback starts one slot too late). So `pid_offset` stayed `-1`, the function
returned early with *"Could not locate so_last_pid … No write was attempted"*,
and the caller reported `-3`. Every run died here, on every device, on every
version. Nothing was ever written, so nothing could ever escape.

Now the offset is **discovered**, not guessed. `Support/SwordOffsets.c` seeds a
version/chip table and then validates every field against the live kernel by its
observable properties, in `Support/SwordOffsets.h`:

| Field | How it is confirmed |
|---|---|
| `socket.usecount` | holds the `0x00001001_00001001` pattern `krw_sockets_leak_forever()` leaves behind |
| `socket.cred` | points at an object whose uid/ruid/svuid/gid/rgid/svgid equal this process and whose `+0x78` is a kernel pointer |
| `socket.last_pid` | a `u32` in the socket equal to `getpid()` |
| `inpcb.socket` | points back at the KRW socket |
| `inpcb.list_next/prev` | doubly-linked: `next->prev == &node` |
| `inpcb.icmp6filt` | the control inpcb's filter pointer minus the rw inpcb, in `[0x100, 0x200]` |
| `inpcb.pcbinfo` → `inpcbinfo.ipi_zone` → `kt_zv_zv_name` | three-level chain whose final pointer must address printable text (a zone name such as `IN PCB`) |
| `socket.background_thread`, `thread_t_ro`, `thread_ro_proc`, `proc.pid` | the whole `socket → thread → thread_ro → proc` walk is accepted only if `proc + pid_offset == getpid()` |
| `proc.proc_ro`, `proc_ro.ucred` | accepted only if the credential found there equals the socket's own `so_cred` |
| `proc.svuid`, `proc.svgid` | read back and compared with `getuid()`/`getgid()` before anything is written |

Candidates are always tried table-value-first, so a supported release takes the
cheap path and an unsupported one still converges. The resolved set is cached in
the app's Darwin temp dir keyed by `machine + Darwin version + arm64/arm64e`, and
`sword_support_init()` loads that cache **before** the exploit runs. That is what
makes the second attempt on a new chip work off values the first attempt
measured, instead of values hard-coded for one handset.

### 2. The label write was not transport-safe

This is the panic the project issue recorded:

```text
zone bound checks: buffer ...39d0 of length 32 overflows
object ...39c0 of size 32 in zone ... [MAC Labels]
```

DarkSword's transport always issues a 32-byte kernel access —
`early_kreadbuf()`/`early_kwritebuf()` only realign when a *page* boundary would
be crossed, never when a *zone element* boundary would be. So an 8-byte access at
`label + 0x10` became a 32-byte read-modify-write starting at `label + 0x10`: the
upper half fell into the neighbouring MAC Labels element, and on a write it would
have corrupted another object.

Every post-KRW access now goes through `sword_kread_bounded()` /
`sword_kwrite_bounded()`, which clamp each 32-byte unit to the object that owns
it: `mac_label` (0x20), `ucred` (0x80), `proc_ro` (0x80), `proc` (0x1000),
`socket` (0x300). Writing slot 1 therefore read-modify-writes exactly
`[label, label+0x20)` — one whole zone element, which is what Dopamine's
8-byte `kwrite64` also stays inside. No interior 32-byte access remains anywhere
in the file.

### 3. The gate itself was wrong

```c
caps->can_attempt_post_exploitation =
    (g_target_is_arm64e == 0) || (g_target_is_arm64e == 1 && g_ppl_bypass_ready);
```

`g_ppl_bypass_ready` was only ever set by
`sword_support_set_ppl_bypass_ready()`, which no code called. On arm64e the
write path was therefore permanently off, and on arm64 the gate was irrelevant
because of defect 1.

The premise was also incorrect. PPL (and SPTM) guard page tables, code-signing
structures and their own zone metadata; `ucred`, `proc`, `proc_ro` and the MAC
label zones are ordinary kernel zone memory. That is precisely why Dopamine
writes them with plain `kwrite32`/`kwrite64` in `elevatePrivileges`, *before* it
loads any PPL bypass. Dopamine needs a PPL bypass for the stages after
elevation — patching executable memory, converting task ports, platformizing —
not for getting uid 0 and dropping the sandbox.

The gate is now: architecture known, a KRW backend installed, and every write
verified by readback. A wrong offset costs a skipped field, never corruption,
because a field is only written when it currently holds the value it should
(`write_zero_confirmed()`).

## What the escape does now

`SWORD_POST_ACTION_UNSANDBOX` mirrors Dopamine's `elevatePrivileges` step for
step, self-only:

1. `ucred.cr_uid`, `cr_ruid`, `cr_svuid`, `cr_groups[0]`, `cr_rgid`, `cr_svgid` → 0.
2. `proc.svuid`, `proc.svgid` → 0, after confirming they currently hold the real
   uid/gid.
3. Readback: `getuid() == 0 && getgid() == 0`, otherwise restore everything.
4. `mac_label_set(label, 1, -1)` → the sandbox slot, bounded write.
5. Probe `/var`, then `setenv HOME`, `CFFIXED_USER_HOME`, `TMPDIR`.
6. `CS_PLATFORM_BINARY` in `proc_ro.csflags`, with the field located by matching
   the value `csops(CS_OPS_STATUS)` reports, and reverted if `csops` does not
   confirm it.

`SWORD_POST_ACTION_RESTORE` puts back the saved ucred fields, the proc ids and
the original label slot. `SWORD_POST_ACTION_VERIFY` reports uid/gid, a `/var`
listing, a real `/var/tmp` create-and-write, and the label readback, and returns
`SWORD_VERIFY_*` bits. The runner in `App/ViewController.m` now executes
inspect → elevate → verify → out-of-container filesystem probe in one press, and
labels the result `UNSANDBOXED` only when the root ids and the `/var` write both
hold.

## Two differences from Dopamine that still matter

- **iOS 15.** Dopamine falls back to an IOSurface primitive there. This project
  still requires Darwin ≥ 22, and `sword_device_supported()` says so instead of
  panicking.
- **A18 and newer.** Neither upstream snapshot implements DarkSword's `pe_v2` or
  ClearSword's A18 path (`pe_v2()` in `DarkSword.m` is an empty stub), so
  `iPhone17,*` and `iPad16,*` are rejected before anything runs.

## Safety boundary

Everything above operates on the calling process's own credential and files. It
does not patch another process, touch launchd, install hooks, modify system
files, or persist anything. No arbitrary-pid entry point exists.
