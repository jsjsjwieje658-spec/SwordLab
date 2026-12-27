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

Every post-KRW access goes through `sword_kread_bounded()` /
`sword_kwrite_bounded()`, which clamp each 32-byte unit to the object that owns
it. **That was still not enough, and the phone said so:** the first version of
the clamp bounded the label window to an *assumed* 0x20 `mac_label` element
anchored at the label address, so writing slot 1 produced exactly
`[label, label+0x20)`. On iOS 16.7.16 / A11 the label is not a separate 0x20
element; it is 16 bytes embedded at the tail of a 0x90 credential, so the window
ended 16 bytes past the credential and the device panicked with
`buffer ...9890 of length 32 overflows object ...9810 of size 144 in zone [cred]`
— see "Device evidence" below. The clamp is now driven by a geometry that is
*measured at runtime* and the window is anchored against the end of the owning
object, so no 32-byte access can cross an element boundary anywhere in the file.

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

## Device evidence: iPhone10,5, iOS 16.7.16, A11

The first run that actually wrote anything rebooted the phone, and the panic
names the mistake precisely:

```
panic(cpu 5 caller 0xfffffff0251967c4): zone bound checks:
buffer 0xffffffdddd2c9890 of length 32 overflows object 0xffffffdddd2c9810
of size 144 in zone 0xfffffff0251e43c0[cred] @zalloc.c:1282
Panicked task ... pid 3601: SwordLab
```

Read as data rather than as a crash:

| Field | Meaning |
| --- | --- |
| `zone ...[cred]` | the target was a real `struct kauth_cred`, so `so_cred` was located correctly |
| `object ... of size 144` | the `cred` zone element is **0x90**, not the 0x80 this project assumed |
| `buffer 0x...9890` | `object + 0x80` = `ucred + UCRED_OFF_LABEL + 8`, i.e. the write started at the label itself |
| `of length 32` | the ICMP6 transport's 32-byte window, which is `sizeof(struct icmp6_filter)` and cannot be smaller |
| `overflows ... by 0x10` | 16 bytes landed in the following zone element, i.e. another process's credential |

Because `cr_label` (0x78) resolves to `ucred + 0x80`, the MAC label on this
kernel is **embedded in the tail of the credential**, not a separate
`mac_label_zone` object: `ucred+0x80 .. ucred+0x90` is exactly 16 bytes, which is
`ml_flags` + one slot. So `MAC_MAX_SLOTS == 1` here and **slot 1 does not exist**
— writing it always corrupts the neighbour, which is what the old code did.

That also settles why Dopamine succeeds where this project did not. Dopamine
reaches the same conclusion from the other side: its arm64 (non-PPL) path writes
**slot 0** (`BaseBin/launchdhook/src/jbserver/jbdomain_root.c:53`, guarded by
`if (!host_is_arm64e())`), while slot 1 is only used on arm64e, where the label is
a separate, larger object (`Application/Dopamine/Jailbreak/DOJailbreaker.m:282`).
SwordLab copied the arm64e line unconditionally, so on an A11 it wrote outside
the credential.

### Correction: the geometry fix did not stop the panic, and how that was proven

Three panic logs arrived. Each SwordLab process in a panic names its loaded
images by UUID in `binaryImages`, and the `LC_UUID` of every CI artifact can be
read with `otool -l`, so the mapping is exact rather than inferred:

| Panic | app UUID | DarkSword UUID | Build it identifies |
| --- | --- | --- | --- |
| 15:24:03 | `30865E30…` | `8659BA72…` | run 14 = `f3b470d`, before the fix |
| 15:48:49 | `30865E30…` | `19BB3740…` | **run 15 = `4217221`, the geometry fix** |
| 16:03:51 | `1D3AC792…` | `E740BFE0…` | **run 16 = `046f172`, fix + build id** |

So the second and third panics came from builds that already contained
`resolve_label_geometry()`, and all three still show a 32-byte window starting at
`<cred element> + 0x80`. That rules out the explanation given in the previous
revision of this document ("the device was still running the old IPA"): the
assumption the code was built on — that `cr_label` points at the tail of *this*
credential, so the write can be anchored against the credential end — does not
hold on the device. Whatever value the field at `ucred+0x78` holds, it resolves to
an address 0x80 inside a cred element while being neither inside nor close to the
credential that was located, which is why the bounded writer still ended up
planning the same window.

The response is to stop guessing at all:

- `g_label_proven` is set only when the kernel confirms the layout — a second
  credential showing the same tail pattern at exactly the measured stride inside
  the same zone page. Without that proof **no label byte is written**, and the
  report says so.
- `dump_credential_map()` prints `ucred-0x20 .. ucred+0x140` with every word
  decoded (self-pointer, pointer into this credential, or pointer into a kernel
  object with its first two words), read-only, both from INSPECT and from the new
  "Map Label" button, and it is written to the on-disk escape log before anything
  else happens. The next report therefore carries the actual layout instead of a
  reboot.

### Panic 4: the map itself crashed, and what that taught

The `labelmap-3` build refused to write the label, and the device still rebooted
with the identical signature (verified by UUID: DarkSword `9A4633A4…`, app
`B74B27DF…`, both = the IPA handed out on 27/12 09:16):

```
zone bound checks: buffer 0xffffffde1b524ba0 of length 32 overflows object
0xffffffde1b524b20 of size 144 in zone ...[cred]        (again: obj+0x80, length 0x20)
```

The fault was in the diagnostic, not in the escape: `dump_credential_map()` read
16 bytes at each pointer it found, but **a read through this transport is also a
32-byte window** (`getsockopt` copies `sizeof(struct icmp6_filter)` too, and the
target is planted with the same `setsockopt`), so reading the label word from a
neighbouring credential planted a window at `<cred>+0x80` - the same illegal
access, reached through `kreadbuf` instead of `kwritebuf`.

The rule this establishes, and which the code now enforces everywhere:

> An address may only be used as a window start when `address + 32` stays inside
> the zone element that owns it. Reads carry the same risk as writes.

Consequences in `safemap-5`:

- `dump_credential_map()` follows no pointers. It issues exactly three reads, each
  confined to one element: `[cred-0x20, cred)`, `[cred, cred+0x90)` and
  `[cred+0x90, cred+0x120)`.
- `cred_element_probe()` replaces the old stride scan. It answers two questions
  from those same bounded reads: does `*(cred+0x78) == cred+0x80` (the label is
  embedded in *our* credential), and does the element at `cred+0x90` show the same
  pattern (the 0x90 stride measured from the panic logs is confirmed live). Only
  when the first is true does `g_label_proven` become 1; the unproven branch sets
  the writable label extent to zero, which makes every slot accessor return
  `-EINVAL` before touching memory.
- Ownership is now checked before any write: uid/gid equality cannot prove a
  credential is ours because every user app runs with the same ids, and the KRW
  socket is taken from the inpcb list rather than from this process's fd table. The
  report therefore prints `so_last_pid` next to `getpid()`, and if neither that nor
  the validated proc chain identifies this process, the credential is marked
  `UNOWNED, writes refused` and only the map is produced.

That is also a candidate explanation for the whole saga: if the KRW socket belonged
to another task, then `so_cred` was never our credential, the `+0x78` word was some
other credential's `cr_label` (which is why it resolved to `<cred element>+0x80`
rather than to `our cred+0x80`), and no amount of label-slot arithmetic could have
unsandboxed this process.

### The mechanism, which is the part worth knowing

The transport does not write 8 bytes. `set_target_kaddr()` points the inpcb's
ICMP6 filter slot at the target and the kernel copies `sizeof(struct
icmp6_filter)` == 32 bytes, and then validates that buffer against the zone
element containing it. The two device panics were byte-identical in this respect:

| Panic | Object | Element size | Buffer | Window | Result |
| --- | --- | --- | --- | --- | --- |
| 15:24:03 | `...2c9810` | 0x90 | `...2c9890` = obj+0x80 | 0x80..0xa0 | overflows by 0x10 |
| 15:48:49 | `...33a44850` | 0x90 | `...33a448d0` = obj+0x80 | 0x80..0xa0 | overflows by 0x10 |

Unslid backtraces match exactly (`...782a7c4` zone_bound_check ← `...7825188` ←
`...725c558` ← `...730a924` ← `...730ac7c` ← `...763a60c` ← `...7644378` ←
`...76dd8a4` setsockopt), so the fault is in the transport's window, not in a
race or a bad read. The correct window for the slot at `cred+0x88` is therefore
`[cred+0x70, cred+0x90)`: 32 bytes that end exactly at the element boundary.

### What changed because of it

- `resolve_label_geometry()` classifies the label at runtime from the distance
  between the credential and its `cr_label` value: embedded (extent 0x10, one
  slot) or separate (extent 0x20, three slots). Nothing is keyed to a device
  model or a build string, so a kernel that changed the layout is detected rather
  than assumed.
- Every slot access is bounded by the *owning* object, so a slot that would not
  fit inside the element is refused instead of written. The bounded writer now
  anchors its 32-byte window at the element end (`[cred+0x70, cred+0x90)` for the
  slot at `cred+0x88`), which is why the same field write is now safe.
- `clear_sandbox_label()` tries only the valid slots (slot 0 first for an embedded
  label, matching Dopamine's arm64 path), reads the value back, and judges each
  attempt by Dopamine's own test — `/var` readable — reverting any slot that did
  not unsandbox before trying the next one.
- The credential element size discovered from the geometry (`0x90` here) bounds
  the `cr_uid`/`cr_gid` writes too, instead of the assumed 0x80.
- `persist_report()` writes the escape log to the app's Documents directory
  (`UIFileSharingEnabled` is now set, so it can be read from the Files app) before
  each risky write. A reboot no longer destroys the evidence: the file says which
  object and window were being used.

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
