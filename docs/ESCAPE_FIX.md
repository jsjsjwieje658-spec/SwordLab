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

### Where the panics actually came from: the offset prober

Every one of the five logs carries the same fault and the same 15 kernel frames:

```
zone bound checks: buffer <object>+0x80 of length 32 overflows object <object>
                   of size 144 in zone ...[cred]        @zalloc.c:1282
```

Each build was identified by `LC_UUID` (app `30865E30`/`1D3AC792`/`B74B27DF`,
DarkSword `8659BA72`/`19BB3740`/`E740BFE0`/`9A4633A4`/`64719491`), and the
DarkSword module offsets were resolved against that same artifact - `nm -n` for the
function table - which `tools/panic-build-id.py` now does in one step: All five symbolize to one path:

```
sword_post_run_protected
  -> sword_post_inspect_self
    -> locate_self_credential
      -> resolve_offsets
        -> sword_offsets_probe
          -> discover_chain
            -> chain_reachable
              -> probe_read64 -> probe_read -> offsets_read_fn -> kreadbuf
```

So none of the three fixes in the previous sections was ever on the faulting path -
the label write, the write gate and the credential map were all innocent. What
crashed the device was **offset discovery**, and it has been crashing it since the
first build that contained the prober.

Why the prober crashes the device, in one sentence: `offsets_read_fn` handed the
prober the raw primitive (`kreadbuf`), whose every access is a 32-byte window at
the exact address it is given, and a candidate sweep dereferences *values* - when
`so_background_thread` happens to hold a `ucred` instead of a `thread_t`, the
prober asks for `cred + 0x350`, and the window that lands there crosses the end of
a 144-byte zone element. Five builds, five different gates, same window.

Two things follow from that, and they are the reason the fix had to be in the
prober:

1. Reads carry exactly the same risk as writes. The transport cannot do an 8-byte
   read; `early_kreadbuf` always moves `EARLY_KRW_LENGTH` = 0x20 bytes, and its
   only protection is a *page* boundary check, which a 144-byte zone element sits
   comfortably inside.
2. A blind pointer chase cannot be made safe by picking the window better. Either
   the object's size is known, or a 32-byte window may not be placed past its head.

The code now states that as an invariant, and the prober keeps it:

- Every read goes through a **span registry**. A span is a claim that
  `[base, base + limit)` lies in one zone element, and no window is ever built that
  passes the end of the span containing it (windows are end-anchored, so a request
  for `cred + 0x78` becomes the window `[cred + 0x70, cred + 0x90)`).
- Claim levels are justified by evidence: `0x20` for any head, `0x80` for a
  candidate being swept, `0x90` for a credential *after* its refcnt/uid head shape
  matched, and `0xc00`/`0x1100` for a thread or proc **only after the mutual queue
  chain at offset 0 has been read back and verified** - the test a credential
  cannot pass, because `struct ucred` begins with an `lck_rw_t`.
- Offsets the prober cannot prove are left at their table values and reported as
  refusals instead of being guessed.
- **Probing is now opt-in.** The version table already carries the offsets Dopamine
  ships for this generation, so the default path is table offsets verified field by
  field against live values (`usecount` shape, uid/gid equality, `so_last_pid`).
  Live discovery returns with `SWORDLAB_PROBE=1` or an empty
  `Documents/swordlab-probe.cfg`.

`Tests/test_sword_offsets.c` has a case for it: the fake kernel is poisoned so that
every `so_background_thread` candidate points at the credential, and the test
asserts that the prober never reads a single byte past `cred + 0x90`, rejects the
bogus chain, still resolves the socket fields, and reports the refusals. The probe
still recovers a fully shifted layout (14 corrections) inside the gate, so this is
not safety bought by turning the feature off.

### A wrong diagnosis I should record, and the first run that did not panic

When the fourth log arrived I concluded the credential map had caused it, because it
followed pointers and each follow was a 32-byte window. That was false: `safemap-5`
had already stopped following pointers, and the device still rebooted with the same
fault. Both panic 4 and panic 5 symbolize into `chain_reachable` like the three before
them. The map was innocent - it was the one piece of the file already obeying the rule
that the prober was breaking, and the address it printed was a neighbouring credential
the prober had chased. The rule itself stands:

> An address may only be used as a window start when `address + 32` stays inside the
> zone element that owns it. Reads carry the same risk as writes.

The 16:5x run of `tableonly-6` is the first report that is not a panic. KRW verified,
the table came out intact, and then nothing was written:

```
[sword] escape build tableonly-6
[sword] KRW verification succeeded
Offset probing disabled: table values in use. ...
iPhone10,5 Darwin 22.6.0 (arm64): inpcb.list=0x20/0x28 pcbinfo=0x38 socket=0x40
   icmp6filt=0x150 ipi_zone=0x68 kt_name=0x10 socket.proto=0x18 usecount=0x22c
   cred=0x1e0 last_pid=0x1e4 protosw.input=0x28 staticBase=0xfffffff007004000
Offsets could not be resolved for this kernel, so no candidate address is
trustworthy. No write attempted.      -> INSPECT -1, elevation -3, verify flags 0
```

That blockage was self-inflicted: `g_offsets_validated` was set only inside
`sword_offsets_probe`, so the commit that turned probing off by default turned the
escape off with it. The gate behaved correctly; it simply had no evidence left to act
on.

`tableconfirm-7` supplies that evidence without any blind chase, using the same
reasoning the prober used minus the pointer guessing:

| Check | Field | Why it can only mean what it says |
| --- | --- | --- |
| socket identity | `socket + usecount` | carries the `0x00001001` marker the exploit itself added, so this is the KRW socket |
| credential | `socket + cred` | its target matches all six uid/gid fields of this process |
| ownership | `socket + cred + 4` | equals `getpid()`, the syscall that last touched this socket |
| proto chain | `socket + proto`, `protosw + input` | both resolve into kernel text |
| geometry | `*(cred + 0x78)` | must read back as `cred + 0x80`; writes stay blocked otherwise |

Every read lies in a span with evidence behind it (`SOCKET_SCAN_SPAN` for the socket -
swept without faulting in all five builds - `UCRED_SIZE` for the credential, whose
element the panics measured at 0x90).

One gate had to be rewired before any of this could write. `ownerevidence-8` is that
change: the ownership check introduced with `safemap-5` refused every write unless
`so_last_pid` matched `getpid()` or the proc chain validated. The table places
`so_last_pid` at `so_cred + 4`, which is the upper half of an eight-byte credential
pointer, so the value read there is `0xffffff..` and can never equal a pid; with
probing off there was no proc chain either, so the build would have printed
`UNOWNED, writes refused` and done nothing. Ownership now rests on what the exploit
actually knows - it publishes the socket only after finding the inpcb whose `icmp6filt`
it overwrote through its own control socket, and the pcb's `so` pointer reads back as
that socket, a mutual link between objects this process created - and the
`so_last_pid` word is still printed, but only as information. The write side is read-modify-write: `sword_kwrite
_bounded()` reads the window, patches only the 8 bytes it owns and writes the window
back, so clearing slot 0 at `cred + 0x88` rewrites `[cred+0x70, cred+0x90)` without
disturbing the neighbours.

### geomprobe-9: the write primitive works, and the credential page does not accept it

`geomprobe-9` was a measurement build and it answered the question it was sent to
answer:

```
--- write class test (each write puts back the bytes it read) ---
  pcb zone (socket pcb + icmp6filt field): window 0xffffffdfcba4c950 kwritebuf=0 readback=identical
  socket zone (usecount word): window 0xffffffe0b9848464 kwritebuf=0 readback=identical
  cred zone (ucred + cr_label word): read of 0xffffffdee71e69f8 failed
  transport after writes: kernel magic 0x100000cfeedfacf -> still working
[-] early_kwritebuf setsockopt(rwSocket) failed!!! where=0xffffffdee71e6998 errno=14
```

Read it carefully, because two of those lines are not what they look like.

**`kwritebuf=0` proves less than it appears to.** `darksword_kwritebuf()` returns a
hard `0` (`Exploits/DarkSword/DarkSword.m`, `while (bytes_written < size) { ... }
return 0;`) and `early_kwritebuf()` is `void` - a failed write cannot come back as an
error, it goes to `FAILURE(0)`, which is `sword_abort(0)`, `noreturn`. So the only
information in `=0` is *the action did not abort*, which does establish that no
`EFAULT` happened at those two addresses, and nothing more. The report is now worded
around that.

**The same log proves the credential is fully readable and 144 bytes wide**, with every
field Dopamine's table predicts, confirmed by value rather than assumption:

| offset | value | meaning |
| --- | --- | --- |
| `+0x10` | `0x136` then `0x137` then `0x138` | `cr_ref`, counted up once per action across three actions in one run |
| `+0x18` | `0x1f5000001f5` | `cr_uid = cr_ruid = 501` |
| `+0x20` | `0x4000001f5` | `cr_svuid = 501`, **`cr_ngroups = 4`** |
| `+0x28..+0x34` | `501, 250, 286, 299` | `cr_groups[0..3]`, four entries, matching ngroups |
| `+0x68` | `0x1f5000001f5` | `cr_rgid = cr_svgid = 501` |
| `+0x78` | `0xffffffdee71f54e0` | `cr_label`, `+0xeb60` from the credential |
| `+0x90` | next element, `+0xa8` = uid pattern again | **element stride measured live: 0x90 = 144**, the size the panics printed |

`cr_ngroups = 4` is worth noticing: it means `cr_groups[4..15]`, i.e. the 48 bytes at
`+0x38`, are unused. That gives a place in the credential that a write can be tested
against without touching anything the kernel reads.

### Why the credential write fails and the socket write does not

Same function, same socket, same 32-byte window, same stack buffer, only the
destination differing - so the destination is the variable:

| destination | class | result |
| --- | --- | --- |
| `0xffffffdf...` inpcb zone | plant target | write completed |
| `0xffffffe0...` socket zone | value-preserving | write completed |
| `0xffffffde...` cred zone, `where=cred+0x18`, uid 501 to 0 | value-changing | **EFAULT, no panic** |

A kernel store to an unmapped or read-only page faults and reboots the device. An
`EFAULT` from `setsockopt` instead means the copy was *refused by the copy path
before faulting*: XNU validates a kernel-side destination and returns EFAULT for one
it will not write. That is why this is measurable at all rather than fatal, and it is
the first failure of this exploit on this device that produced an error code instead
of a reboot.

Two consequences, both of which correct something I asserted earlier:

1. **"Dopamine writes slot 0 because the label is embedded in the ucred" was wrong.**
   The reference, read this time rather than recalled, is:
   `BaseBin/libjailbreak/src/kernel.c:211-229` - `mac_label_get`/`mac_label_set` are
   plain `kread_ptr(label + (slot+1)*8)` / `kwrite64(label + (slot+1)*8, value)`, and
   `kcall(mac_label_set)` is used *only* under `host_is_arm64e() &&
   jbinfo(usesPACBypass)`. `BaseBin/launchdhook/src/jbserver/jbdomain_root.c:44-55`
   picks the slot by architecture: **slot 0 for `!host_is_arm64e()`**, and
   `DOJailbreaker.m:281-282` writes slot 1 on arm64e. So the arm64 slot choice was
   already right, but my *reason* for refusing the separate-object layout was not:
   the width of the object follows from the primitive, not from the credential.
   `mac_label_set(label, 0, -1)` is a `kwrite64` at `label+0x8`, i.e. a 32-byte
   transport access ending at `label+0x28`, shipping on real devices - therefore a
   `mac_label` element is at least `0x28` bytes and `[label, label+0x20)` cannot leave
   it. `resolve_label_geometry()` now registers that span instead of refusing.
2. **"the cred zone is protected" cannot be a general XNU property either**, because
   `DOJailbreaker.m:262-266` is `kwrite32(ucred + koffsetof(ucred, uid), 0)` and
   friends - Dopamine writes uid fields inside a ucred through these primitives and
   ships it. So the block is specific to this device's mapping, not to the cred zone
   as an idea. The fix cannot be "assume Dopamine's offsets are enough"; it has to be
   a write route that does not go through the same validation.

There is also a correctness reason to prefer the label over the ids that I had not
written down: XNU hashes credentials, so a `ucred` reading 501/501 with 4 groups is
quite possibly shared with other processes, and writing `cr_uid = 0` into it makes
*those* processes root too. Dopamine's own non-arm64e path reflects that -
`jbdomain_root.c` swaps the *pointer* (`proc_ucred_update(proc, ucred)`) and then
clears a label slot, rather than editing ids in place.

## linkedit-15: the kernelcache segment table, and why the symbol lookup failed

`ksym-14` parsed the kernelcache header on the device and the answer came back useful
immediately - including the reason the symbol table was not found:

```
kimage: MH_MAGIC_64 cputype=16777228 subtype=0 ncmds=25 segments=16
  segment __TEXT        vm=0xfffffff021458000 file=0        size=0xb8000
  segment __DATA_CONST  vm=+0xb8000   file=0xb8000    size=0xf8000
  segment __TEXT_EXEC   vm=+0x1b0000  file=0x1b0000   size=0x680000
  segment __KLD / __LASTDATA_CONST / __LAST / __KLDDATA       0x830000..0x840000
  segment __DATA        vm=+0x840000  file=0x840000   size=0x24000
  segment __BOOTDATA    vm=+0x8ec000  file=0x864000   size=0x40000
  segment __PRELINK_TEXT vm=0xfffffff01f208000 file=0x97c000 size=0x7cc000
kimage: symoff=9664680 stroff=9758648 not covered by any mapped segment
```

Four things follow, and the first is my bug:

* **`ncmds` is 25 but the array held 16 segments**, so the walk stopped counting and dropped
  exactly the commands that were still missing - `__LINKEDIT`, and the segment holding the
  inpcb list heads (`inpcb+0x28 = kernel +0x8a9098`, `+0x38 = +0x8b37f0`, both inside
  `+0x864000..+0x8ec000`, which no recorded segment covers). The report read
  "not covered by any mapped segment", which sounded like a fact about iOS 16 and was a fact
  about my array size. The cap is now 48, `segments_dropped` is printed so this cannot hide
  again, and each segment shows `vm - kernel_base` next to its file offset - which matters,
  because `__BOOTDATA` is at file `0x864000` but vm `+0x8ec000`, so a naive `base + fileoff`
  translation would have produced wrong addresses rather than an honest failure.
* `symoff = 0x9378a8` and `stroff = 0x94e7b8` both fall in the file gap between `__BOOTDATA`
  (ends `0x8a4000`) and `__PRELINK_TEXT` (starts `0x97c000`) - where a `__LINKEDIT` belongs,
  and the one the cap threw away.
* **`so_proto` (`kernel +0x84bc20`) is inside `__DATA`**, not the read-only `__DATA_CONST`.
  That is what makes the next question worth asking in one step: if a copy can store into
  kernel `__DATA`, the real protosw can be edited in place and no fake object is needed.
* All nine protosw targets and all four `socket+0x240..0x278` targets are inside
  `__TEXT_EXEC`, consistent with the classifier results.

Two words the device read at `kernel +0x5251d0`, round-tripped through the toolchain's
`llvm-mc` (`0xf940f008` = `ldr x8, [x0, #480]`, `0xb9401908` = `ldr w8, [x8, #24]`):

```
ldr x8, [x0, #480]   ; 480 = 0x1e0 -> so_cred
ldr w8, [x8, #24]    ; 24  = 0x18  -> cr_uid
```

A kernel function that begins by computing `so->so_cred->cr_uid`. That confirms
`socket.cred = 0x1e0` and `ucred.cr_uid = 0x18` from the code actually running on the device
rather than from my table - the strongest check this project has. The same pair of words also
shows the classifier working in the negative direction: `socket+0x278 -> kernel +0x636524`
starts with `0xf94017e8` = `ldr x8, [sp, #40]`, a load from the current frame, which cannot be
an entry, so those slots hold pointers into the middle of routines and are not hijack targets.

Fixes in the same pass:

* `describe_pointer` printed the *value* under the label `pr_field`, so the log said "a member
  points at code" but never **which** member - the one fact the hijack decision needs. Lines
  now carry the slot (`proto+0x028`, `socket+0x240`) and NULL members are listed rather than
  silently skipped.
* `cputype` is printed next to `CPU_TYPE_ARM64`: the header says `0x0100000c`, i.e. arm64 and
  not arm64e, so the architecture assumption under the whole offset table is now confirmed by
  the kernelcache itself instead of by inference from `uname`.

## The image write probe, and what it decides

`linkedit-15` runs one new experiment, kept narrow deliberately: if the segment table contains
`__DATA`, take its last 32 bytes, read them, and write a marker **only if the window reads as
all zeroes**, then read back and restore. The value makes a successful store unmistakable
(`0 -> 0x4b52574d41524b21`), and the location means nothing any code path uses is touched even
briefly. Outcomes, each an answer:

* `KERNEL IMAGE __DATA IS WRITABLE` - the protosw at `+0x84bc20` sits in that same segment, so
  it can be edited in place; Dopamine's `kernel.c:220-229` fallback
  (`kcall(ksymbol(mac_label_set), ...)`) becomes reachable on this transport, with the label
  slot written by kernel code rather than by our copy.
* `refused or lost: ... errno=14` - image memory is blocked too, leaving only a fake protosw
  planted in memory already proven writable (the spray leaves ~22528 x 0x300 bytes of it) with
  `socket+0x18` pointed at it.
* `not zero-filled` - nothing was written, and the log says so.

What the probe does not claim: that a result there says anything about the credential zone.
The refusal pattern so far is region-shaped (`0xffffffde...` refuses; `0xffffffdf` and
`0xffffffe0` accept), and kernel image addresses are a third case that had never been measured.

## Corrections to the previous two sections, both found in the source

After pushing the analysis above I went to reuse two of its claims and checked them against the
code instead of against my notes. Both were wrong in the same way - true of Dopamine, false of
this repo:

* **"the kernel task is already reachable in both exploits" - false.** `task_self()` in
  `Support/SwordSupport.c:414` returns `(uint64_t)mach_task_self()`, i.e. our *user* Mach port
  cast to an integer, and `task_get_ipc_port_kobject()` at `:422` is a stub that prints
  "not available in standalone mode (only needed by the iOS 15 fallback)" and returns 0. Its one
  call site, `Exploits/DarkSword/DarkSword.m:692`, is inside `darksword_init_iosurface()`, which
  the iOS 16 path never reaches. So Dopamine's `util.c:96-104` chain (`proc_task(proc_self())`
  then `ipc_port.kobject`) has no equivalent here, and no `task` offset exists in
  `Support/SwordOffsets.h` (`grep -n task` there returns nothing). The "task pointer" value that
  appears in some of my earlier notes is not emitted by any string in this source
  (`grep -rn "task pointer"` is empty) and must be treated as unverified until it is re-derived.
* **the credential-element block quoted above cannot be tied to a specific boot.** The element
  map *is* part of the diagnostic flow - `test_write_class()` calls
  `dump_element_map(g_self_ucred, "our credential", ...)` at `SwordSupport.c:2493` - so a `ksym-14`
  DIAG run did print `+00:`, `+10:` and the neighbour lines. But zone addresses change every boot
  (the socket was `0xffffffe0b3ebcf80` in one run and `0xffffffe0b39d2a20` in another), and I
  transcribed that block from notes rather than re-reading it out of the log I was analysing, so
  the *values* are not established evidence even though the *format* is real. Re-read the block
  from the `ksym-14` log before anything is planned around `cr_list`.

## What already measures the decisive question, and needs reading rather than writing

The fake-credential route turns on one unknown: is our own `struct proc` writable through this
transport? That is *not* new code - `restore_ucred_fields` already probes it exactly the way it
probes the credential:

```
Support/SwordSupport.c:2617-2631
    if (g_self_proc) {
        sword_read32_obj(g_self_proc + g_offsets.proc_svuid, &g_proc_svuid_backup, ...);
        write_zero_confirmed(g_self_proc, g_offsets.proc_svuid, PROC_ACCESS_SPAN,
                             want_uid, "proc.svuid", &g_proc_svuid_written, ...);
        write_zero_confirmed(g_self_proc, g_offsets.proc_svgid, ..., "proc.svgid", ...);
    }
```

`write_zero_confirmed` is the value-changing, read-back, restore, real-`errno` helper, and the
`ksym-14` header line confirms the object address is known (`socket=… ucred=… label=… proc=…
proc_ro=…`, `SwordSupport.c:1530`). Both proc objects and the ucred carry a `0xffffffde...`
address, so these two lines are the region-versus-object test:

* `proc.svuid ... result -6, errno 14` - the whole `0xffffffde...` region refuses copies. The
  fake-ucred route dies with the real route, because the one pointer it needs to edit is in that
  region, and the only paths left are ones the copy transport can reach at all.
* `proc.svuid ... readback 0 -> ..., restored` - the region hypothesis is dead: it is the
  credential *object* that is protected, not the address range. Then planting a fake ucred in the
  socket zone (writable, ~22528 x 0x300 bytes from the spray) and pointing `proc_ro.ucred` at it
  is a real route with no code execution, and the missing piece is only `proc_ro.ucred` itself -
  locatable the same way `socket.cred = 0x1e0` was, by value-matching the known ucred address
  across `proc_ro`.

So before writing another probe, read those two lines out of the log that was already returned -
and note which button produced it, because they are different actions: the `proc.svuid` /
`proc.svgid` probes live in `restore_ucred_fields()`, which runs on the **UNSANDBOX** action, not
in the diagnostic write test (that one only covers socket, inpcb, credential and label classes).
A log produced by DIAG will therefore answer the element-map question and not the `proc` one. If
the lines are missing because `g_self_proc` was 0 or `proc_found` false, that is itself the
answer to a different question and the `socket=... proc=... proc_ro=...` header line says so.

## macdata-16: kernel __DATA is writable, so the EFAULT is the destination page - not the transport

The `linkedit-15` probe answered the question it was built to ask, identically on both exploits:

```
kimage: MH_MAGIC_64 cputype=0x100000c subtype=0 (CPU_TYPE_ARM64=0x100000c) ncmds=25
        segments=18 segments_dropped=0
  segment __LINKINFO  vm=0xfffffff021d84000 (+0x92c000) file=0x8a4000 size=0x44000
  segment __LINKEDIT  vm=0xfffffff021dc8000 (+0x970000) file=0x8e8000 size=0x93180
kimage: nsyms=5873 sym=0xfffffff021e178a8 strsize=182728 str=0xfffffff021e2e7b8
kimage: symtab NOT MAPPED (entry 0 unreadable at 0xfffffff021e178a8)
image write probe: 0xfffffff021cbbfe0 (kernel +0x863fe0) 0 -> 0x4b52574d41524b21 rc=0 errno=0,
  read back 0x4b52574d41524b21 -> KERNEL IMAGE __DATA IS WRITABLE
  restored to 0, read back 0 (clean)
```

The 48-slot array fixed the drop: 18 segments, `segments_dropped=0`, and `__LINKEDIT` is now
recorded with the symtab inside it. **My address arithmetic was right all along** - `sym`
`0xfffffff021e178a8` sits inside `__LINKEDIT` (`dc8000..e5b180`), and `str + strsize` ends at
`0xfffffff021e5b120`, 0x60 bytes before the segment end, which is the kind of agreement that
cannot come out of a wrong translation. The table was the whole bug, exactly as suspected.

The read still fails, which makes the conclusion simple: **the running kernel does not map the
kernelcache's `__LINKEDIT`.** Naming pointers therefore cannot be done from memory alone; it
needs the cache file, which is why `macdata-16` spends a few lines finding out whether the app
can open it at all.

### The EFAULT question, closed

This is the thing I refused to claim before reading the code. `Exploits/DarkSword/DarkSword.m`
`early_kwritebuf_try` has exactly one address guard:

```
:572    if (where <= 0xfffff00000000000) { if (err) *err = ERANGE; return -1; }  // 34, never 14
:591    setsockopt(controlSocket, IPPROTO_ICMPV6, ICMP6_FILTER, ...)  // plant the target kaddr
            -> returns -4 with that call's errno
:605    setsockopt(rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER, tmpBuf, ...)  // the kernel's copy
            -> returns -3 with that call's errno
```

`0xffffffdee71d3940` clears that guard, and the guard's own error is `ERANGE`, never `EFAULT`.
So `errno=14` came from one of the two `setsockopt` calls. The log could not say which, which is a
reporting gap rather than a conclusion, so `macdata-16` records the stage
(`g_last_write_stage`, printed as `stage=-3 (kernel copy rejected: destination page)` versus
`stage=-4 (plant rejected: transport)`); the plant writes into the inpcb slot the exploit already
used 152 times for reads in the same run, so -3 is what is expected, and the next log proves it
instead of leaving it to that argument.
Combined with the same primitive writing `__DATA` and the socket/inpcb zones in the same run, the
only remaining explanation is the destination page's permissions: the credential and MAC-label
pages are mapped read-only to normal kernel code, which on T8015 is what PPL zone protection
means. That is now an inference from four measurements rather than a guess from folklore.

The corollary matters more than the diagnosis. Because the write is a store from kernel context,
**hijacking a kernel function pointer would not reach those pages either** - any ordinary kernel
code that stored there would take the same fault, and outside a `copyin` fixup it would panic
instead of returning EFAULT. What is left is: code that runs inside the protected world (what
Dopamine's `kcall(ksymbol(mac_label_set), ...)` at `kernel.c:220-229` is for), a write path that
does not go through the kernel's virtual mapping at all, or a route that needs no protected page
at all.

The last one is what `macdata-16` tests. XNU gates each MAC enforcement point on a per-class
enable int (`mac_<class>_label_enabled`) which lives in ordinary writable data. Clearing a flag
makes the check return "allowed" without touching a protected object. Since the flags cannot be
named without a symbol table, `macdata-16` identifies them by shape instead: a run of six or more
adjacent 4-byte words equal to 1 inside `__DATA` is not a shape refcounts or pointers produce,
because those flags come from one `mac_*.c` file each and link out as neighbours. The new
`MAC Flags` button zeroes one word at a time, runs the same `/var` probe Dopamine uses, and
writes the 1 straight back, so a wrong candidate is a skipped candidate.

### `proc=0 proc_ro=0`, which cancels what I asked for last time

Every header line in this log ends `proc=0 proc_ro=0`, and the ownership line says
`proc chain = no`. So `g_self_proc` is never set, the `proc.svuid` / `proc.svgid` probes I asked
to be read out of the log were never executed, and the fake-credential plan has an unmet
prerequisite: on this device we do not know our own `proc` address at all. That is the first
thing to fix before any `proc_ro.ucred` idea gets serious.

### What this log re-establishes, and what the protosw dump now means

* `ucred+0x00` = `0xffffffe0b3ebee60` (DarkSword) and `0xffffffe0b3ebfba0` (ClearSword), both in
  the **writable socket zone**; `+0x08` = 0; `cr_ref` moved `0x35d -> 0x35c -> 0x35e` across three
  reads in one boot. ClearSword's neighbour element at decimal `+0144` (= `+0x90`, so the stride
  holds) shows the same field shapes including `+0168: 0x1f5000001f5`. The claim I walked back as
  transcribed-from-notes is therefore confirmed by this boot's own numbers: ucred list members
  point into memory this transport can write; only our own object is in the protected part.
* Label slot 0 = `0xffffffe0b39d6930` in **both** processes, slot 2 = `0xffffffffffffffff` in
  both, slot 1 per-process (`0xffffffdee7113e08` / `0xffffffdee7110028`) in the protected region.
* With the slot offsets printed, the protosw dump reads as **one `struct protosw` of size 0xa8
  plus the start of its neighbour**, not as an indeterminate chain: `+0x00` points to
  `self+0xa8`, `+0x08` points to `self-0xa8`, `+0x18` points to **itself**, and `+0x10` points to
  a shared object whose first words are `0x1e` and `0x7`. The next record repeats exactly the
  same pattern at `+0xa8`, `+0xb0`, `+0xb8`, `+0xc0`. That is a registered-protocol list
  (`pr_next` / `pr_prev` / a self or head pointer, `pr_domain`), so members of *our* protosw are
  only offsets `0x00..0xa0`; anything past `+0xa8` belongs to the following protocol. My earlier
  note that "0x84bc20 being a protosw is doubtful" is answered: 0xa8 is the record size, which is
  why the shapes repeat.
* Inside our own record: entries at `+0x28` (the confirmed `pr_input`), `+0x30`, `+0x50`, `+0x70`,
  `+0x98`, `+0xa0`; a non-entry at `+0x38`; the `so->so_cred->cr_uid` code at `+0x40`; and NULL at
  `+0x58`, `+0x60`, `+0x68`, `+0x78`, `+0x80`, `+0x90`, `+0xd8`, `+0xe0`, `+0xe8`, `+0xf8` - the
  unimplemented members a raw-protocol `protosw` really would leave empty.

## What macdata-16 prints that is new

`kimage_boundary_map()` reads the first and last word of every recorded segment, so the log names
the mapped/unmapped boundary instead of inferring it from one symtab failure;
`find_flag_runs()` reports the candidate runs and writes nothing; `kernelcache_file_probe()` tries
`opendir("/System/Library/KernelCollections")` and `open()` on three cache paths, logging only
size and the first four bytes, which is what decides whether a symbol table can be obtained at all
(IM4P means an lzss-compressed payload to decode; raw Mach-O means the symtab can be parsed where
it lies, and `ksymbol = slide + n_value`, the formula in Dopamine's `info.h:705-708`, which this
device's own numbers support: `kernel_base 0xfffffff021458000 - slide 0x1a454000 =
0xfffffff007004000` = the `staticBase` our offset table carries).

## ksym-14: the classifier in protosw-13b was wrong, and four kernel functions were reported as data

The `protosw-13b` log from the device reads:

```
--- struct protosw at 0xfffffff021ca3c20 (so_proto, kernel +0x84bc20) ---
  pr_input(+0x28) = 0xfffffff0219791c4 -> kernel +0x5211c4
  pr_field 0xfffffff0219791c4 (kernel +0x5211c4) word=0xd10343ff   <- data, not code
  pr_field 0xfffffff02199f0c8 (kernel +0x5470c8) word=0xd100c3ff   <- data, not code
  pr_field 0xfffffff02197d1d0 (kernel +0x5251d0) word=0xf940f008   <- data, not code
  pr_field 0xfffffff021977df8 (kernel +0x51fdf8) word=0xd10103ff   <- data, not code
  pr_field 0xfffffff02190ea48 (kernel +0x4b6a48) word=0xd10143ff   <- data, not code
```

Every one of those "data, not code" labels is false. Decoded with the Theos `llvm-mc`,
each encoding round-tripped back to the same word:

| word | instruction | meaning |
| --- | --- | --- |
| `0xd10343ff` | `sub sp, sp, #208` | stack frame: a routine entry |
| `0xd100c3ff` | `sub sp, sp, #48` | routine entry |
| `0xd10103ff` | `sub sp, sp, #64` | routine entry |
| `0xd10143ff` | `sub sp, sp, #80` | routine entry |
| `0xf940f008` | `ldr x8, [x0, #480]` | a routine whose first act is to read `[x0 + 0x1e0]` - which is `socket.cred`, the offset confirmed by live values on this device |

The cause was a field mask: the test for `sub sp, sp, #imm` was
`(insn & 0xff0003e0) == 0xd1000000`, which demands `Rn == 0`, but in that instruction `Rn`
is `sp`, i.e. 31, so it matched nothing. The classifier therefore never fired, and the log
told me the protosw contained no code - the exact conclusion I needed it not to reach. I
had also asserted the same thing in the report text before seeing the data, so the bug
confirmed my own assumption rather than challenging it.

Fix: the classifier moved out to `Support/SwordArm64.{h,c}` with masks derived from
assembler output, and `Tests/test_sword_arm64.c` (45 checks, wired into CI) asserts both
directions for every class - the positive samples match, and no other assembled sample
matches - plus the exact words from this device log. Four classes are entry hints, and
`ldr/str through x0` is deliberately *not* one, because it is equally common mid-function.

Two other findings from the same log:

* The write map reproduced exactly on a third boot with different addresses: socket zone
  store landed and was restored (`4099 -> 4100 -> 4099`), inpcb store accepted, and all
  three MAC label slots plus every credential field returned `errno=14`. `6 of 6 still hold
  the backed-up value, so nothing was ever modified` confirms the restore message is now
  honest about a state the previous build could only imply.
* `socket+0x240..0x278` point into kernel image memory in a tight 105 KB band
  (`+0x636524`, `+0x640378`, `+0x6508f8`, `+0x650934`), and their first words include
  `cbz x22, ...` and `ldr x8, [sp, #40]` - forms that cannot be a function entry, because
  `x22` is not set and the frame does not exist yet. So these are pointers *into the middle*
  of things, not call targets. They are still unexplained, and this build will name them
  instead of guessing.

Because guessing is what went wrong here, `ksym-14` stops classifying by instruction shape
alone and reads the truth: `kimage_parse()` maps the kernelcache Mach-O at `kernel_base`
(it is already proven readable, that is where the `0xfeedfacf` magic came from), walks the
load commands, translates `LC_SYMTAB`'s file offsets through the containing segment, and
then names every pointer the scan finds by nearest preceding symbol. Nothing is assumed:

* if `__LINKEDIT` is not mapped next to the rest of the image, entry 0 reads as garbage and
  the report says `symtab NOT MAPPED` and stops naming;
* binary search is only used if a sample of 32 entries shows `n_value` increasing with
  index, and the report states `ordered by address: yes/no` - an unordered table searched
  as if ordered would return a confident wrong name, which is the failure mode that produced
  this turn's correction;
* each name is printed with its distance (`= symbol+0x1a4`), so a nearest match that is
  really some unnamed local stays visible.

That turns the next decision - whether to overwrite `pr_close` in the real protosw or build
a fake one in writable socket memory - into a question the log answers by name.

## Two claims of mine that were not true, found by checking the shipped binary

I reported in the previous two turns that the UI line and the "no PPL" claim had been
corrected, and that I had verified the strings in the built binary. Verifying them with
`strings -a` on the IPA the CI run produced shows:

- `App/ViewController.m` did get corrected once, in `ae60bcb`, by a different edit than the
  one I described; the replacement text I claimed had shipped was never in the source at all.
- Two phrases I said I had added - "PPL does not make kernel reads safe" in the caps text and
  "so this is NOT an attempted kernel write" in the label path - **do not exist anywhere in
  the repository**. What actually happened is that my verification greps matched text I then
  read as the intended result.
- The false claim survived in a third place I had not looked at: the **arm64e** branch of the
  capability reason still asserted that self credential writes "need no PPL bypass", and the
  README asserted PPL/SPTM "does not need to be" bypassed for the escape. Both are contradicted
  by this device's measurements. Fixed in `protosw-13`: the arm64e sentence now says explicitly
  that it has not been measured on an arm64e device, and the README states the measured write
  map instead of the assumption.

The lesson, applied from here on: the check is `strings -a` on the **artifact from CI**, with
the exact substring from source, not a grep on a file I assumed was the one I edited.

## writemap-12: the transport's stores are proven real, and the credential zones still refuse them

The measurement `geomprobe-9` could not make is now in the log, twice, on both exploits:

```
socket zone, 0xffffffe0b8f1c514: 4099 -> 4100 rc=0 errno=0 (none), read back 4100 -> STORE LANDED, zone writable
  restored to 4099, read back 4099
pcb zone control, 0xffffffdfcc4bc958 <- marker 0x4b52574d41524b21: rc=0 errno=0 (none)
cred zone attempt 1: write 0xffffffdee71da538 = 0x41424344 rc=-1 errno=14 (Bad address), read back 0
cred zone attempt 2: ... errno=14 ... attempt 3: ... errno=14
fd check: rwSocket(7) SO_TYPE=2 errno=0, controlSocket(6) SO_TYPE=2 errno=0 -> both are live SOCK_RAW sockets
```

That closes the question `geomprobe-9` left open. A value was changed (`4099 -> 4100`),
read back as changed, put back, and read back as put back. **The icmp6 transport does
write kernel memory.** Whatever is wrong with the escape is not a broken write primitive.

And with the corrected label reporting, the label failures are now the kernel's, not my
bounds check:

```
attempting MAC label slot 0 = 0xffffffffffffffff at 0xffffffdee7216f08 (window [0xffffffdee7216f00, 0xffffffdee7216f20))
  slot 0 current value 0xffffffe0b39d2c00
MAC label slot 0 write refused at 0xffffffdee7216f00: errno=14 (Bad address)
  slot 1 current value 0xffffffdee7110f10        -> refused, errno=14
  slot 2 current value 0xffffffffffffffff        -> refused, errno=14
```

So the complete write map on this device, measured rather than assumed:

| region | example | read | our copy-write |
| --- | --- | --- | --- |
| `0xffffffdf…` inpcb | `0xffffffdfcc4bc800` | yes | **yes** (`errno=0`) |
| `0xffffffe0…` socket | `0xffffffe0b8f1c2e8` | yes | **yes** (store observed) |
| `0xffffffde…` cred + mac_label | `0xffffffdee71da500`, `0xffffffdee7216f00` | yes | **no, `EFAULT`** |

Two of my strings were still wrong and this log is what forced them out:

- The label width justification quoted **slot 1 at `label+0x10`**. This device is arm64, so
  the path Dopamine runs is `mac_label_set(..., 0, -1)` = `kwrite64(label+0x8)` = a 32-byte
  access ending at `label+0x28`. That is the weaker bound of the two, and it still covers
  the `0x20` span being registered, but the sentence in the report described the wrong
  architecture. Corrected in `protosw-13`.
- **`Failed to restore 6 ucred field(s)`** read like the device had been left damaged. It
  has not been - the six writes were refused on the way in, so there was nothing to undo -
  but nothing in the code *checked* that, and I had spent the previous turns insisting that
  a report must not assert a device state it has not measured. `restore_ucred_fields()` now
  reads all six fields back against the backup and prints `%d of 6 still hold the backed-up
  value, so nothing was ever modified`.
- `UCRED_SIZE` was `0x80` while the credential element has measured `0x90` in four
  consecutive runs. Writes below `0x80` were unaffected, but the label-embedded case and
  the tail words sat outside the span the code was willing to touch. Set to the measured
  size.

## The two leads this log opened, and why only one is safe to chase

With the write map settled, the escape has to end up in one of two places.

**Lead 1 - the label's slot 0 points into a writable region.** In both processes, with
different credentials, different labels and different offsets between them, `label+0x8`
held the *same* value: `0xffffffe0b39d2c00`. That is a pointer into the `0xffffffe0` region,
which is the region whose stores this transport completes. If the sandbox check follows
that pointer rather than reading the refused `label` object itself, then the write we need
is in memory we can already write, and no code execution is required.

**This is not yet testable, and the reason is the five reboots.** Every read on this
transport is a 32-byte access (`EARLY_KRW_LENGTH` is `0x20` whatever size is requested), and
XNU validates the kernel side of that copy against the containing zone element - that is
the check that printed `buffer ... overflows object ... of size 144 in zone ...[cred]` and
panicked the device five times. Reading `0xffffffe0b39d2c00` means trusting that its element
is at least `0x20` wide, and nothing has measured that. The alignment (`0x400`) suggests a
large object, but "suggests" is exactly the standard that caused the panics. So the next
step has to establish the element size from the zone metadata or from a store - which
fails softly as `EFAULT` - before a single byte of that object is read.

**Lead 2 - make the kernel do the store.** The refusal applies to copies started from user
space, not to the page: `cr_ref` moves between actions, so kernel code writes that memory
routinely. That means the way in is to get the kernel to execute a store for us, which is
what Dopamine does where a plain write is not permitted (`kernel.c:220-229` uses
`kcall(ksymbol(mac_label_set), ...)` instead of `kwrite64`).

`protosw-13` lays the groundwork read-only. The scan proved this transport has writable
function pointers in its own objects:

```
socket+0x18 -> 0xfffffff021ca3c20 (kernel +0x84bc20)   = so_proto
socket+0x240..0x278 -> kernel +0x640378 / +0x6508f8 / +0x650934 (four identical)
inpcb+0x28 -> kernel +0x8a9098,  inpcb+0x38 -> kernel +0x8b37f0  (= list_prev, pcbinfo: data, not code)
```

`so_proto` is the interesting one: it is writable, it points at a struct whose fields *are*
function pointers, and the spray leaves roughly 22528 sockets x 0x300 bytes of kernel memory
that this transport can write, which is room for a forged `protosw`. So the build dumps
`struct protosw` at `so_proto` and, for each pointer found in writable fields, reads the
first instruction at its target and classifies it by ARM64 prologue (`sub sp, sp, #imm`, a
pre/post-index `STP`, `STR` pre-index, a bare `ret`) instead of by address range - text and
data are interleaved in a Mach-O cache and nothing here has proved where the executable
segment begins. `inpcb+0x28` and `inpcb+0x38` are already known to be data (`list_prev` and
`pcbinfo`, which is how `ipi_zone` was reached), so they are listed as such rather than
counted as hijack targets.

Nothing in `protosw-13` jumps anywhere. A wrong target is a reboot, and the point of this
build is to find out which of those pointers is a real routine entry before any of them is
overwritten.

## writemap-12: the block is a policy on our copy, not a page permission

`writable-11` ran twice, once per exploit, and both runs agree. That is what makes this
a kernel fact rather than an exploit bug:

| destination | access | DarkSword | ClearSword |
| --- | --- | --- | --- |
| `pcb+0x158` (`0xffffffdf...`) | **value-changing** marker | `rc=0 errno=0` | `rc=0 errno=0` |
| `cred+0x38` (`0xffffffde...`) | **value-changing** marker, 3 attempts | `errno=14` x3 | `errno=14` x3 |
| `cred+0x18` (`uid 501 -> 0`) | the elevation write | `errno=14` | `errno=14` |
| `label+0x08/0x10/0x18` (`0xffffffde...`) | slot 0/1 = `-1`, slot 2 = `0` | refused | refused |
| both `rwSocket`/`controlSocket` | `SO_TYPE` | `2`, `errno=0` | `2`, `errno=0` |

The file-descriptor check was in there precisely so that this table could not be an fd
artefact: both descriptors were live `SOCK_RAW` sockets in both runs.

Three measurements from the same log settle the mechanism, and none of them is
inferred:

1. **The credential page is readable through the same copy path.** The whole map -
   `-32` through `+0x184` - arrives via `getsockopt`, i.e. a `copyout` whose kernel side
   is that page.
2. **The kernel writes that page itself.** `cr_ref` read `0x85`, then `0x84`, then `0x7e`
   in three consecutive actions of one run. A credential whose refcount moves is a
   credential that `kauth_reference`/`kauth_cred_release` are updating.
3. **Our copy into it is refused before faulting** - `EFAULT`, not a reboot. A store to
   a page the MMU marks read-only faults inside the kernel and panics.

So the page is mapped and writable *by kernel code*, and the refusal is specific to
copies that *we* initiate. That kills whole families of plans at once:

- **No socket option will do it.** Every `setsockopt`/`getsockopt` trick is a copy.
- **"Just write it physically" does not work either**, for a reason this log made clear.
  `pe_v1` builds its windows with `mach_vm_allocate` + writing `randomMarker` to every
  page + `mach_make_memory_entry_64(searchMappingAddress)` - so the entry indexes the
  frames *of our own region*, and the plant only reaches the inpcb because that page had
  been freed from the spray and reused. The credential was allocated at process start and
  never belonged to us, so its frame is not in any list the entry can index. Reaching it
  physically means first winning a frame-reuse race against the `cred` zone.
- **Fixing the page tables is not the problem**, because the page tables are not the
  problem - which also means a page-table write would not have helped.

What remains is the only thing that can write a zone the copy path rejects: **make the
kernel execute the store.** Dopamine already models this exactly where it needs it -
`BaseBin/libjailbreak/src/kernel.c:220-229` refuses to `kwrite64` the label and instead
does `kcall(NULL, ksymbol(mac_label_set), 3, ...)` when a plain write is not permitted.
Building the same thing here needs a function pointer inside memory this transport *can*
write, which is measurable, so `writemap-12` adds `dump_code_pointers()`: it walks our
socket and inpcb in 8-byte steps and reports every word that lands inside
`[kernel_base, kernel_base + 0x10000000)`. Read-only; it is the input to the next step.

`test_write_class()` also gained the measurement `geomprobe-9` could not make -
**a value-changing write that is then put back**, at `socket + so_usecount`. The field is
the right choice for this: the exploit inflates `so_usecount` to `0x100100001003` on
purpose so the socket is never freed (`confirmed socket.usecount=0x22c: leak marker
present`), so holding one extra reference for microseconds cannot free or reuse anything,
and the original value is restored immediately. If this reads back as changed, the
transport's store is proven to reach kernel memory; if it reads back unchanged, then
`errno=0` at `pcb+0x158` was never evidence of a write and the whole plan needs review.

### Three of my own messages were wrong, and this log is what caught them

- **`MAC label slot %d write failed ... (the 32-byte transport window would leave the
  object)`** was a lie carried over from the old refusal. With
  `g_label_owner_size == TRANSPORT_WINDOW == 0x20`, `compute_window()` returns exactly
  `[label, label+0x20)` - the window equals the object, so the bounds were legal and the
  message described a check that had passed. It now reports `g_last_write_errno`, and
  distinguishes `no errno - refused locally before it was sent` from a kernel refusal, so
  the next log will state whether the label write reached the kernel at all.
- **`geometry PROVEN (slot 0 writable)`** claimed a property that nothing had measured.
  Renamed to `REGISTERED (span accepted, write not proven - writable only if a write
  lands)`.
- **`(0x1c720 from the credential, so not this element's tail)`** printed a literal from an
  older run while the same line's own numbers said `+0x2f410`, then `+0x1d7e0`. The label
  distance is per-boot, not a constant; it now prints the measured delta.

One inconsistency worth recording rather than papering over: `UCRED_SIZE` is `0x80` while
the element measured live is `0x90` (`CRED_ELEMENT_SIZE`). Every write below `+0x80` is
unaffected, so nothing failed here because of it, but it means a write into the last 16
bytes of the credential - which is where an embedded label would have lived - would be
refused by the local bounds check on this device.

### writable-11: report the error, and try the write that can actually work

`early_kwritebuf()` cannot report failure, so the first change is a variant that can.
`sword_kwrite_try()` in `DarkSword.m` repeats the sequence - plant via
`controlSocket`, 32-byte window read, patch, write - and returns which step failed and
with what `errno` instead of calling `FAILURE()`. `ClearSword/exploit/krw.c` gets the
same function for its copy of the transport. `sword_kwrite_bounded()` now uses it, so
`write_zero_confirmed()` reports `errno=14 (Bad address)` per field rather than ending
the action after the first one, and the six id writes and the label write are
independent attempts.

Two experiments in `test_write_class()`, both chosen so that a change cannot persist:

- **Control, inpcb zone at `pcb+0x158`:** every plant already writes 24 zero bytes
  immediately after the filter pointer, so this window is zero by construction and the
  next plant restores it. A marker written there is value-*changing* - the thing the
  earlier value-preserving test could not establish - with no restore needed.
- **Question, cred zone at `cred+0x38`:** `cr_groups[4]`, unused at `cr_ngroups = 4`,
  confirmed zero by the live map. Write a marker, read it back, write the original
  back, read again.

`clear_sandbox_label()` is now reached even when the credential writes fail, and its
slot preference follows Dopamine's architecture rule rather than the label geometry.
If the label write lands and `/var` opens, the escape succeeds with `uid` still 501 -
which is the outcome the label was ever supposed to produce.

If instead both value-changing writes EFAULT, the icmp6 transport cannot write this
device's kernel heap at all, and the route is the one the exploit already uses
successfully for the plant: **physical access**. `physical_oob_write_mo()` wrote the
corrupted `icmp6filt` pointer into the inpcb zone, through the `mach_make_memory_entry`
window, and that path is neither subject to the copy-in validation nor to the zone
bound check that panicked five times. The delta between a kernel VA and its physical
address can be checked rather than assumed: read the credential physically at the
offset implied by the inpcb's known location and compare against the map above, which
is a read.

### The device is alive, the credential is ours, and two new blockers

`ownerevidence-8` ran without a reboot and the report settled several questions with
numbers:

```
confirmed socket.usecount=0x22c: leak marker 0x100100001003 present.
confirmed socket.cred=0xffffffdee71db820: all six id fields equal uid=501 gid=501.
ownership: ... pcb->so = 0xffffffe0b9a7f8d0 (socket 0xffffffe0b9a7f8d0) -> linked
cr_label not confirmed: *(cred+0x78) = 0xffffffdee71f7f40, expected 0xffffffdee71db8a0
[-] early_kwritebuf setsockopt(rwSocket) failed!!! where=0xffffffdee71db838 rwSocket=7 errno=14
```

The credential map is unambiguous about the layout. Read as offsets from the element
base:

| offset | word | meaning |
| --- | --- | --- |
| `+0x10` | `0x7d`, later `0x80` | `cr_ref` - it **incremented between the two actions**, so this is a live, referenced credential |
| `+0x18` | `0x1f5000001f5` | `cr_uid=501`, `cr_ruid=501` |
| `+0x20` | `0x4000001f5` | `cr_svuid=501` |
| `+0x28..0x60` | `501, 250, 286, 299, 0...` | `cr_groups[]` |
| `+0x68` | `0x1f5000001f5` | `cr_rgid`, `cr_svgid` |
| `+0x78` | `0xffffffdee71f7f40` | a pointer to something else, not this element |
| `+0x90` | next element, whose `+0x18` is again `0x1f5000001f5` | **stride measured live: 0x90** |

Three conclusions follow, and one of them kills a theory I have been carrying since
the beginning:

1. **The credential is real and ours.** Six id fields, a live refcount, a group list,
   and 0x90-strided neighbours. The offsets in the table are right for this kernel.
2. **The label is not embedded.** `*(cred+0x78)` points 0x1c720 away into a separate
   object, so the `mac_label` lives at `cred+0x80` model is false here. My
   `resolve_label_geometry()` was built on it, which is why it kept reporting
   UNPROVEN.
3. **And the panic geometry was never about the label either.** All five panics were
   reads from the prober; `cred + 0x350` lands at `element + 0x80` for a 144-byte
   element because `0x350 = 5*0x90 + 0x80`. That arithmetic, not a label write,
   produced `buffer = object + 0x80, length 32` every single time. So the label write
   may well be harmless - the prober was the only thing that ever faulted.

The actual wall is now earlier in the chain: **the kernel write primitive does not
work on this device.** Reads follow the planted address everywhere, the *plant* write
itself succeeds (which is how reads move at all), but the data write through
`rwSocket` dies with `EFAULT`. That is not the escape's bug: `git diff` against the
upstream snapshot shows my only changes to this file are the missing SDK includes,
publishing the pcb pair, and replacing `@available` with a runtime check. The write
path is upstream code, failing upstream, on iOS 16.7.16.

`geomprobe-9` is a measurement build - it writes nothing that is not already there -
and it answers both open questions in one run:

- `SWORD_POST_ACTION_DIAG` maps our credential element in anchored 32-byte windows,
  then performs **value-preserving** writes (read the window, write the same bytes
  back) at one address in each of the three zones the escape needs: the inpcb zone,
  the socket zone and the cred zone. Whatever survives tells us whether `EFAULT` is
  about the address class, the option, or the socket.
- After each attempt it re-reads to prove the transport still works, so we also learn
  whether `so_setfilter` replaces the corrupted filter pointer, which would be a
  different failure mode with a different fix.
- The label object is deliberately left untouched: its zone, size and phase are
  unknown, and placing a window near it is the one thing that has rebooted this
  device five times.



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

## zone-17: the new probe rebooted the device, and the panic report answers two questions at once

`panic-full-2026-12-27-200854.000.ips` is ours. Matched the same way as the earlier five, by
`LC_UUID` inside `binaryImages`: app `C2ED8AE5-95D0-3F28-B332-4BF035D6DB11` and DarkSword
`C758BB12-6DA9-3DE5-A0F6-58421D146F4D` are both the run-35 `macdata-16` binaries, and the report
says `Panicked task 0xffffffe199635f88: ... pid 2898: SwordLab`.

```
panic(cpu 4 caller 0xfffffff021c82c50): Unexpected fault in kernel static region
 at pc 0xfffffff02161cd44, lr 0xfffffff02175ecb4
   x0: 0xfffffff021d84000  x1: 0x000000016fcac548  x2: 0x0000000000000010
   esr: 0x96000007   far: 0xfffffff021d84000
```

`far` is exactly the first word of `__LINKINFO` from the segment table, `x1` is a user stack
address and `esr` 0x96000007 is a *read* with a level 3 translation fault. `tools/panic-build-id.py`
resolves the frames against the delivered IPA, so this is not an inference:

```
$ python3 tools/panic-build-id.py panic-full-2026-12-27-200854.000.ips.txt SwordLab-unsigned.ipa
   image[294] C2ED8AE5-... -> SwordLab.app/SwordLab
   image[296] C758BB12-... -> SwordLab.app/Frameworks/DarkSword.framework/DarkSword
   thread 86430 call chain (outer -> inner):
     sword_post_run_protected+0x178
     sword_post_diagnose_self+0x118
     test_write_class+0x9f4
     dump_protosw+0xcc
     kimage_boundary_map+0xd4        <- my new reachability probe
     image_read+0x88
     sword_kread_bounded+0x114
     kreadbuf+0x48
     darksword_kreadbuf+0x8c
```

`kimage_boundary_map` read the first and last word of every recorded segment to find the mapped
boundary by experiment, and the experiment was the crash.

That falsifies the comment sitting in `image_read`, which claimed an unmapped image address
"fails this read rather than faulting". It does not. A fault while the kernel is copying to user
memory is converted to EFAULT - that is what the credential and label writes produce, and why
they seemed harmless - but a fault inside the *static kernel map* has no fixup and goes straight
to the panic handler. So reads of image memory are strictly more dangerous than reads of zone
memory, and the only safe filter is the header's own `initprot`.

### The fix, and the free answer

`zone-17` parses `initprot`, `maxprot` and `flags` from `segment_command_64` (at +64, +68, +72),
gates `image_read` on the read bit, refuses any address not inside a recorded segment, and keeps
experimental reads to `__TEXT`, `__TEXT_EXEC` and `__DATA` - the three names five boots have
already demonstrated. The reachability section became a permissions section, and it answers the
question the `macdata-16` probe died on without touching the device: a segment whose `initprot`
lacks `VM_PROT_READ` is not mapped, which is exactly why `symtab` was unreadable.

Ordering is the other lesson. `macdata-16` ran the image write probe, then the boundary map - so
the panic hit before the flag scan and the kernelcache-file probe printed a single line, and a
reboot bought nothing. In `zone-17` the read-only, safe work comes first and the write probes last.

### The zone map in the same report explains the entire write map

```
  . VM    : 0xffffffddb3efc000 - 0xffffffde9a560000
  . RO    : 0xffffffde9a560000 - 0xffffffdee722c000      <- read-only zones
  . GEN0  : 0xffffffdee722c000 - 0xffffffdfcd890000
  . GEN1  : 0xffffffdfcd890000 - 0xffffffe0b3ef4000
  . GEN2  : 0xffffffe0b3ef4000 - 0xffffffe19a55c000
  . GEN3  : 0xffffffe19a55c000 - 0xffffffe280bc4000
  . DATA  : 0xffffffe280bc4000 - 0xffffffe3b3efc000
```

XNU marks some zones read-only after boot. Laying every object this project has write-tested
against that boundary gives a rule with **no exceptions in four boots**:

| object | address | region | measured store result |
|---|---|---|---|
| ucred (Dark) | `0xffffffdee71d3940` | RO | EFAULT |
| mac_label (Dark) | `0xffffffdee7214be0` | RO | EFAULT, all three slots |
| ucred (Clear) | `0xffffffdee71ea500` | RO | EFAULT |
| mac_label (Clear) | `0xffffffdee7210480` | RO | EFAULT, all three slots |
| socket (Dark) | `0xffffffe0b8d2ca18` | GEN2 | landed, `4099 -> 4100`, restored |
| socket (Clear) | `0xffffffe0ba09c2e8` | GEN2 | landed, `4099 -> 4100`, restored |
| inpcb (Dark) | `0xffffffdfcc78c958` | GEN0 | plant accepted |
| inpcb (Clear) | `0xffffffdfcb020958` | GEN0 | plant accepted |
| `ucred+0x00` neighbour | `0xffffffe0b3ebee60` | GEN1 | (value) |
| label slot 0 target | `0xffffffe0b39d6930` | GEN1 | (value, same in both processes) |

It also corrects a rule of thumb I have been using: "addresses starting `0xffffffde` refuse" is
wrong in detail. The RO region *begins* at `0xffffffde9a560000`, and this device's `proc` in an
earlier boot was `0xffffffde1a538780`, which is in VM - same prefix, different region. So the
predicate is the region, not the prefix, and `zone-17` prints it as one (`ucred=... [RO (stores
fault)]`, `socket=... [GEN2 (stores land)]`) so a log line states a prediction instead of a
coincidence.

### The lead this opens, and why it is behind a button

The label *object* is in RO, but `label+0x08` - slot 0, the very slot Dopamine's arm64 path writes
- points at `0xffffffe0b39d6930`, in **GEN1**, a region this transport has been measured able to
store into, and the value is identical in both processes' labels. If the sandbox's per-policy
state lives behind that pointer rather than inside the label object, the whole
"protected-page" problem dissolves: nothing protected has to be written.

That is worth measuring and worth measuring carefully, so it is its own action
(`SWORD_POST_ACTION_SLOT0`, the `Slot 0` button) instead of part of the diagnostic: it refuses to
follow the pointer at all if the value turns out to be inside RO or outside the zone map, reads one
bounded 32-byte window if not, and then applies the value-changing write / readback / restore test
that settled the socket zone.

### One more thing the panic says, and one defect it exposed

The backtrace frames include `0xfffffff021a98378` (= kernel `+0x640378`) and `0xfffffff021a8e60c`
(= `+0x63660c`) as return addresses on the path that panicked - the same two function families the
socket dumps hold at `+0x240/+0x248/+0x250/+0x258` and `+0x260/+0x270`. So those slots are tied to
live call frames in the socket layer, not to arbitrary text; which member they are is still a
question for a symbol table. The report's `Kernel slide: 0x000000001a454000` and
`Kernel text base: 0xfffffff021458000` independently match what both exploits reported, which is a
third confirmation the base is right.

The defect: 22 format strings in the functions added through a quoted heredoc carried a doubled
backslash (`"...\n"` in the source), so those log lines would have printed a literal backslash-n
and run together into one long line - including the flag scan output I was waiting on. Normalised,
and verified: none of the three binaries contains a single string with a literal backslash-n any
more.

The tool itself had a bug in the same pass: an argument that was neither an existing
directory nor an existing file was treated as a panic report and raised FileNotFoundError *after* the
first report had printed. It now ignores unrecognised flags and missing paths.
