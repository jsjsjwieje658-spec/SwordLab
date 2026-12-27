# PPL and the self-only unsandbox experiment

## Short answer

`KRW verification succeeded` means only that the kernel read/write primitive
works. It does **not** mean that the app has escaped its sandbox. The original
SwordLab runner stopped immediately after reading the kernel Mach-O magic.

PPL and the sandbox are different mechanisms:

- The **sandbox** is a MACF policy attached to the process credential
  (`ucred.cr_label`, sandbox slot). Removing that slot is the unsandbox step.
- **PPL** (and SPTM on newer systems) protects page tables and read-only kernel
  allocations, including `ucred`, `proc_ro`, and MAC-label storage. A normal
  kernel virtual write to those objects is therefore not sufficient on PPL
  hardware.

Consequently:

- **iPhone10,5 (iPhone 8, A11) is arm64 and has no PPL.** The log in the
  project issue is from this case. The missing unsandbox was because SwordLab
  had no post-KRW code, not because a PPL bypass was missing.
- **A12 and newer are arm64e.** A PPL/SPTM bypass and a physical-write backend
  are needed before the same credential/label writes are safe to attempt.
- A PPL bypass by itself does **not** unsandbox a process. Both stages are
  required: PPL/SPTM bypass for write access, then the separate credential and
  MAC-label logic.

## What the app implements now

The frameworks publish their own KRW socket address. The app's **Inspect Self**
action performs read-only discovery:

1. Find `so_cred` on the socket owned by this process. The offset is derived
   from the already versioned `so_usecount` offset (for iOS 16 it is `0x1e0`;
   `so_last_pid` is a separate field at `0x20c`, not the upper half of the
   credential pointer). A bounded scan is available for unexpected layouts.
2. Require the candidate credential's uid/ruid/svuid/gid/rgid/svgid and MAC
   label to match the calling process.
3. Print the addresses and current `/var` accessibility. No writes occur.

**Unsandbox Self** is a separate, confirmed action. On a non-PPL arm64 device
it:

1. Backs up the relevant `ucred` windows and sandbox label slot.
2. Writes only the POSIX uid/gid fields in the `ucred+0x18..0x37` and
   `ucred+0x58..0x77` windows. It never rewrites the SMR/refcount header at
   `ucred+0x00` or the label pointer at `ucred+0x78`.
3. Checks `getuid()`/`getgid()`.
4. Writes `-1` to MAC label slot 1 (the sandbox slot).
5. Verifies `/var` listing and creates a temporary file in `/var/tmp`.
6. Leaves the state active until **Restore** is pressed or the app exits.

The write path is refused on arm64e unless a target-specific PPL/SPTM backend
calls `sword_support_set_ppl_bypass_ready(1)` and supplies a write primitive
that is valid for read-only kernel allocations. The current repository does not
contain such a backend, so this is a hard gate, not a simulated success.

## Why there is no universal "PPL bypass for higher iOS"

The bypasses are SoC- and release-specific. The Dopamine snapshot used here
has, for example:

| Backend | Upstream-declared coverage | Consequence for SwordLab |
|---|---|---|
| momentarius | A12/A13, iOS 15.0-26.0.1 | Relevant to A12/A13 only |
| Titan | A14-A17, iOS 16.1-17.3.1 | Relevant to those SoCs/releases only |
| dmaFail | iOS 15.0-16.5.1 | Not a generic high-iOS solution |

Porting one requires its own kernel symbol/offset discovery, physical-map
translation, and physical-write validation. The app must not claim a bypass
simply because it has kernel read/write. A future backend should be added as a
separate module with a device/build allowlist and a verified physical-write
self-test before it can unlock the post-KRW write path.

## Safety boundary

This code is limited to the calling app's own credential. It does not patch
other processes, steal launchd credentials, install hooks, modify system
files, or persist anything. Restoring the original credential and label is
provided because a failed or partial credential write can panic or destabilize
the device.
