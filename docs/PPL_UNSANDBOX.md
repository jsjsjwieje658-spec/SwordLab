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

The frameworks publish their own KRW socket address. After KRW verification,
the one-button UI automatically performs read-only discovery and diagnostics:

1. Find `so_cred` on the socket owned by this process. The offset is derived
   from the already versioned `so_usecount` offset (for iOS 16 it is `0x1e0`;
   `so_last_pid` is a separate field at `0x20c`, not the upper half of the
   credential pointer). A bounded scan is available for unexpected layouts.
2. Require the candidate credential's uid/ruid/svuid/gid/rgid/svgid and MAC
   label pointer to match the calling process, and snapshot the credential for
   readback comparison.
3. Report UID/GID and whether `/var` is readable. The automatic flow does not
   run the separate verifier's `/var/tmp` create/write probe.
4. Only for iPhone10,5 arm64, Darwin 22.6.0, build 20H392 (iOS 16.7.16), run
   the bounded read-only translation probe. It validates the pmap and direct
   map, walks page tables, checks mapping/page bounds, and compares original
   and alias readback without issuing a write.
5. Report the probe result without claiming an escape. Credential/label writes
   remain outside the automatic flow until all write-safety prerequisites are
   proven.

All post-KRW actions go through `sword_post_run_protected`. If DarkSword's
socket transport hits its fatal `setsockopt` path, the protected runner returns
an error and the app remains alive instead of exiting.

The low-level credential/label write path is **not invoked by the automatic
UI** in this build. A previous build exposed a manual helper, but a panic log
showed that its label-slot access was not transport-safe. The automatic flow is
read-only; any future manual write attempt remains gated on the translation,
alias, readback, and read-only-zone requirements above.

### Why the first kernel label check panicked

On the tested iOS 16.7.16 kernel, a MAC Labels zone element is 32 bytes. The
sandbox slot is at offset `0x10` inside that object. DarkSword's socket
transport reads in 32-byte units even when the caller requests 8 bytes, so:

```text
kread64(label + 0x10)
```

became a 32-byte read starting at `object + 0x10`, ending at `object + 0x2f`.
That crossed the end of a 32-byte zone object and triggered XNU's zone bound
checks:

```text
zone bound checks: buffer ...39d0 of length 32 overflows
object ...39c0 of size 32 in zone ... [MAC Labels]
```

This was a bug in the verification code, not a PPL denial and not evidence of
a successful or failed unsandbox. The verifier now reads the whole 32-byte
label object from its base and extracts slot 1 in userspace. The low-level
write path is disabled rather than attempting a blind 32-byte write to an
interior slot.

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

The automatic code is limited to reading the calling app's own credential and
userspace sandbox probes. It does not patch other processes, steal launchd
credentials, install hooks, modify system files, or persist anything. The
previous credential/label write path is disabled.
