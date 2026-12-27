# PPL, SPTM and the sandbox escape

See **`docs/ESCAPE_FIX.md`** for the full analysis of why the escape never
happened and what replaced that code. This file covers only the part that is
still true about PPL.

## PPL is not the sandbox

- The **sandbox** is a MACF policy attached to the process credential
  (`ucred.cr_label`, sandbox slot 1). Clearing that slot is the unsandbox step.
- **PPL** (and SPTM on iOS 18+/26+) protects page tables, code-signing
  structures and its own zone metadata.

The earlier version of this document claimed that `ucred`, `proc_ro` and
MAC-label storage were PPL-protected and therefore needed a PPL bypass before
they could be written. **That claim was wrong**, and the write gate built on it
is what kept `sword_post_unsandbox_self()` from ever attempting a write on
arm64e. Dopamine is the counter-evidence: `-[DOJailbreaker elevatePrivileges]`
writes `proc.svuid`, the `ucred` ids and `mac_label_set(..., 1, -1)` with plain
`kwrite32`/`kwrite64`, before any PPL bypass has been loaded. It needs a bypass
for the *later* stages — patching executable memory, converting task ports,
full platformization.

So in this project:

- The credential/label path is gated on "architecture known + KRW backend
  installed", plus a readback verification of every single write.
- `sword_support_set_ppl_bypass_ready()` still exists so a future PPL/SPTM
  backend can announce itself, but nothing uses it to disable the escape.

## Why there is still no universal PPL bypass here

The bypasses are SoC- and release-specific. The Dopamine snapshot used here has,
for example:

| Backend | Upstream-declared coverage | Consequence for SwordLab |
|---|---|---|
| momentarius | A12/A13, iOS 15.0-26.0.1 | Relevant to A12/A13 only |
| Titan | A14-A17, iOS 16.1-17.3.1 | Relevant to those SoCs/releases only |
| dmaFail | iOS 15.0-16.5.1 | Not a generic high-iOS solution |

Porting one requires its own kernel symbol/offset discovery, physical-map
translation and physical-write validation. A future backend should be a separate
module with a device/build allowlist and a verified physical-write self-test; it
would unlock the post-escape stages, not the escape itself.

## Transport safety (the part that did panic)

The MAC Labels zone element is 32 bytes and the sandbox slot is at `+0x10`.
DarkSword's socket transport issues 32-byte kernel accesses even for an 8-byte
request, so an interior 8-byte access at `label + 0x10` overran the element:

```text
zone bound checks: buffer ...39d0 of length 32 overflows
object ...39c0 of size 32 in zone ... [MAC Labels]
```

That was a bug in the access pattern, not a PPL denial. All post-KRW accesses
now go through the object-bounded wrappers in `Support/SwordSupport.c`, which
keep every 32-byte unit inside the zone element that owns it.

## Safety boundary

The code reads and writes only the calling process's own credential and label,
and only probes this container's filesystem. It does not patch other processes,
steal launchd credentials, install hooks, modify system files, or persist
anything.
