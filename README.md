# SwordLab

Minimal native test harness for the DarkSword and ClearSword kernel exploit
modules found in Dopamine. It does not use WebKit, JavaScript payloads, remote
servers, credential collection, or persistence.

The app has one selector, one **Run Exploit** button, a scrollable log, and a
**Copy All** button. Each launch permits one run. The result is verified by
reading the kernel Mach-O magic through the primitives installed by the chosen
module. After KRW verification, read-only credential/sandbox checks run
automatically; there are no extra buttons to press.

## Important scope

- Use only on hardware you own or are explicitly authorized to test.
- These exploits can panic or reboot the device. Keep a backup and expect
  unstable behavior.
- This is a research harness, not an installer. The one-button flow performs a
  **self-only** root + unsandbox write on arm64 (or when a PPL/SPTM backend is
  ready); it does not modify other processes' credentials or labels. See
  `docs/PPL_UNSANDBOX.md` for the capability gate and the transport-safe
  read/write method. It has no persistence or arbitrary-process API.
- The native snapshots in this repository do not implement the A18 path
  (`pe_v2` is a stub in both modules). The runner refuses `iPhone17,*` and
  newer model identifiers instead of entering an incomplete path.
- The standalone compatibility layer uses a fixed `staticBase` of
  `0xfffffff007004000` and the version-dependent offsets from Dopamine's
  `jbinfo_initialize_hardcoded_offsets()`. Confirm those values against your
  exact kernelcache before relying on a result.
- The iOS 15 DarkSword IOSurface fallback is not fully implemented in this
  standalone layer. The socket primitive used on iOS 16 and later is the main
  test path.
- The IPA produced by CI is intentionally **unsigned**. It must be signed with
  suitable entitlements before installation.
- PPL is not bypassed by this build. On **arm64** (A11 / iPhone 8 and similar,
  no PPL) the one-button flow now performs a **self-only root + unsandbox
  write** to this process's own credential and MAC-label slot: it requires the
  device to be arm64 or for a PPL/SPTM backend to have marked itself ready
  (see `sword_post_get_caps`). All MAC-label accesses are transport-safe —
  the whole 32-byte label zone object is read/written from its base rather
  than as a blind 8-byte interior write (which previously tripped zone-bound
  panics). On arm64e without a PPL/SPTM backend the write is reported as
  unavailable and the app stops, rather than claiming success.
- The escape is **self-only**: there is no arbitrary-pid interface, no
  launchd/hook patching, no system-file modification, and no persistence. Use
  the Restore path to revert the credential/label windows before relaunching.
- A KRW socket transport failure during a post-KRW check is caught by a
  protected runner. The app stays alive and reports that the check was aborted
  instead of claiming success.

## Build

CI installs [XcodeGen](https://github.com/yonaskolb/XcodeGen), generates
`SwordLab.xcodeproj`, builds the `SwordLab` scheme for a generic iOS device,
and uploads `SwordLab-unsigned.ipa` plus the full compiler log.

To reproduce locally on macOS:

```sh
brew install xcodegen
xcodegen generate --spec project.yml
xcodebuild -project SwordLab.xcodeproj -scheme SwordLab \
  -configuration Debug -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  build
```

## Analysis documents

- `docs/SOURCES.md` — exact upstream commits, copied-file manifest, and local
  compatibility changes.
- `docs/ARCHITECTURE.md` — source-level comparison of DarKSward, native
  DarkSword, ClearSword, and the SwordLab boundary.
- `docs/JAVASCRIPT_ANALYSIS.md` — static map of the DarKSward JavaScript
  stages. It is analysis only; none of those files are bundled or executed.
- `docs/PPL_UNSANDBOX.md` — why KRW success is not an unsandbox, the PPL vs.
  sandbox distinction, automatic verification, and the low-level write gates.

## Layout

```text
App/                     minimal UIKit UI, log capture, framework runner
Support/                 small libjailbreak-compatible KRW/offset layer
Exploits/DarkSword/      Dopamine native DarkSword module + test exports
Exploits/ClearSword/     Dopamine native ClearSword module + test exports
docs/                    source analysis and provenance
.github/workflows/       unsigned iOS build
```

## Provenance

See `docs/SOURCES.md` for upstream URLs and the exact commit IDs used.
Dopamine is MIT licensed; its license is retained in
`LICENSE.Dopamine.md`. DarKSward is used only as an analysis reference and is
not bundled into this application.