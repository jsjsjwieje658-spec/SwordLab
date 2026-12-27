# SwordLab

Minimal native test harness for the DarkSword and ClearSword kernel exploit
modules found in Dopamine. It does not use WebKit, JavaScript payloads, remote
servers, credential collection, or persistence.

The app has one selector, one **Run Exploit** button, a scrollable log, and a
**Copy All** button. Each launch permits one run. The result is verified by
reading the kernel Mach-O magic through the primitives installed by the chosen
module. After KRW verification the runner automatically resolves kernel offsets
for the exact device and OS build, elevates this process (uid/gid, then the
sandbox MAC-label slot), and verifies the result with an out-of-container
filesystem probe; there are no extra buttons to press.

## Important scope

- Use only on hardware you own or are explicitly authorized to test.
- These exploits can panic or reboot the device. Keep a backup and expect
  unstable behavior.
- This is a research harness, not an installer. The one-button flow is
  **self-only**: it modifies the calling process's own credential and MAC label,
  and, only for the exact iPhone10,5 arm64 / iOS 16.7.16 build 20H392 profile,
  additionally runs bounded translation and alias readback checks. It never
  touches another process's credential or label, and every write is taken from
  an address that was validated against the live kernel and then read back to
  confirm it landed. `SWORD_POST_ACTION_RESTORE` undoes the whole state. See
  `docs/ESCAPE_FIX.md` for the mechanism and `docs/PPL_UNSANDBOX.md` for the
  remaining PPL/SPTM boundary. There is no persistence or arbitrary-process API.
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
- PPL/SPTM is not bypassed by this build. Whether the escape needs one is
  **measured per device, not assumed**: those zones are ordinary kernel zone
  memory, which is why Dopamine's own `elevatePrivileges` writes them with plain
  kernel writes before any bypass is loaded, but on the A11 / iOS 16.7.16 test
  device every copy this transport issued into the `cred` and `mac_label` zones
  came back `EFAULT` while stores into the `socket` and `inpcb` zones succeeded -
  so on that device a copy-based elevation does not work and the claim "does not
  need to be" is unproven. A PPL/SPTM backend is still
  required for the stages *after* elevation (patching executable memory, task
  port conversion, full platformization), and `sword_post_unsandbox_self()`
  reports honestly when `csops` does not confirm `CS_PLATFORM_BINARY`.
- Offsets are not assumed. The table in `Support/SwordOffsets.c` is seeded from
  Dopamine's `jbinfo_initialize_hardcoded_offsets()` for the exact Darwin version
  and arm64/arm64e subtype, then every field is confirmed or corrected against
  the running kernel and cached per device, so a build the table has never seen
  still resolves its own layout.
- The elevation is **self-only**: there is no arbitrary-pid interface, no
  launchd/hook patching, no system-file modification, and no persistence. Every
  write is read back before it is kept, and the automatic flow can be undone
  with the Restore action.
- A KRW socket transport failure during a post-KRW check is caught by a
  protected runner. The app stays alive and reports that the check was aborted
  instead of claiming success.

## Build

CI runs on **Ubuntu** and cross-compiles with Theos: `tools/setup-theos-toolchain.sh`
installs Theos, the prebuilt Linux→iOS toolchain (clang 11 + ld64 + `ldid` +
`lipo`/`otool`/`install_name_tool`) and a pruned `iPhoneOS*.sdk`; `build_ipa.sh`
then builds the two exploit frameworks and the app from the Makefiles in
`Exploits/*/Makefile` and `App/Makefile`, stages
`Payload/SwordLab.app/{SwordLab,Info.plist,Frameworks/*.framework}`, signs each
Mach-O with `ldid` (the app with `App/SwordLab.entitlements`) and uploads
`SwordLab-unsigned.ipa` plus the log. Before any of that the two host test suites
run.

Both host test suites use a mocked kernel address space and need only a C
compiler; they do not touch a device and perform no kernel write:

```sh
clang -std=c11 -Wall -Wextra -Werror -pedantic -ISupport \
  Tests/test_sword_translation.c Support/SwordTranslation.c \
  -o /tmp/test_sword_translation
/tmp/test_sword_translation

clang -std=c11 -Wall -Wextra -Werror -pedantic -ISupport \
  Tests/test_sword_offsets.c Support/SwordOffsets.c \
  -o /tmp/test_sword_offsets
/tmp/test_sword_offsets
```

To build the IPA locally on Linux:

```sh
export THEOS=$HOME/theos
bash tools/setup-theos-toolchain.sh   # theos + toolchain + SDK, cached under $THEOS
bash build_ipa.sh ./out               # -> out/SwordLab-unsigned.ipa
```

The Makefiles build an **arm64** slice only. The toolchain's clang is LLVM 11,
which predates the final arm64e ABI and warns when it links arm64e objects; an
arm64 binary loads on every A11-A18 device, which is the range this harness
targets.

`project.yml` remains for Xcode users on macOS:

```sh
brew install xcodegen
xcodegen generate --spec project.yml
xcodebuild -project SwordLab.xcodeproj -scheme SwordLab \
  -configuration Debug -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  build
```

### Portability notes the Linux build forced

These three are why the Theos build is worth having in CI: a plain
`xcodebuild` run hides them behind Xcode's fuller SDK and header set.

- `<sys/ucred.h>` on the iPhoneOS SDK `#define`s `cr_gid` (as `cr_groups[0]`),
  so a local variable named `cr_gid` does not compile. The credential field
  readers now use `seen_*` names.
- The pruned SDK ships neither `<sys/fileport.h>` nor `<xpc/xpc.h>`. The fileport
  entry points are declared behind `__has_include`, and the unused xpc import is
  conditional.
- `@available`/`__builtin_available` compile down to a call to
  `___isOSVersionAtLeast`, which this SDK does not export, so linking fails. All
  version gates now use `sword_support_darwin_at_least()`, which reads
  `kern.osrelease`. That is also the more correct test: the kernel structures
  depend on the Darwin version, and the old `@available(iOS 19.0, *)` branch
  could never be true.

## Analysis documents

- `docs/SOURCES.md` — exact upstream commits, copied-file manifest, and local
  compatibility changes.
- `docs/ARCHITECTURE.md` — source-level comparison of DarKSward, native
  DarkSword, ClearSword, and the SwordLab boundary.
- `docs/JAVASCRIPT_ANALYSIS.md` — static map of the DarKSward JavaScript
  stages. It is analysis only; none of those files are bundled or executed.
- `docs/ESCAPE_FIX.md` — the three defects that kept the sandbox escape from
  ever running (bad `so_last_pid` search, non transport-safe 32-byte label
  access, wrong PPL write gate) and how each is fixed.
- `docs/PPL_UNSANDBOX.md` — why KRW success is not an unsandbox, the PPL vs.
  sandbox distinction, and what still needs a real PPL/SPTM backend.

## Layout

```text
App/                     minimal UIKit UI, log capture, framework runner
Support/                 small libjailbreak-compatible KRW/offset layer,
                         automatic offset discovery, elevation path
Tests/                   host-only mocked translation and offset tests
Exploits/DarkSword/      Dopamine native DarkSword module + test exports
Exploits/ClearSword/     Dopamine native ClearSword module + test exports
Makefile             recursive build wrapper
*/Makefile           Theos build targets (frameworks + app)
build_ipa.sh             stage + ldid-sign + package the IPA
tools/                   Linux toolchain provisioning for CI
tools/panic-build-id.py  match a panic log to the IPA that produced it (LC_UUID)
docs/                    source analysis and provenance
.github/workflows/       unsigned iOS build
```

## Provenance

See `docs/SOURCES.md` for upstream URLs and the exact commit IDs used.
Dopamine is MIT licensed; its license is retained in
`LICENSE.Dopamine.md`. DarKSward is used only as an analysis reference and is
not bundled into this application.