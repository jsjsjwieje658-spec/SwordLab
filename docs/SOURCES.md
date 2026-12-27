# Source provenance

The research snapshots were cloned read-only in spirit (no upstream history was
modified) on 2026-12-27. The application repository contains only the native
Dopamine modules and the small compatibility layer needed to exercise them.

## Upstream revisions

| Source | URL | Branch | Commit |
|---|---|---|---|
| DarKSward-DarKSword | <https://github.com/DarKDevz/DarKSward.git> | `main` | `e5a8ad5b46ee5e7e80aedccf7ffcce60b190281c` |
| Dopamine | <https://github.com/opa334/Dopamine.git> | `3.x` | `85bbf5362027148520763b7e405b79a1bc48183a` |

Dopamine submodule revisions in that snapshot:

```text
BaseBin/ChOma                         7dccded6bc17081c08f5f5cdbd7a4b051543a825
BaseBin/XPF                           9e12b8faa7444f6fe7f699aec6b6c96d151455d3
BaseBin/_external/modules/litehook    4f062946a964575694878130acecb7c990baba38
BaseBin/opainject                     0068566501f3ddd04830f1ef0f1b74a8d1512281
```

## Native files copied into SwordLab

From `Dopamine/Application/Dopamine/Exploits/`:

- `DarkSword/DarkSword.m` -> `Exploits/DarkSword/DarkSword.m`
- `kfd/Exploit/libkfd/krkw/IOSurface_shared.h` ->
  `Exploits/DarkSword/IOSurface_shared.h`
- `ClearSword/ClearSword.m` -> `Exploits/ClearSword/ClearSword.m`
- `ClearSword/exploit/*.{c,h}` -> `Exploits/ClearSword/exploit/`
- Dopamine's module metadata is not reused as framework metadata; the app uses
  normal iOS framework `Info.plist` files instead.

Dopamine's MIT license is retained in `LICENSE.Dopamine.md`.

## Local compatibility changes

The native exploit logic is kept close to the upstream snapshots. Changes are
limited to standalone-app integration and failure handling:

- `Support/SwordSupport.[ch]` implements the small subset of Dopamine's
  `gPrimitives`, `gSystemInfo`, KRW helper, offset, and abort interfaces used by
  these two modules, plus the self-only post-KRW elevation path that mirrors
  Dopamine's `-[DOJailbreaker elevatePrivileges]`.
- `Support/SwordOffsets.[ch]` is new: a Darwin-version/chip offset table plus a
  live-kernel prober that confirms or corrects each field (socket, inpcb,
  protosw, thread, proc, proc_ro) from the running kernel and caches the result
  per device. It is derived from the layout Dopamine hard-codes in
  `BaseBin/libjailbreak/src/info.c` and from accessor/constructor evidence in
  the XNU sources, and it has host tests in `Tests/test_sword_offsets.c`.
- `Support/SwordBacktrace.c` supplies a no-op backtrace hook.
- `Support/include/libjailbreak/*.h` are forwarding headers, not Dopamine's full
  libjailbreak.
- `DarkSword.m` and `ClearSword.m` call `sword_support_init()`, reject targets
  for which the standalone implementation has no complete path, and export
  read-only verification functions.
- Kernel-base discovery is bounded to a 512 MiB backward scan instead of an
  unbounded loop.
- `Failure` paths use `sword_abort()` so an `exit()` is converted to a failed
  run when it occurs on the calling thread.

## Not copied into the app

- No DarKSward JavaScript, HTML, webpack output, remote loader URL, or network
  endpoint.
- No Dopamine jailbreak runtime, jailbreakd, launchd hook, system hook, package
  manager, bootstrap, or persistence component.
- No DarKSward post-exploitation payloads. The upstream reconstruction contains
  modules whose stated purpose is process injection, file exfiltration, or
  keychain/iCloud/Wi-Fi data collection. They are documented only as evidence of
  what the original chain did after kernel compromise and are intentionally
  excluded from SwordLab.
