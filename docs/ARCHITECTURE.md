# Architecture comparison

## Executive finding

The three code bases do **not** represent three equivalent application-level
entry points. DarKSward is a reconstruction of a browser-delivered chain;
Dopamine's `DarkSword.m` is a native Objective-C port of the kernel stage in
that chain's `pe_main.js`/`src/header.js`; ClearSword is a separate, modular C
implementation of the same broad kernel technique. SwordLab deliberately
starts at the native kernel-module boundary and does not include the WebKit,
sandbox-escape, process-injection, or payload-delivery stages.

That distinction matters: a successful native KRW test does not validate the
JavaScript/WebKit/sandbox portions of the reconstructed chain, and a failure in
the native harness does not disprove those portions.

## DarKSward chain map

The following roles are established from the snapshot's entry points and
imports, without executing it:

| Stage | Files | Architectural role |
|---|---|---|
| Delivery shell | `index.html`, `frame.html` | Creates a hidden frame and loads the remote loader. These files are not an exploit primitive themselves. |
| Loader/orchestrator | `rce_loader.js` | Parses the iOS user-agent version, creates workers, loads the version-selected module, and coordinates renderer helpers through messages. |
| Renderer/JSC stage, general path | `rce_worker.js`, `rce_module.js` | Builds renderer memory/native-call primitives and starts the first sandbox stage. |
| Renderer/JSC stage, 18.6 path | `rce_worker_18.6.js`, `rce_module_18.6.js` | Uses a different initial renderer primitive construction (`_aarw_main`/`_make_rw`) before joining the later native-call and sandbox flow. The 18.6 module file is effectively a placeholder. |
| First sandbox stage | `sbx0_main_18.4.js` | Uses WebContent/graphics/UI-process IPC state and transitions into the second sandbox stage. |
| Second sandbox stage | `sbx1_main.js` | Uses graphics-process primitives, performs the sandbox-to-kernel transition, and starts the JavaScript privilege-escalation payload. |
| JSC/native bridge | `pe_stage_1.js` | Creates `JSContext`-side memory and function-call scaffolding used by the privilege-escalation payload. |
| Kernel + post-exploitation | `pe_main.js`, `src/header.js`, `src/libs/**` | Contains the JavaScript physical-OOB/kernel-RW implementation, kernel base discovery, higher-level driver/remote-call abstractions, and post-exploitation logic. |
| MIG-filter helper | `MigFilterBypassThread_comp.js`, `src/MigFilterBypassThread.js` | Runs a helper thread for newer Darwin versions after kernel RW exists. |

Version selection in `rce_loader.js` is based on the user agent, with explicit
18.6/18.6.1/18.6.2 branches and an "otherwise" branch whose filenames refer to
18.4. Those filenames and branches are not proof that every intermediate
version is supported; offset availability and the actual target checks remain
separate gates. The repository also includes generated `dist/` bundles, which
are build artifacts rather than an additional stage.

### Relationship of the kernel stages

DarKSward's `src/header.js` (also visible in the generated `pe_main.js`) has the
same recognizable structure and naming as Dopamine's native `DarkSword.m`:

- physical-OOB helpers over a contiguous IOSurface-backed mapping;
- socket spray and generation-count bookkeeping;
- a free/map race coordinated with a helper thread;
- early 32-byte socket-based kernel read/write;
- kernel-base discovery and slide calculation;
- conversion of the early primitive into a longer-lived KRW interface.

Both contain `pe_v1` and `pe_v2` concepts. In the DarKSward JavaScript the A18
`pe_v2` path has a substantial implementation. In the Dopamine snapshots used
here, `DarkSword.m`'s `pe_v2()` and ClearSword's A18 branch are incomplete, so
SwordLab refuses those targets rather than silently entering a no-op path.

## Dopamine native modules

| Property | DarkSword | ClearSword |
|---|---|---|
| Wrapper | `DarkSword.m`, one large Objective-C translation unit | Thin `ClearSword.m` plus modular C files under `exploit/` |
| State | Globals and Foundation collections | `pe_context_t g_ctx`, `offsets_t g_offsets`, explicit arrays |
| Shared technique | Physical OOB + race + socket-based early KRW | Same broad technique and data-flow shape |
| KRW installation | Sets `gPrimitives.kreadbuf/kwritebuf` near the end of `exploit_init` | `clearsword_run()` first, then wrapper installs `clearsword_kreadbuf/kwritebuf` |
| Kernel address discovery | Text pointer from version-dependent kernel objects, backwards page scan | Similar scan with `g_ctx` and helper functions |
| A18 path | `pe_v2()` is a stub in this snapshot | No implemented A18 path in this snapshot |
| iOS 15 fallback | DarkSword contains a separate IOSurface KRW fallback; the standalone support layer only supplies a best-effort helper | No equivalent standalone fallback |

Both modules require correct version/build-specific offsets. Both also rely on
`kconstant(staticBase)`, pointer signing state, socket/PCB offsets, IOSurface,
and Mach VM behavior. Matching a Darwin major version alone is not enough to
establish compatibility.

## SwordLab boundary

```text
UIKit ViewController
  |
  | dlopen("DarkSword.framework" or "ClearSword.framework")
  |
  | dlsym("sword_run_exploit") -> "sword_get_kernel_info"
  |                           -> "sword_read_kernel"
  |                           -> "sword_post_run_protected"
  |                              (INSPECT -> UNSANDBOX -> VERIFY, automatic)
  v
framework-local standalone support
  - gPrimitives / gSystemInfo
  - version + chip offset table, then live-kernel offset discovery
    (Support/SwordOffsets.c) with a per-device on-disk cache
  - object-bounded kernel read/write wrappers
    (sword_kread_bounded / sword_kwrite_bounded)
  - Dopamine-style elevatePrivileges: ids -> MAC label slot -> platformize
  - bounded kernel-base scan
  - abort-to-error shim
  v
native exploit module (unchanged KRW core)
  v
read kernel Mach-O magic at discovered kernel base
  v
self-only privilege elevation and out-of-container filesystem probe
```

Each framework compiles its own copy of the compatibility layer. This avoids
cross-framework symbol interposition and makes it explicit which module is
being exercised. The one-button flow elevates only the calling process: it
locates this process's own `ucred` through the KRW socket, clears the
credential's uid/gid fields, sets the sandbox MAC-label slot, and verifies the
result by reading the filesystem. It does not expose an arbitrary-kernel-write
or arbitrary-process API.

The escape path is documented in `docs/ESCAPE_FIX.md`; the remaining PPL/SPTM
considerations are in `docs/PPL_UNSANDBOX.md`.

The post-KRW actions run behind `sword_post_run_protected`, which turns a
DarkSword socket-transport abort into an error result instead of allowing the
app to terminate. Verification then reports UID/GID, `/var` listing, a
`/var/tmp` create/write probe, `CS_PLATFORM_BINARY` from `csops`, and the
kernel sandbox-label readback. Every write is undone by
`SWORD_POST_ACTION_RESTORE` from a snapshot taken before the first write.

The app does not load DarKSward files, open a web view, contact the loader's
server, inject another process, install persistence, or modify system files.
