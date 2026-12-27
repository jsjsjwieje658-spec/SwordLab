# DarKSward JavaScript analysis (static only)

This document records the source-level organization of DarKSward. It is not a
runnable chain and intentionally omits exploit recipes and payload operation.
The JavaScript was not executed, no worker was started, and no URL from the
loader was contacted.

## Two representations in the repository

1. **Delivery/bundle snapshot:** the top-level HTML and JavaScript files are
   the files loaded by the reconstructed delivery chain.
2. **Webpack reconstruction:** `src/`, `dist/`, `webpack.config.js`, and
   `package.json` preserve a source/bundle reconstruction. The config creates a
   MIG-filter worker bundle and a main bundle, uses named module IDs, disables
   minification, and applies plugins to normalize missing-module guards.

The top-level `pe_main.js` is best understood as the later privilege-
escalation bundle, while `src/header.js`, `src/libs/**`, and the files loaded
through raw-loader imports expose its component structure. `dist/bundle.js` is
another generated representation, not a fourth stage.

## Entry-point flow

```text
index.html
  -> frame.html
     -> rce_loader.js
        -> version-selected rce_module(_18.6).js
        -> version-selected rce_worker(_18.6).js
           -> renderer/JSC primitive + native-call setup
           -> sbx0_main_18.4.js
              -> sbx1_main.js
                 -> pe_stage_1.js + pe_main.js
                    -> kernel KRW and post-exploitation framework
```

`rce_loader.js` uses the `iPhone OS` user-agent token to select its branches.
The comparison against strings such as `18,6` works because the parsed array is
coerced to a comma-separated string. The worker and loader communicate through
messages such as worker preparation, pointer-signing setup, native-call setup,
and completion/redirect. A separate set of short-lived workers uses
`OffscreenCanvas`/`createImageBitmap` as part of the renderer-side setup.

## Important distinctions between files

- `rce_worker.js` and `rce_worker_18.6.js` share much of the later native-call
  machinery, but their initial renderer memory-primitive construction differs.
  In particular, the 18.6 file contains `_aarw_main()` and `_make_rw()` and
  sets up stage-1/stage-2 primitives before announcing readiness.
- `rce_module.js` contains the general-path renderer attempt and device/offset
  tables. `rce_module_18.6.js` is only a stub in this snapshot; it should not be
  mistaken for the 18.6 implementation.
- `sbx0_main_18.4.js` is dominated by IPC/Mach-message helpers, WebProcess,
  GPU-process, and UI-process connection handling, and graphics/surface
  operations. Its role is the first sandbox transition, not kernel KRW.
- `sbx1_main.js` contains the second transition, a large set of graphics and
  native-call helpers, the `sbx1sbx1` race implementation, and `spawn_pe()`,
  which creates a `JSContext` for `pe_stage_1.js` and then `pe_main.js`.
- `pe_stage_1.js` defines the JavaScript-side `addrof`/`fakeobj`/read/write
  scaffolding and function-call support expected by the later payload. It is
  not the native DarkSword module.
- `pe_main.js` begins with the JavaScript kernel stage and then defines
  `DriverPostExpl`, `Chain`, `Offsets`, `Native`, `RemoteCall`, `TaskRop`,
  `Sandbox`, VM/task helpers, and `MigFilterBypass`.

## Kernel-stage correspondence

The first part of DarKSward's `pe_main.js` is closely aligned with Dopamine's
`DarkSword.m`: both are structured around physical-OOB access, IOSurface-backed
mappings, socket generation counts, a racing free/map thread, and a 32-byte
early socket KRW. This is the direct source-level bridge between the two
repositories.

ClearSword reaches a comparable architectural interface but is organized as a
standalone C implementation with a context structure and separate files for
sockets, surfaces, physical OOB, free-thread logic, KRW, and utilities. It is
more useful as a readability/maintainability reference than as evidence of the
renderer or sandbox stages.

## Explicitly excluded post-exploitation material

The reconstruction's `src/main.js` imports loader, file-downloader,
keychain-copier, Wi-Fi-dump, and iCloud-dumper modules and injects them into
system processes after kernel compromise. Those are payload behaviors, not
requirements of a native KRW test. They were not copied, built, analyzed for
improvement, or included in SwordLab. The presence of those imports is also a
reason not to treat `pe_main.js` as a clean kernel-only reference.

## Limitations of this analysis

- The repository is a reconstruction with generated and hand-edited layers;
  source names do not establish provenance or correctness by themselves.
- The loader's version branches and offset tables are not a complete support
  matrix.
- No renderer primitive, sandbox escape, kernel exploit, or post-exploitation
  step was run on a device.
- No conclusion is made about the identity, intent, or attribution of the
  original authors.
