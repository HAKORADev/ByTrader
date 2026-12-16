# LIBRARY.md — embedding ByTrader

ByTrader is also a small static library (`bytrader_core`) with a plain C
API, so a launcher, installer, game, or script host can apply `.bytr`
updates itself, with the same hash-gated, skip-if-latest behavior as the
CLI's drop mode.

## What you ship

- `bytrader.exe` / `bytrader` — the standalone tool (drop mode included)
- `libbytrader_core.a` / `.lib` + `bytrader.h` — the embeddable library
- your `.bytr` patch files (built once with `credeo`/`credef`)

Layout that makes drop mode work with zero code:

```
MyGame/                 <- your app folder (bytrader lives anywhere inside)
  bytrader.exe
  MyGame.exe            <- what a file-patch targets
  ...
patches/                <- your .bytr files, named however you like
```

Users drop `patches/foo.bytr` onto `bytrader.exe`. The `.bytr` records
every state's SHA-256, so the tool knows whether the app is at the base
(patch it), an intermediate version (step back, then forward), or the
newest target (skip) — and refuses anything else.

## C API

```c
#include <bytrader.h>

bt_auto_result r;
int rc = bt_apply_auto("patches/mygame_1.2.9.bytr",
                       NULL,      /* NULL = folder of the running binary */
                       0,         /* 0 = apply, 1 = validate only        */
                       &r);
if (rc != 0 || !r.ok) {
    fprintf(stderr, "update failed: %s\n", r.error);
} else if (r.already_latest) {
    printf("already up to date\n");
} else {
    printf("updated %s -> %s (%d files)\n", r.from_ver, r.to_ver, r.written);
}
```

`bt_apply_auto` never throws and always fills `out` (ok=0 + `error[]` on
failure). `root_dir` overrides where targets are resolved; NULL/"" uses the
folder of the running binary (a DLL-hosted caller should pass its own app
folder explicitly).

## Linking

```bash
# Linux
cc my_updater.c -lbytrader_core -lstdc++ -lm
# Windows (mingw), fully static
x86_64-w64-mingw32-gcc my_updater.c -lbytrader_core -static -o updater.exe
```

The core is C++17 inside (filesystem, LZMA2) but the surface is C — any
language with a C FFI can call it. A working consumer lives in
`examples/hello_bytrader.c`.

## CLI from other tools

Shelling out works the same way:

```
bytrader "patch.bytr"               exit 0 = applied or already latest
bytrader check "patch.bytr"         validate only, never writes
bytrader "patch.bytr" root "dir"    search a specific folder
```

Exit codes: 0 success (patched or already latest), 1 error (message on
stderr).

## Semantics guaranteed by the format

- nothing is written unless the local content hash matches a recorded state
- a renamed or moved target is found by content only when it is opted in —
  the CLI needs the `force` keyword (or `force = on` in settings.ini, which
  library callers can ship next to their own executable); the C API stays
  name-based and refuses otherwise
- patching goes to a temp file, the result hash is verified, then it swaps —
  a failed patch never corrupts the original
- folder patches only touch recognized files; extras are reported, never
  deleted blindly
- the format is unchanged since 1.0 (v2 patches only add a path hint):
  patches built by older ByTrader releases apply identically
