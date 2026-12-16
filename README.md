<p align="center">
  <img src="assets/logo_256.png" alt="ByTrader logo" width="150"/>
</p>

<h1 align="center">ByTrader</h1>

<p align="center">
  <strong>one .bytr &bull; any format &bull; hash-gated &bull; no dependencies</strong><br/>
  Binary differ + patcher: download the difference, not the whole thing.
  The file icon <em>is</em> the mark, so a .bytr never shows a blank-exe placeholder.
</p>

---

ByTrader creates a small `.bytr` instruction file from two states of a file or
a folder and applies it somewhere else — the same idea as Google Play's app
diffs or `git pull`: **download the difference, not the whole thing**.

It works on any bytes (exe, pdf, pck, 7z, whatever), it never patches
anything whose hash does not match, and it is a single dependency-free
static binary for Windows and Linux.

**1.1 highlights** — path-carrying v2 patches (the full origin path rides
along as a hint; the SHA-256 still decides), Program-Files-aware drop mode
(searches the install folder for the target, then *asks* in the terminal for
the folder — paste it, drag it, done), multi-core hashing on every core, a
streaming applier for big files (RAM = ops + one chunk, never the whole
file), chunk sizes chosen from **free RAM** at runtime, and a driver-only
CUDA hashing path for NVIDIA machines (PTX loaded at runtime — no toolkit
required; every detected GPU is used; falls back to the CPU pool cleanly).

## Usage

```bash
# create an upgrade delta for one file
bytrader credeo base v1.2.8 "game.exe" target v1.2.9 "game.exe" result "out/" compress

# create a folder delta (up is the default; down = downgrade, bi = both)
bytrader credef up base "v1.0" target "v1.1" target "v1.2" result "patches/" compress

# apply
bytrader update "game.exe" patch "game_1723456.bytr"
bytrader downgrade "v1.2" patch "patches.bytr"

# auto / drop mode — also what happens when you drop a .bytr onto
# bytrader.exe in Explorer
bytrader "game_1723456.bytr"          # resolves the target under the folder
                                     # bytrader itself lives in, validates by
                                     # hash, applies, skips if already latest
bytrader check "game_1723456.bytr"    # same, but nothing is written
bytrader "patch.bytr" root "C:/Games/MyGame"   # search a specific folder

# inspect (versions, sizes, hashes, delta sizes)
bytrader info "file.bytr"
bytrader help
```

## Drop / auto mode

Put `bytrader.exe` anywhere inside the app folder (root or a subfolder),
drop a `.bytr` patch on it (or run `bytrader patch.bytr`), and it:

1. resolves what to patch under the folder bytrader lives in — recorded
   names first, then a name scan, then the folder bytrader sits in itself
2. validates every candidate **by SHA-256** before touching anything —
   names are hints, the hash decides
3. applies the patch, or skips cleanly when the target is already at the
   newest recorded version; intermediate states are stepped back to the
   base first (when the patch carries a downgrade delta)
4. errors clearly when nothing matches: not found, content mismatch, or
   ambiguous matches are reported, never guessed

Library users get the same behavior from C: see `include/bytrader.h` and
[LIBRARY.md](LIBRARY.md) (`bt_apply_auto`).

## The .bytr format

- SHA-256 of every state and every file — **a delta refuses to patch a
  mismatched thing** (wrong file, wrong version, partial state)
- multi-target: many targets from one base in one `.bytr`; the tool knows
  by hash what you have and what it can become
- `up` / `down` / `bi` directions; `update` picks the newest target,
  `target "ver"` selects one explicitly
- folder mode walks names + counts + hashes: files with recognized hashes
  are patched, missing ones restored, extra files are left alone
- payloads are LZMA2 `-9` compressed (the SDK source is vendored — no
  external tools are ever called)
- patching writes to a temp file, verifies the hash, then swaps — a failed
  patch never touches your original

## Build

```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBYTR_STATIC=ON
cmake --build build
```

That also builds `libbytrader_core.a` (the embeddable static library with
the C API from `include/bytrader.h`). Windows cross build:
`x86_64-w64-mingw32-cmake -S . -B build-win ...` or compile `src/lzma/*.c`
with a C compiler and the rest with `x86_64-w64-mingw32-g++` (see the
`-static` option in CMakeLists.txt).

## License

MIT. The vendored LZMA SDK is public domain.
