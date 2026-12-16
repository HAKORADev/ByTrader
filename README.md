<p align="center"><img src="assets/logo_256.png" width="120" alt="ByTrader"></p>

# ByTrader

Binary differ and patcher for Windows and Linux. Give it two versions of a
file or a folder, it writes a small `.bytr` patch; give the patch and the
old version to the tool on another machine, and it produces the new version.
Users download the difference instead of the whole build.

One static executable, no dependencies, MIT licensed. Works on any file
type — executables, archives, game data, whatever.

## Usage

```bash
# create a patch from an old and a new file
bytrader credeo bi base v1.2.8 "game.exe" target v1.2.9 "game.exe" result "out/" compress

# or from an old and a new folder (add more targets for chains)
bytrader credef up base "v1.0" target "v1.1" target "v1.2" result "patches/" compress

# apply a patch
bytrader update "game.exe" patch "game_1723456.bytr"

# or just run it next to the target (see drop mode below)
bytrader "game_1723456.bytr"
bytrader check "game_1723456.bytr"     # validate without writing
bytrader info "game_1723456.bytr"      # versions, sizes, hashes
```

## Drop mode

Put `bytrader.exe` in the app folder (or anywhere inside it) and drop a
`.bytr` file onto it, or run `bytrader patch.bytr`. The tool finds what to
patch, checks it, applies, and reports.

Everything is decided by SHA-256, not by names:

- each `.bytr` records the hash of every state it was built from
- a file or folder is only patched when its content hashes to one of those
  states; anything else is refused
- if the target was renamed or moved, it is still found by its content and
  the report says so — but only when you ask for it: end the command with
  `force` (see below)
- if the target is already at the newest recorded version, nothing happens
- if the target sits at an intermediate version, it is stepped back to the
  base first (when the patch carries a downgrade delta)
- several copies of the same content under one root are reported as
  ambiguous rather than guessed at

## The force keyword

Content matching is opt-in. A patch against a renamed or moved target is
refused by default, with a hint; run the same command again with `force`
at the end and the match is allowed:

```bash
bytrader "patch.bytr" root "D:\Games\MyGame" force
```

## settings.ini

An exe installed in `Program Files\ByTrader` (or `/opt/ByTrader`,
`/usr/local/ByTrader` — folder name matched case-insensitively) is
recognized as the install home and auto-generates a commented
`settings.ini` next to itself once. Install folders are usually not
writable by normal users (Program Files needs elevation, /opt is
root-owned); in that case the file is written to the user config folder
instead (`%APPDATA%\ByTrader\settings.ini` on Windows,
`~/.config/bytrader/settings.ini` on Linux) and read from there
automatically — an installed copy always ends up with a settings.ini.
Portable copies never create one, but a hand-written `settings.ini` is
read wherever the exe lives (one next to the exe wins over the config
folder). Keys:

```ini
force = off           ; on = content matching without the force keyword
compress = off        ; on = created patches are LZMA2-compressed by default
results_folder =      ; default output folder for created patches
```

Discovery never walks Program Files (either variant) or its own home
folder, so installing bytrader itself does not put system trees on the
scan path. The Windows build is 64-bit only.

If nothing resolves (for example the tool sits in Program Files), it asks
for the folder in the terminal instead of scanning quietly. Scripts and the
C API never see that prompt — they get an error they can handle.

## The .bytr format

Patches are LZMA2-compressed delta instructions. Every state is identified
by its SHA-256, and every write goes to a temp file that is hash-verified
before it replaces the original, so a failed patch never touches your data.
Folder patches walk the manifest: files with recognized hashes are patched,
missing ones restored, extra files left alone and reported. The format has
been stable since 1.0; older patches apply identically.

## GPU

On machines with an NVIDIA driver, folder-manifest hashing and content
discovery run on the GPU (a batched SHA-256 kernel shipped inside the
executable — no CUDA toolkit is needed, only the driver). Every run
prints one status line with the device and VRAM used. Machines without a
driver use the CPU pool and say nothing; `bytrader gpu` reports what is
available either way.

## Embedding

The engine also builds as a static library with a plain C API, so a
launcher or installer can apply updates itself. See
[LIBRARY.md](LIBRARY.md) and `examples/hello_bytrader.c`.

## Building

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Cross-compiling for Windows works with any mingw-w64 toolchain; the
Windows build is fully static. Large files are applied in streaming mode
with chunk sizes based on free RAM, so memory use stays bounded
regardless of file size.

## License

MIT. The vendored LZMA SDK is public domain.
