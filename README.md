<p align="center"><strong>ByTrader</strong> &bull; binary differ + patcher &bull; one file, any format &bull; no dependencies</p>

---

ByTrader creates a small `.bytr` instruction file from two states of a file or
a folder and applies it somewhere else — the same idea as Google Play's app
diffs or `git pull`: **download the difference, not the whole thing**.

It works on any bytes (exe, pdf, pck, 7z, whatever), it never patches
anything whose hash does not match, and it is a single dependency-free
static binary for Windows and Linux.

## Usage

```bash
# create an upgrade delta for one file
bytrader credeo base v1.2.8 "game.exe" target v1.2.9 "game.exe" result "out/" compress

# create a folder delta (up is the default; down = downgrade, bi = both)
bytrader credef up base "v1.0" target "v1.1" target "v1.2" result "patches/" compress

# apply
bytrader update "game.exe" patch "game_1723456.bytr"
bytrader downgrade "v1.2" patch "patches.bytr"

# inspect (versions, sizes, hashes, delta sizes)
bytrader info "file.bytr"
bytrader file.bytr
bytrader help
```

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

or plain: `g++ -std=c++17 -O2 -DZ7_ST -Isrc -Isrc/lzma src/main.cpp src/bytr.cpp src/bytr2.cpp src/sha256.cpp src/delta.cpp src/lzma2.cpp src/lzma/*.c -o bytrader`
(LZMA SDK C files compile as C; the SDK is public domain, this repo is MIT.)

## License

MIT. The vendored LZMA SDK is public domain.
