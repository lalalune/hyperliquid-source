# RE-002 #3929 — DequeMap placement replay

Foundation / rust-alloc, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Original packet d6ed0a74359e1ce966c13f28049ddd48ed04c6de,
Wave 3 integration bfc405618ae0c9da9dc2ce8cb209dc89e77e0906.

## Evidence

Run from the repository root with the FDE index present.

```sh
make index fde-index
sha256sum artifacts/node/115/hl-node
python3 tests/test_foundation_dequemap_variants_115.py -v
```

`before.log` records the failure on 0b77aa17e1652ebc341d2cbe7e65e028b027ce86.
The test assumed that the live pointer indexed the original archive. At ELF VA
[0x1da04d0, 0x1da053e), original windows.json record 10 uses bodies.bin
offset 110. Wave 3 comparison.json record 88 uses placed.bin offset 22631.
Both cover the same 110 bytes (.text file offset = VA − 0x1000).
The two witnesses 0x1888dd0 and 0x18991a0 agree on destinations
0x64df4a0 at +64 and +98 and 0x63f0a50 at +106. Encoding their signed
disp32 values at the new VA yields 104/110 equal bytes versus 92/110.
Only +26 and +34 remain masked. See the three byte strings in `after.log`.

The first line of `after.log` identifies the refreshed base tested with the
listed test SHA-256. All five tests passed with no skips. The original
68 FDEs retain all five four-byte PLT32/GOTPCREL fields, binding checks,
non-field corruption controls and 110 canonical comparisons. Of these 68,
41 still use the original source directly. For each of the other 27 the
test rebuilds from the original object using two unpromoted same-body
witnesses, checks the placed archive and compares to the ELF using only
surviving fields. The appended table reports raw equal bytes from
`compare` on each archive slice in original record order.

- 115 fields replayed, 20 surviving. Each replayed field failed comparison
  when bit zero of its first byte was flipped independently.
- 2,433 → 2,872 equal bytes over 2,942. 17 exact, 10 relocation-qualified
  only, zero unmatched. These reproduce existing placements.
- The last five lines record separate in-memory controls. On fresh copies of
  the registry row, substitute each archive's pointer index or source offset
  for the other's, then run the corresponding test. For 0x2931060 copy
  prior_candidate.relocations to the exact live row. All five raised assertions.

## Offline build limitation

```sh
p=research/work-items/RE-001-node115-foundation-dequemap-variants
d=work/dequemap3929
cargo +stable -V
rustc +stable -V
export CARGO_TARGET_DIR="$PWD/$d/target" RUSTFLAGS='-C save-temps'
cargo +stable build --manifest-path "$p/harness/Cargo.toml" --release --locked --offline
mkdir -p "$d/vendor"
for x in src/net-utils/vendor/libc-0.2.191 src/node115-consensus/vendor/shlex-2.0.1 src/node115-db/vendor/{cc-1.13.0,find-msvc-tools-0.1.17} src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc*; do
    ln -s "$PWD/$x" "$d/vendor/"
done
cargo +stable build --manifest-path "$p/harness/Cargo.toml" --release --locked --offline --config 'source.crates-io.replace-with="vendored"' --config 'source.vendored.directory="work/dequemap3929/vendor"'
```

Both attempts exited 101 on stable 1.97.1. The cache lacked tikv-jemallocator
and the repository vendor fallback lacked shlex checksum metadata. See
`build.log`. Checkout prefixes are removed from logs. Replay used the
committed rustc 1.95.0 object excerpts. A fresh pinned rebuild with the
locked crates remains for integration. Callee identity, original types and
whole-node equivalence remain open. No gate change.
