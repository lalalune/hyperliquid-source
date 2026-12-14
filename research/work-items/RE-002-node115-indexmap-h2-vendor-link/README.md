# RE-002 · h2 IndexMap methods in Wave 5

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 5 h2 archive](../RE-002-node115-rust-vendor-wave5-census/w5_rlib_exact/)
contains five complete compiler bodies for insertion, removal, lookup,
entry construction and unique insertion. A focused build of h2 0.3.26
changes Rust symbol suffixes and the member hash. The original names,
fresh names, exact body hashes and relocation layouts are checked and
retained in the [report](linked-comparison.json).

The five raw bodies match 4,369 bytes. Direct external slots and
imports raise agreement to 4,513 bytes. All 79 transfers reproduce
4,685 bytes with no masks.

## Data and code placement

Exclude all five measured FDEs. The only unused contiguous block
containing all 16 source coordinates starts at 0x641c660. The
compiler uses IndexMap 2.7.1. The measured coordinates agree with
2.10.0 on the two previously surveyed core expressions. In
`src/map.rs` both releases have the same eight lines around the
entry lookup at 716 and 762 respectively. Check this directly from
both public source archives. The single unused copy of the removal
message supplies the literal address.

Use [outside panic transfers](../RE-002-node115-indexmap-wave21-erase-link/)
for the unresolved rlib symbols, verifying each reference against
its disjoint caller. The nearest compatible reserve, try-reserve
and growth helpers all call 0x179c6c0. The growth slot has an
adjacent 1,953-byte rehash helper. Their addresses place both
insertion callers. The 233-byte finish and 1,953-byte rehash
variants differ from the compiler's 175- and 1,995-byte helpers.
Neither helper receives credit. The original lock graph and exact
IndexMap version remain open.

All 600 alternative destinations, 79 shifted displacements and
4,685 individual bit changes fail.

## Required source archives

Set `sources` to an offline crate cache containing
`indexmap-2.7.1.crate` and `indexmap-2.10.0.crate`. The script
checks the release digests before reading either source. Use GNU
`ar` for the fresh h2 archive.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-h2-vendor-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w5_rlib_exact-indexmap.XXXXXXXX")
git show d64240cf7f95109830ddee512d71fd7e3526bfe9:research/byte-windows.json > "$tmp/registry.json"
target=x86_64-unknown-linux-gnu
wave=research/work-items/RE-002-node115-rust-vendor-wave5-census
cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/w5_rlib_exact/Cargo.toml" -p h2 \
    --target-dir "$tmp/w5_rlib_exact" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp" "$sources"
```

The [offline log](offline.log) records both replays.
