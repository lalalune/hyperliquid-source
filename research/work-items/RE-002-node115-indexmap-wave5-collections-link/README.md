# RE-002 · Wave 5 map and raw table methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [collections probe](../RE-002-node115-rust-vendor-wave5-census/w5_alloc_collections/)
contributes six partial windows on the baseline. Thirteen complete
windows are excluded. The [report](linked-comparison.json) preserves
the compiler bodies by digest, names before and after rebuilding, and
the relocation decisions. Starting at 3,124 matching bytes, direct
placements give 3,352. Resolving every field gives 3,535 bytes across
the six complete FDEs, with no masks.

## Placement

* Use the nearest disjoint raw-table location to locate the panic
  coordinates and identical empty tables. All 62 candidate 32-byte
  descriptors have one relocation to sixteen 0xff bytes. The first
  and second loads use addends of 12 and −4 respectively.
* The nearest external message alone fails five fields. Pair each
  outside literal with the following panic descriptor. When that
  descriptor has no external reference, the sole unused overflow
  copy is at 0x4671af. The nearest unused unreachable message ends
  where the paired overflow string starts at 0x7be711. Retain the
  failed nearest addresses and all other candidate controls.
* The bucket clone's six table entries point inside its own .text
  section. Compiler addends produce a single matching jump table at
  0x469a54. Its outside caller shares the 424-byte recursive clone
  with the unique 723-byte vector clone. The local 424-byte helper
  itself fails the independent source comparison.
* Use the nearest compatible direct cleanup or rehash callee. For
  swap removal the compiler's 365-byte find helper has no match.
  Only 0x3ee6620 among nearby table probes has the caller's 32-byte
  stride. Its 284-byte body remains outside this result.

All 830 alternative destinations, 104 shifted displacements and
3,535 individual bit changes fail. These are bounded placements.
The original dependency graph, unmatched helpers and whole ELF
remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave5-collections-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w5_alloc_collections-indexmap.XXXXXXXX")
git show d64240cf7f95109830ddee512d71fd7e3526bfe9:research/byte-windows.json > "$tmp/registry.json"
target=x86_64-unknown-linux-gnu
wave=research/work-items/RE-002-node115-rust-vendor-wave5-census
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/w5_alloc_collections/Cargo.toml" \
    --target-dir "$tmp/w5_alloc_collections" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

The [offline log](offline.log) records both replays.
