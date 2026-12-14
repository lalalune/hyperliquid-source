# RE-002 · Recursive insertions in four collection censuses

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Original packet | Existing rust-alloc FDEs | Final equal bytes |
| --- | ---: | ---: |
| [Wave 12](../RE-002-node115-collections-monomorph-census/) | 6 | 15,306 |
| [BTree layouts](../RE-002-node115-btree-layout-census/) | 7 | 17,329 |
| [Wave 20](../RE-002-node115-wave20-sysroot-mono-census/) | 2 | 5,684 |
| [Accumulator](../RE-001-node115-foundation-accumulator/) | 1 | 3,758 |
| Total | 16 | 42,077 |

The [replay](rebuild.py) verifies the four archives, each interval,
each compiler section before linking and every relocation offset,
kind, width and addend. It reconstructs the six previous
[peer placements](../RE-002-node115-collections-peer-relocations/),
including their rejected trials and mismatch offsets. The registry
started with 40,034 equal bytes across these intervals.

The [layout probe](node_layout.rs) emits the four sections needed
by the BTree and Wave 20 records. The set key types are `[u32; 1]`
and `[u64; 6]`. The map pairs are `(String, [u8; 4])` and
`(u64, [u8; 21])`. Three alternatives have the same code lengths.
Substituting a scalar u32 for the one-element array or the four-byte
value, or an array for the u64 key, fails at all corresponding
sites even when compiler displacements are ignored. The scalar
set does occur at three other compatible starts. The types here
serve as layout representatives. Private type identities remain open.

The compiler output has 39,318 equal bytes. Direct placements raise
that to 41,281. The [split search](../RE-002-node115-hashbrown-residual-cleanup-splits-link/)
tests 120 complete placements for each of the first fifteen bodies.
At `0x4c831d0` it tests 10 message anchors, 10 location anchors,
68 candidates for one cleanup symbol and five for another,
giving 34,000 trials. Repeated references to one function must
agree. Each interval has one digest match. All 692 fields are
accounted for. Final comparison uses no masks. The [report](linked-comparison.json)
records the complete trial sequence digests, 2,486 rejected
destinations and 42,077 rejected bit flips. The search uses target
hashes and leaves separate helpers and whole-library identity open.

## Offline replay

Use Rust 1.95.0, Linux x86-64, Python 3.14, pyelftools 0.33 and
Capstone 5.0.7. Run with two fresh roots to reproduce both
[offline comparisons](offline.log). The accumulator inputs here
reuse the two independent Foundation builds. No captured binary or
probe executable is run.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collection-splits-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/collection-splits.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
coll=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$coll/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
mkdir -p "$tmp/layout"
rustc +1.95.0 --edition=2024 --crate-name node_layout -C opt-level=3 \
    -C overflow-checks=yes -C lto=thin --out-dir "$tmp/layout" \
    --extern tikv_jemallocator="$deps/libtikv_jemallocator-11ee95261cac9772.rlib" \
    -L dependency="$deps" "$packet/node_layout.rs" -C codegen-units=16 \
    --emit=obj -C symbol-mangling-version=v0
p=research/work-items/RE-001-node115-foundation-map-helpers
ac=research/work-items/RE-001-node115-foundation-accumulator
CARGO_TARGET_DIR="$tmp/map" cargo +1.95.0 rustc -j 2 --bin map-probe \
    --manifest-path "$p/Cargo.toml" --release --offline --locked \
    -- --emit=obj,link -C save-temps
bash "$ac/build.sh" "$tmp/map/release/deps" "$tmp/ordered"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp" "$tmp/ordered/16"
```

## Wave 20 replay

RE-002 registration of the two 2,842-byte recursive insertions at
`0x1ca8e10` and `0x4c7e0d0` blocked `consolidate.py --verify` with
`registered Wave-20 windows differ from the merge plan`. The plan replayed
the original compiler members with unresolved calls. It had no placement
for these two rows. The replay now authenticates the comparison and the
42,077-byte archive, checks both prior members and consumes only the two
Wave 20 results. The other fourteen functions remain outside that plan.
