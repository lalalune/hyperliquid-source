# RE-002 #3929 · Foundation JSON entry replay

Linux x86-64 #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Base `63efc7e9975c43f81a16594e2db8437f2470d164`. The original 184-row packet
at `04fc27fbf0b95f73774c1d3a47e7c24d00f2a459` and Wave 3 integration
at `bfc405618ae0c9da9dc2ce8cb209dc89e77e0906` use separate record indices.

At ELF VA `0x2594670..0x25947ca`, the old assertion compared Wave 3
`comparison.json` row 205 with `windows.json` row 6, stopping the replay.
The original compiler slice starts at 2081 in `bodies.bin` (323/346 raw).
The active slice starts at 60118 in `placed.bin` (342/346 raw). Five fields
were placed. Only the call displacement at +265 to `0x2524320` remains
masked. See [offline.log](offline.log) for the six instructions, hashes and
before/after runs. Checkout prefixes removed.

## Replay from repository root

```sh
make index fde-index
p=research/work-items/RE-001-node115-foundation-json-entry-variants
w=research/work-items/RE-001-i3906-foundation-relocations-wave3
(cd "$p" && sha256sum -c MANIFEST.sha256)
(cd "$w" && sha256sum -c MANIFEST.sha256)
python3 tests/test_foundation_json_entry_variants_115.py -v
```

Match by ID within the shard. Check all original pointers, including 74
`prior_candidate` rows and 110 still active. All 184 archived rustc 1.95.0
windows qualify with six four-byte PC-relative fields each (59,964/64,093 raw
bytes). Decode all 1,104 destinations with signed disp32 plus field VA minus
addend. Five per row bind to the canonical group. The sixth hits a .text FDE
start. For the 74 upgrades, 346 placements agree with 32 distinct witness
starts. Restoring just those fields recovers the exact original slices.
98 fields remain masked across those rows (66 × 1, 4 × 3, 4 × 5).
Their raw comparison goes from 24,166 to 25,444 of 25,820 bytes. Across the
active set, 184 normalized-only, zero raw-equal, zero unmatched. No new credit.

Each original rejects a non-field flip. Additional in-memory controls reran
`test_recompare_bindings_and_negative_control` separately with original index
205, active index 6, active offset 2081, original path set to the placed
archive, final or collect destination incremented by one, and first witness
start incremented by one. All failed and the restored replay passed.

## Independent stable build limitation

```sh
p=research/work-items/RE-001-node115-foundation-json-entry-variants
export CARGO_TARGET_DIR="$PWD/work/3929/target" CARGO_HOME="$PWD/work/3929/empty" CARGO_BUILD_JOBS=3
export RUSTFLAGS="-Crelocation-model=pie --remap-path-prefix=$PWD/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +stable -V
rustc +stable -V
for mode in base optimized; do
    flags=()
    if [ "$mode" = optimized ]; then flags+=('-Cpasses=default<O3>'); fi
    echo "$mode"
    cargo +stable rustc --manifest-path "$p/Cargo.toml" --locked --offline --lib --release -- --emit=obj "${flags[@]}"
    mv "$CARGO_TARGET_DIR"/release/deps/json_entry_variants-*.o work/3929/"$mode".o
done
```

Both builds succeeded. Using the parent `build.py` function `obj_functions`
with stable symbol suffix `json_entry_variants[0-9]+entry[0-9]+$`, group by
decimal stride and mode. None of the 48 bodies per mode matched its archived
bytes. All 184 same-stride target extents differed in each mode. No truncation
or padding. Pinned 1.95.0 regeneration remains for integration. FDE starts
alone cannot identify the 180 distinct collect callees or the original value
types. Next compare pinned objects and relocations with the archives.
