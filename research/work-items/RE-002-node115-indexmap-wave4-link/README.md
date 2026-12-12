# RE-002 · Interleaved IndexMap lookups

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static reconstruction across the [Wave 4](../RE-002-node115-thinlto-wave4-census/) and [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) censuses, using the [indexmap 2.10.0 comparison harness](../RE-002-node115-indexmap-version-link/). The published crates retain their original licenses. The independent Rust probe is an offline layout test.

| Cohort | Complete FDEs | Bytes | Additional raw equal bytes |
| --- | ---: | ---: | ---: |
| Wave 4 IndexMapCore get_index_of | 5 | 1,220 | 160 |
| Wave 4 hashbrown find | 2 | 600 | 64 |
| Wave 20 IndexMap get_index_of | 1 | 89 | 6 |

All 1,909 bytes agree without masks. There are 58 independent placements, zero trials and zero partials. Shifting each destination by eight changes 58 bytes. All 30 alternate displacements fail. The earlier Wave 4 candidates include indexmap 2.5.0 and hashbrown 0.14.5. The new source reproduces the exact unlinked bodies and relocation layouts with indexmap 2.10.0 and hashbrown 0.15.2. Those aliases demonstrate why unlinked body identity alone does not identify a release.

## Independent evidence

* Recover all five 244-byte and both 300-byte sections from the pinned Wave 4 records and raw source archive. Require complete FDE extents and the exact original unlinked digest on the newly compiled sections. Exclude all eight measured FDEs and all Wave 20 IndexMap and hashbrown bodies before using outside references. Resolve panic helper GOT slots independently and use the [vendor descriptor groups](../RE-002-node115-hashbrown-raw-link/) for all locations.
* Each 244-byte lookup is bracketed by two disjoint functions agreeing on hashbrown line 1886. For the two 300-byte finds the following reference disagrees at a code group boundary. Require an additional direct caller for each find. Callers `0x3ed5120` and `0x3ed5ab0` each corroborate the descriptor cluster of the preceding lookup. Keep the contrary following reference.
* Two source specializations share the 89-byte caller shape. Keep the incompatible callee digest and test the 24-byte-stride lookup specialization. The first call has one compatible 371-byte hash helper. The second has three compatible 244-byte targets.
* In the sole outside caller of `0x47166d0`, FDE `0x3c09590`, the map argument is offset 72 from a common base. It also uses the same hash helper for maps at offsets 144 and 216 and pairs those with `0x3ed2280` and `0x3ed2b10`. Search the disjoint callers of the three candidates for the same three-map layout. In `0x3c00da0` the latter two calls use the same offsets and the map at 72 selects `0x3ed2180`. The report records the address calculations and all direct-call sites. No measured operand chooses any destination.

The compiled caller and table shapes suffice for these placements. The original generic types, other Wave 4 code and full node identity remain open.

## Replay

Use the [version packet procedure](../RE-002-node115-indexmap-version-link/README.md#replay) through its Cargo build. Repeat in a separate build root. Use the same directories, source archives and offline dependencies. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave4-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
deps="$tmp/build/$target/release/deps"
mkdir -p "$tmp/four"
dfile=$(grep -l 'indexmap-2.10.0/src' "$deps"/indexmap-*.d)
lib="$deps/lib$(basename "$dfile" .d).rlib"
rustc +1.95.0 --edition=2021 --target "$target" -L dependency="$tmp/build/release/deps" \
  --crate-name indexmap_four -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
  --extern indexmap="$lib" -L dependency="$deps" --out-dir "$tmp/four" "$packet/probe.rs"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$deps" "$tmp/four"
```

## Wave 20 registration

The fixed Wave 20 plan rejected the newly placed 89-byte lookup at
`0x47166d0` with `registered Wave-20 windows differ from the merge plan`.
Its replay now pins the 1,909-byte archive and checks the single Wave 20
caller with the existing direct-field and prior-candidate checks.
The seven Wave 4 records remain outside that plan. Reproduce with
`python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify`.
