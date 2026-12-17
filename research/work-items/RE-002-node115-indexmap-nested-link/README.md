# RE-002 · Nested and wide IndexMap lookups

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of three complete [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) FDEs with public indexmap 2.10.0 and hashbrown 0.15.2. All three now match unmasked, from 529 raw equal bytes to 567 relative to the original census. The ten fields pass, shifting them by eight changes 12 bytes and the ten alternate hash and find placements all fail.

The [typed probe](../RE-002-node115-indexmap-key-link/) preserved two failed predictions. Its frequency heuristic selected `0x3ee69c0` for both 205-byte callers. The new proof excludes all three complete measured bodies from the outside reference scan and selects a candidate by the operations performed by their callers. The earlier partial assignments remain fixed. For those two lookups the incremental change from partial status is eight bytes, four per lookup.

## Independent placements

1. Compile a map keyed by a direct 20-byte Hasher write, with another map inside the value. Test a second value layout made of 28 words. The emitted code contains all three unlinked caller sections, both competing 112-byte-stride find candidates, and the separate 256-byte-stride find template. The 371-byte inner hash, 244-byte inner lookup and 328-byte inner entry each have a unique complete matching fixed shape. Their respective addresses are `0x47172c0`, `0x3ed2d10`, `0x3ed64a0`.
2. Decode from outside unwind starts. Three disjoint FDEs call `0x47171f0` and two call `0x4717860`. They read offsets 56 and 64 using the returned pointer in RAX or its saved copy in RBX, then call the inner hash and lookup. This gives a nested-map layout against which to test the outer find candidates.
3. Only one outside sequence calls an outer hash and a candidate find, scales the resulting bucket index by 112 and reads offsets 56 and 64 from that element before the identified inner hash and entry. The FDE at `0x4483bb0` calls `0x4717440` and `0x3ee6af0`. At `0x4483d80` its bucket scale and subsequent two loads corroborate the nested layout. That resolves both prior ambiguities without using either tested operand.
4. The remaining 157-byte entry method at `0x4717720` has a separate caller at `0x3c18390` that first invokes the matching hash and find pair `0x4717440` and `0x3ee6280`. Immediately after the entry call it passes the same return storage to the method at `0x4717c50`, which scales the bucket index by 256 at `0x4717cf7`. This independently distinguishes the wide specialization.
5. Check all predictions against the compiler relocation layouts, earlier SHA-256 records and complete target bytes. The archived linked bytes and JSON retain field destinations, alternative displacements and all five outside nested consumers. The earlier erroneous frequency predictions remain in the original packet. No helper or application type is newly credited. The exact generic types, complete dependency and whole binary remain open.

## Replay

Use the [version packet procedure](../RE-002-node115-indexmap-version-link/README.md#replay) through its Cargo build. Repeat in a separate build root. Use the same directories, source archives and offline dependencies. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-nested-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
deps="$tmp/build/$target/release/deps"
mkdir -p "$tmp/nested"
dfile=$(grep -l 'indexmap-2.10.0/src' "$deps"/indexmap-*.d)
lib="$deps/lib$(basename "$dfile" .d).rlib"
rustc +1.95.0 --edition=2021 --target "$target" -L dependency="$tmp/build/release/deps" \
  --crate-name indexmap_nested -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
  --extern indexmap="$lib" -L dependency="$deps" --out-dir "$tmp/nested" "$packet/nested.rs"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$deps" "$tmp/nested"
```

## Wave 20 registration

The existing Wave 20 replay rejected these three registrations with
`registered Wave-20 windows differ from the merge plan`. Its fixed packet
list omitted the nested probe. The list now pins the code hash, three
windows and 567 bytes using the existing direct-field and prior-candidate
checks. Reproduce with
`python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify`.
