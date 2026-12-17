# RE-002 · Raw table drops with boxed values

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Ten existing [Wave 19](../RE-002-node115-unmined-crates-wave19-census/)
raw-table drop FDEs agree on all 3,650 bytes, up from 3,491.
All ten retain their original census identifiers.

## Observations and scope

The historical hashbrown drop template has 32-byte buckets and reads
a data pointer and a vtable pointer from their final 16 bytes. After
testing the first vtable word for a drop function, the code reads
the next two words for size and alignment. The cleanup path also
deallocates the boxed value.

An independent [library](table_lib.rs) asks Rust 1.95.0 for a
`std::collections::HashMap<TypeId, Box<dyn Any>, _>` drop function.
A [second crate](main.rs) selects the pinned jemallocator. ThinLTO
produces the same 365-byte unlinked body and all four relocation
fields as the historical template. Combining both sources in one
crate produces 334 bytes and a separate cleanup call. The
[comparison](linked-comparison.json) retains this negative result.

Every equal-length target FDE was searched, skipping only compiler
relocations during candidate discovery. The ten candidates coincide
with the Wave 19 cohort. Three compiler GOT references per function
resolve to the disjoint named `_rjem_sdallocx` helper via its unique
slot. The final compiler call resolves to the ELF PLT stub for
`_Unwind_Resume`. The [import resolver](../RE-002-node115-aurora-modexp-link/rebuild.py)
uses the named helper census and dynamic relocations independently of
the ten measured drop bodies.

The final comparison uses all bytes, with no masks. All 40 alternate
destinations, 40 shifts by eight and 3,650 individual one-bit changes
fail. The [field report](partial-comparison.json) has no unresolved
fields. The original key, trait object, exact hashbrown release and
source path remain unknown. The probe uses the standard library's
table implementation. This result does not identify the standalone
crate in the historical manifest or verify complete allocator behavior.

## Offline replay

Use the [IndexMap version procedure](../RE-002-node115-indexmap-version-link/README.md#replay)
through its locked build for the jemallocator rlib. Retain its variables
and repeat once per fresh root. The test uses Rust 1.95.0, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. No node or probe binary runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-dynamic-drop-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/map-registry.json"
deps="$tmp/build/$target/release/deps"
out="$tmp/rawdrop"
mkdir -p "$out/mono"
jem=$(echo "$deps"/libtikv_jemallocator-*.rlib)
rustc +1.95.0 --edition=2021 --target "$target" --crate-type rlib --crate-name table_lib \
  -C opt-level=3 -C overflow-checks=yes -C embed-bitcode=yes -C save-temps \
  --out-dir "$out" "$packet/table_lib.rs"
for layout in split mono; do
  if [ "$layout" = split ]; then
    set -- --extern table_lib="$out/libtable_lib.rlib" --out-dir "$out"
  else
    set -- --cfg monolith --out-dir "$out/mono"
  fi
  rustc +1.95.0 --edition=2021 --target "$target" --crate-name dyn_table \
    -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
    --extern tikv_jemallocator="$jem" -L dependency="$deps" "$@" "$packet/main.rs"
done
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps" "$out"
```

The [offline log](offline.log) records both replays.
