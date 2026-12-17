# RE-002 · JSON parser, error and escaping helpers

Static x86-64 comparison with Linux node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The unmodified [wave 7 harness](../RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact/Cargo.toml) builds `serde_json` 1.0.154. The search takes all 177 previously differing JSON windows whose source hashes match one of 56 compiler templates in this build, excluding the 1,278 [wave 20 B windows](../RE-002-node115-serde-json-shared-link/README.md) by registered ID. Earlier version labels remain intact. The same object body can occur in multiple crate versions.

| Outcome | FDEs | Original equal bytes | Final equal bytes | Compared bytes | Shifted control differences |
| --- | ---: | ---: | ---: | ---: | ---: |
| Complete with direct evidence | 16 | 1,871 | 2,167 | 2,167 | 81 |
| Complete using one or more trials | 53 | 16,866 | 18,024 | 18,024 | 312 |
| Partial | 105 | 51,958 | 54,494 | 56,238 | 736 |

The three remaining FDEs have no accepted placements. The raw compiler code for each changed FDE is stored in the corresponding binary archive after placement, with offsets and hashes in the accompanying JSON. All complete code comparisons use zero normalization. The 16 direct matches include 13 `Error::custom` specializations and the `Error::io`, `Error::syntax` and `ErrorImpl` drop functions at `0x5c54780`, `0x5c54800` and `0x5c548e0`. The trial group includes number skipping, end-of-sequence checks, escaped string output and JSON error position handling.

## Evidence and limits

* Verify each original source hash, full compiler section and target unwind extent. Build the direct reference set using named imports, single compatible call destinations, constants, dynamic GOT entries and prior complete allocation dispatch evidence. Disambiguate the two 19-byte allocation error wrappers using the independently placed `alloc::alloc::handle_alloc_error` at `0x141e251`. The helper search compares code outside the helper's own relocations and uses unique dynamic slots where required.
* Classify every ambiguous placement as a trial. Duplicate helpers and literals use decoded references outside all measured functions. For local JSON deserializer copies within 64 KiB use the nearest qualified FDE. For paired serializer messages and locations check adjacent external LEAs. Verify expected-value vtables against compiler layout, dynamic method pointers and their formatter's separate literal reference.
* Recheck the overflow census's compiled caller-independent reader bodies at `0x5c56b60`, `0x5c56dd0` and `0x5c572b0`. Their dynamic slots are `0x64e08f8`, `0x64e1328` and `0x64e4ce0`. Use the corresponding method stems as trials because concrete reader specializations can differ for equal caller bytes.
* The 1.0.154 reader hunk at lines 448–457 equals lines 421–430 of checksum-pinned 1.0.140. The peek, discard and raw-buffer references also have independently verified source hunks. Find the single common reader function at `0x5c56920` through four checked source locations, overflow references and call order. Identify ten `peek_error` and eleven `error` candidates through this function, the `Error::syntax` slot, the extra peek overflow guard, named ErrorCode drops and unwind and cleanup edges. The report lists each qualified candidate. These helpers are outside the measured caller set. Their rebuilt bodies still differ, including a 207-byte inlined peek path versus 102-byte candidates. The reader support and wrapper addresses carry no independent code credit.
* Freeze each destination before checking the four-byte signed displacement. Of 1,572 fields, 597 direct and 506 trial placements agree. The complete rows contain 194 direct and 191 trial placements. Adding eight to each accepted address breaks every checked field. Of 469 open fields, 168 have a rejected prediction. Their predicted bytes are retained. The 51 superseded choices record 42 misses and nine earlier agreements. Those earlier choices are excluded from the final totals. The three unchanged rows remain in `untouched`.
* The closest six partials each differ in three bytes, with IDs ending in `1d77970`, `1dbb170`, `3f4ada0`, `5c51120`, `5c53ad0` and `5c53be0`. Remaining evidence gaps include mixed parser specializations, data and location aliases, callbacks and whole helper code. No complete crate, original dependency graph or whole-ELF claim follows.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Capstone 5.0.7, Rust 1.95.0, the locked harness and the cached 1.0.140 and 1.0.154 JSON archives. Repeat from a second empty build root to check determinism. No built harness or captured executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-serde-json-helper-link
source=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show a205a599e1880e5efa496af2209dd2cd450ad490:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --target "$target" --target-dir "$tmp/build" --manifest-path "$source/Cargo.toml"
python3 -B "$packet/rebuild.py" "$tmp/build/$target/release/deps" "$tmp/registry.json"
```
