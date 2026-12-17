# RE-002 · One reserve binding for six JSON callers

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static analysis. This packet resolves the final 13 trial placements in four [reader](../RE-002-node115-serde-json-reader-link/README.md) and two [formatter](../RE-002-node115-serde-json-seq-link/README.md) records. Their earlier trial outputs already matched. The earlier negative results remain unchanged.

| Registered starts (hex) | Before equal | Earlier direct only | New direct equal |
| --- | ---: | ---: | ---: |
| 5c53e70, 5c55bc0 | 206 | 212 | 216 |
| 5c56110, 5c56b60, 5c56f10, 5c572b0 | 3,189 | 3,359 | 3,381 |

All six complete FDEs and 3,597 bytes match unmasked. The gain is 202 raw equal bytes against the original registry and 26 beyond previously direct fields. No new body or byte count is additive to the earlier trial-inclusive totals. All 69 direct fields agree. The partial archive is empty.

## Independent assignment

1. Rebuild the overflow census's unmodified `serde_json` 1.0.140 library. Its one global `RawVecInner::do_reserve_and_handle` definition has 35 complete compatible target FDEs after excluding its own typed relocation bytes. The four reader and two formatter templates refer to this identical external symbol.
2. One other section, `Deserializer::deserialize_raw_value`, has only one compatible complete FDE at 0x5c51d70. Check its previously registered length and both hashes. Its two reads through the `SliceRead::ignore_str` GOT slot independently resolve to the sole matching reader at 0x5c56dd0. The branch at field offset 879 in this outside caller identifies reserve at 0x5c57df0. Check that helper against its source section and the already exact registry record `node115-coll-w12-5c57df0`.
3. Between the two unique outside anchors there are precisely two matching `Write::write_char` callers, at 0x5c53d60 and 0x5c55ab0. The source archive has two copies. For each, apply only the shared reserve binding to reproduce the entire 270-byte body, then require its immediate aligned FDE neighbor to match the compiler's adjacent `write_str` section. Both 108-byte neighbors equal the earlier wave 14 unresolved bytes. This is a compatible formatting implementation. The bytes alone cannot distinguish a concrete serializer from other writers. None of the outside anchors receives new coverage.
4. Use the [reader packet](../RE-002-node115-serde-json-reader-link/rebuild.py) logic to rebuild the remaining references from imports, error layouts and the contiguous source descriptor run. Freeze every assignment independently of the disputed caller operands and previous trial predictions. Require the old records only for the overlap and change accounting. Apply little-endian signed `S+A-P` to complete compiler output. No nearest-call search is used to select the reserve binding.
5. Moving every destination by eight bytes breaks all 69 fields and changes 70 bytes. Substituting the closest different compatible reserve body at 0x5c415c0 fails all 13 calls, differing in 52 bytes. The comparison retains those predictions. No claim of exact crate version, original build layout or full dependency equivalence follows.

## Offline replay

Rust 1.95.0, GNU ar, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Repeat with separate build directories. No captured node or generated executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-serde-json-reserve-link
vendor=research/work-items/RE-002-node115-vendor-overflow-census/extra
aux=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C overflow-checks=yes' cargo +1.95.0 build -j1 --offline --locked --release \
  --manifest-path "$vendor/Cargo.toml" --target-dir "$tmp/reader" -p serde_json@1.0.140
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --target "$target" --target-dir "$tmp/enc" --manifest-path "$aux/Cargo.toml"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/enc/$target/release/deps" "$tmp/reader/release/deps"
```
