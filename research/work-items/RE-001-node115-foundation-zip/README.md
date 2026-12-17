# RE-001 Equal-length vector join in base/src/u.rs

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static follow-up to [the location reference](../RE-001-node115-loc-edge-26a1f20/README.md), [snapshot join](../RE-009-abci-freeze-snapshot-115/README.md) and [block join](../RE-017-abci-block-root-115/README.md).

The [production helper](../../../src/node115-base/src/zip_equal.rs) takes two owned vectors, asserts equal length, and pairs their elements by position. Length disagreement triggers assertion failure before iterator construction. The failure path releases the nested right vector before releasing the left allocation. The [tests](../../../src/node115-base/tests/zip_equal.rs) cover empty, ordered and repeated rows, nested allocation transfer, both unequal directions and unwind order.

## Binary evidence

| Call instruction | Join | Length failure location | Collection | Right vector cleanup |
|---|---|---|---|---|
| 0x2d23b6b | 0x26a1e90 | 0x6437590 | 0x231b370 | 0x26a8ab0 |
| 0x5a05343 and 0x5a06b7f | 0x4e44ef0 | 0x649dae8 | 0x5b30c10 | 0x4e4df10 |

Both locations resolve to `base/src/u.rs:104:9`. The inputs have strides 40 and 24. Each caller scales the resulting count by 64. The right elements own vectors of 64-byte items. The two nested drops at `0x230f410` and `0x5b232a0` agree on all 13 jump destinations relative to their respective compiler bodies. Both also branch separately for tag 15. This independently recovers the second dispatch previously decoded in [the result bridge](../RE-017-abci-result-bridge-115/drop-table.tsv).

[Structural Rust layouts](layouts.rs) model the allocation widths, nested options and byte discriminants. A result with 15 success variants and a string error produces this layout. Nominal types, semantic tag names and the precise shape of the 40-byte item remain open. The three callers are context only.

## Comparison limits

[Records](records.json) cover two complete first-party functions (395 raw equal of 442 bytes) and six sysroot functions. Of the latter, 1,373 bytes in five functions are new and `0x4e4df10` is rechecked. The only masks in the [compiler output](rebuilt.hex) are compiler relocation fields. The replay checks target locations separately, without claiming source path or line identity. It checks GOT destinations, direct calls, both relative tables and their destinations. The unwind trampoline is bound by address.

The one-unit build reproduces the first join and its failure cleanup. The four-unit build reproduces the second join and its failure cleanup. The two-unit build separately reproduces the iterator cleanup at `0x5b1a1c0` reached from `0x5b30f16`. Its nested callee has the same compiler bytes and relocations as in the four-unit build. The main collection bodies remain unequal at 602 vs 886 and 763 vs 787 bytes. No credit is taken for either. These are individual body comparisons across builds. Whole-image and component identity remain open.

## Reproduce

Linux x86-64, Rust 1.95.0, Capstone 5.0.7. Independent Rust is MIT. Dependencies retain their original terms. Only offline builds and static target reads are used.

```sh
p=research/work-items/RE-001-node115-foundation-map-helpers
eq=research/work-items/RE-001-node115-foundation-zip
for i in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$i"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    out="work/foundation-wave20-integrated/join-$i"
    bash "$eq/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 -B "$eq/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test zip_equal
```

[Logs](validation.txt) include two independent builds and controls for context, opcodes and redirected operands.
