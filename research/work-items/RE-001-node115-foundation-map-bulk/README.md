# RE-001 Bulk construction of L1Map

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This comparison exercises [L1Map::from_unique_rows](../../../src/node115-base/src/l1_map.rs) for unsorted input with duplicate rejection. The target is read statically.

## Observations

At `0x27e325f` the caller invokes `0x2da0580`, tests the extra discriminant `0x8000000000000001` and takes the error branch at `0x27e3295` with the 13 bytes `duplicate key` at `0x5f7454`. The callee skips sorting below two rows. For two through twenty it uses insertion sort at `0x26c9cd0`. Longer input takes the drift sort path at `0x36e3d30`. It then compares adjacent eight-byte keys at a stride of 16 and rejects the entire vector on equality. Up through 64 rows it calls `0x24d2f20` with zero minimum capacity. Above 64 it calls `0x23af470` to collect a tree.

The 304-byte row variant at `0x2dacaf0` tests for zero rows at `0x2dacb9c`. Even one row selects the tree, consistent with the [wide entry comparisons](../RE-001-node115-foundation-map-wide/README.md). This is branch evidence only. The exact width cutoff remains unresolved. [Rust tests](../../../src/node115-base/tests/map_bulk.rs) cover the two thresholds, excess capacity, reversed pairs, nonadjacent duplicates, destruction once per input and empty versus singleton wide rows.

## Comparison

[Layouts](layouts.rs) model structural types. Complete FDEs are compared to compiler functions, masking only compiler relocation fields. Each retained constructor also requires matching bodies for its own short sort and ring shrink. Among compatible layouts the replay prefers the most matching direct helpers and then the lowest case number. [Records](records.json) retain compatible alternatives, bindings, negative results and offsets in [compiler bytes](rebuilt.hex). Nominal types remain open.

At `0x2da2170` unsigned cases 011 and 012 reproduce the parent but fail the signed comparison in the short sort. Case 010 passes both. Redirecting the short sort at `0x2da0580` to another genuine 16-byte-row sort at `0x26c6b90` preserves the relocation-masked parent and fails the helper check.

The 105 qualifying parents span 44,169 bytes with 41,127 raw equal. Of the 231 distinct reproduced helpers, 58 add 16,888 bytes and 173 already have catalogue entries. Only three parents including `0x2da4ca0` reproduce all direct function bodies checked. Unmatched edges include 45 tree builds, 87 long sorts, 18 drop-in-place calls and six other drops. These counts are per edge. Nested dependencies, data bindings and full component identity remain open.

## Reproduce

Use Linux x86-64, rustc 1.95.0 and Capstone 5.0.7. Independent Rust is MIT. Third-party crates and sysroot code retain their own licenses.

```sh
p=research/work-items/RE-001-node115-foundation-map-helpers
bu=research/work-items/RE-001-node115-foundation-map-bulk
for i in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$i"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    out="work/foundation-wave20-integrated/bulk-final-$i"
    bash "$bu/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 -B "$bu/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test map_bulk
```

[Offline logs](validation.txt) include both builds, 11 context mutations, 105 opcode changes and 816 operand redirects.
