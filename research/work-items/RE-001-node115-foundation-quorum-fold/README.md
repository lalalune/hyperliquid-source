# RE-001 Checked weight comparison from the integrated L1 map

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus [quorum_policy.rs](../../../src/node115-base/src/quorum_policy.rs) and [l1_map.rs](../../../src/node115-base/src/l1_map.rs). Independent Rust under MIT, with the Rust 1.95.0 standard library under MIT OR Apache-2.0.

## Link to the target

The 304-byte caller at `0x3bcad50` loads the pointer to `base/src/quorum_policy.rs:72:9` at `0x3bcae64` and calls `0x422e280` at `0x3bcae73`. This pins the foundation attribution. The [checked folds](../RE-001-node115-weighted-comparison/README.md), [selected-key cursor](../RE-008-node115-checked-selected-fold/README.md) and [two-span suffix](../RE-014-node115-weighted-fastfold-rust/README.md) provide independent static and semantic evidence. This replay compares the entire second fold and decision, including the iterator branch and both overflow exits.

The first fold calls the key iterator at `0x37c5980` and the deque search at `0x4553fd0`. That search reproduces one of the integrated [map search bodies](../RE-001-node115-foundation-map-search/README.md). The tree comparison uses the same memcmp slot as the deque search. The two iterator destinations have separate [sysroot witnesses](../RE-002-node115-wave20-sysroot-mono-census/README.md).

## Comparison and behavior

The release library reproduces the 387-byte FDE at `0x422e280..0x422e403`, including 380 raw equal bytes. Its only two masks are compiler R_X86_64_PLT32 fields at offsets 17 and 228 with addend -4. All 379 bytes outside them agree. The measured calls reach the selected-key fold at `0x43516d0` and row iterator at `0x37c4430`. The [records](records.json) retain the source symbols, target hashes and differences alongside the [rebuilt code](rebuilt.hex).

The first sum uses the values found for selected keys. Missing keys add nothing. The second sum consumes all map rows in iteration order. Its deque path crosses the wrap boundary and its tree path advances the B-tree iterator. Either u64 addition overflowing rejects the result. For successful folds the equivalent decision is `2 * total < 3 * selected` evaluated at u128 width. Keys and roles here describe the inputs to this comparison. Validator membership, duplicate keys in a corrupted structure and full consensus semantics are outside the claim.

A reference-only iterator in a trial build added a redundant null check and produced 392 bytes. Yielding key/value pairs and consuming the value in the loop recovers the complete body. Only this one function receives new first-party credit. In the initial integrated release library, caller, first fold and row iterator sizes are 132, 107 and 162 bytes versus 304, 434 and 532 in the target. Diagnostic counter integration gave 132, 107 and 353 bytes respectively. Both modified-time builds returned to 132, 107 and 162. With the accumulator included, both builds gave 227, 185 and 162. Both numeric path builds returned to 132, 107 and 162. The current source bodies and masks remain in the report. The 387-byte fold is unchanged. No padding or matching-prefix credit was used.

## Reproduce

```sh
packet=research/work-items/RE-001-node115-foundation-quorum-fold
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
for build in a b; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/weights-$build"
    cargo +1.95.0 rustc --manifest-path src/node115-base/Cargo.toml --lib --release --offline --locked -- \
        -C relocation-model=pie -C codegen-units=16 -C lto=off --emit=obj
    python3 "$packet/verify.py" "$CARGO_TARGET_DIR/release/libnode115_base.rlib"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```

The [offline log](validation.txt) covers two builds, mutations after ELF authentication, and the library suite. [Boundary tests](../../../src/node115-base/tests/quorum_policy.rs) check empty and absent keys, equality, the next value above two thirds at u64::MAX, sum overflow, a wrapped deque and a multilevel tree. Only rebuilt Rust tests execute.
