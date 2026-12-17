# RE-001 Direct L1 map removal and the return to deque storage

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This checks [L1Map::remove](../../../src/node115-base/src/l1_map.rs) separately from [OccupiedEntry::remove_entry](../RE-001-node115-foundation-map-removal/README.md). The earlier direct removal implementation only removed the key. Its test expected the tree to persist until a subsequent entry lookup. The new evidence contradicts that expectation.

## Linked observations

The 2,792-byte caller at `0x23fea20` calls `0x2dcd040` at `0x23fed75`. The latter selects a tree or a sorted ring using the sentinel in the first word. The tree path calls `0x243ffd0`, returns its result tag in RAX and reloads length at +24. It checks the representation and compares the length to 31 before testing the result tag. Even a tree miss can trigger the conversion. Length 32 skips it. With fewer rows the function takes the tree, calls the collection builder at `0x23525b0`, drains the old representation and installs the deque with head zero. The small path searches at `0x24cacc0`, exits early on a miss and calls `0x24dfc10` on a valid hit.

The production implementation now shares the size check between direct removal and entry lookup. An occupied view holds only the inner container, so its removal can still leave a tree with 31 rows. The [tests](../../../src/node115-base/tests/map_search.rs) distinguish these paths and check a subsequent miss, retained values, wrap points and sorted order.

The 613-byte parent alone accepts several layouts. Both the tree and deque searches agree with the derived ordering of a key whose first field sorts a u32 descending and second field sorts a u64 ascending. In memory the u64 is at offset zero and u32 at eight. The verifier rejects three alternatives that agree on the parent, including a tuple with the same ordering but different search code. This establishes a compatible implementation. Original key names and the meaning of the caller's fields remain unknown. The same specialization also matches `0x4de02d0` with both searches. The larger caller is a reference only.

## Scope and controls

The [verifier](verify.py) scans complete executable FDEs by size and eight unmasked prefix bytes. It requires a matching function pointer in [roots.rs](roots.rs), a complete production body outside the compiler's four-byte relocation fields and matching complete deque search and wrap-copy functions. Among compatible candidates it chooses the one with most matching direct calls, then the first layout label. The [records](records.json) retain the compatible set and selected call bindings. Changes to the threshold immediate and a masked call to a different valid deque search are rejected.

All 22 production functions are new, covering 16,668 bytes with 16,117 raw equal. The 151 operands comprise 13 GOT references, 22 unwind calls through the PLT and 116 direct calls. Among the latter 85 match on complete bodies. The remaining 31 involve tree iteration or destruction, two tree removals, two collection builders and value cleanup. In particular, dying_next at `0x2447830` has 938 bytes versus 958 in the selected build. The full program and its data remain unproved.

The selected code reaches 74 distinct matching direct alloc bodies. Following the matching tree deletion calls adds 75 further tracked removals, leaf removals and balancing functions. These are body comparisons. Other inner dependencies remain outside scope. The verifier checks the search memcmp slots, fixed GOT addresses and imported unwind symbol. It credits 42 new rust-alloc functions with 44,233 bytes, 41,803 raw equal, and rechecks 107 existing windows with 82,141 bytes separately. The four-byte masks come only from the compiler's ET_REL entries.

Sharing the size check also changed four unequal entry helper bodies in the earlier [Wave 20 replay](../RE-001-node115-foundation-map-call-bindings/wave20.json). The five recorded source references now have lengths 4,300 (twice), 4,832, 5,789 and 4,274 in place of 4,436 (twice), 5,017, 6,111 and 4,425. The source hashes were refreshed. The 57 matching parents, linked destinations, and negative results for these helpers remain unchanged.

## Reproduce

Use rustc 1.95.0 on Linux x86-64 with the locked dependencies of the [map helper packet](../RE-001-node115-foundation-map-helpers/Cargo.toml) cached. New Rust is MIT. The sysroot is MIT OR Apache-2.0 and the allocator keeps its upstream terms. Only the reconstructed tests run. See the [offline log](validation.txt).

```sh
packet=research/work-items/RE-001-node115-foundation-map-demotion
helpers=research/work-items/RE-001-node115-foundation-map-helpers
for build in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$build"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$helpers/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    d=$CARGO_TARGET_DIR/release/deps
    out=work/foundation-wave20-integrated/demote-final$build
    mkdir -p "$out"
    rustc +1.95.0 --crate-name demote --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps --out-dir "$out" \
        -L "dependency=$d" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/roots.rs"
    python3 "$packet/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test map_search
```
