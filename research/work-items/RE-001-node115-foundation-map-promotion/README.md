# RE-001 Foundation map promotion on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This follows all 82 entry functions and both insertion functions from the [lookup packet](../RE-001-node115-foundation-map-lookup/README.md). The question is whether the collection code reached at the representation change agrees with the compiled Rust implementation.

## Observations

At `0x2dbaf90` a missing key in a full 64-element deque triggers a call to `0x23a6350`. The earlier executable build emitted a direct sort call and a 396-byte body. Compiling the same entry pointers in a separate library produces 397 bytes with a GOT call through `0x64e53b0` to `0x36fdd80` and a direct short-sort call to `0x26c6b90`. The same build also reproduces both 254-byte deque insertions at `0x57ea150` and `0x57eb470`.

The original 181 layouts account for 74 of the 82 tree builders. Each remaining comparison has one differing byte outside the relocation mask. Four use a zero byte in place of 2. Nonzero integer fields in cases 181 through 184 let the compiler use zero for the missing value. The other four use 1 in place of 2 at offset 171. Case 185 combines a deque, tree and nested map with a tagged value. Its 88-byte outer layout and drop behavior reproduce both the entry and builder. These are layout witnesses. The original application types and field names are unknown.

The [verifier](verify.py) checks the parent, the linked search, the call site and the complete builder for the same witness. It retains all eight initial failures and checks the differing byte. For insertion it also requires the called entry and tree insertion bodies. Each accepted builder matches its short-sort body. The verifier resolves every first-level operand and checks fixed allocator slots and the PLT unwind import. It rejects an opcode mutation and two redirects inside the relocation mask. [Records](records.json) include normalized and raw comparisons against complete target FDEs. Only four-byte ET_REL displacements are masked. [Rebuilt bytes](rebuilt.hex) come from the Rust objects.

| Body | New | Already counted |
| --- | ---: | ---: |
| BTreeMap::from_iter | 82 | 0 |
| Deque insert_mut | 0 | 2 |
| Insertion sort | 0 | 58 |
| Bulk push | 31 | 0 |
| Drift sort | 3 | 27 |
| Vec::from_iter | 23 | 0 |

The 139 new sysroot functions span 121,879 bytes with 114,490 raw equal. The 87 existing intervals are rechecked separately. Among the builder calls, 42 large sorts, 44 bulk pushes and 53 vector builders still differ with the selected layouts. Drop glue, deeper calls, data and full component identity remain open. These comparisons add no first-party intervals.

## Offline replay

Use the locked [map helper dependencies](../RE-001-node115-foundation-map-helpers/Cargo.toml) and Linux Rust 1.95.0. New probes are MIT. Rust sysroot code is MIT OR Apache-2.0. The [log](validation.txt) covers both builds and the reconstructed map tests. No captured code runs.

```sh
packet=research/work-items/RE-001-node115-foundation-map-promotion
helpers=research/work-items/RE-001-node115-foundation-map-helpers
for build in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$build"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$helpers/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    out=work/foundation-wave20-integrated/promote-e$build
    bash "$packet/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 "$packet/verify.py" "$out"
done
unset CARGO_TARGET_DIR
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test map_search
```
