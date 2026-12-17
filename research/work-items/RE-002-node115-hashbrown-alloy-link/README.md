# RE-002 · Alloy 2.5 hashbrown specializations

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static placement of eleven existing [Wave 4](../RE-002-node115-thinlto-wave4-census/) hashbrown FDEs from the locked [Alloy 2.5 and revm 43 harness](../RE-002-node115-thinlto-wave3-census/w3_alloy25/). Original licenses apply. The harness lockfile includes hashbrown 0.12.3 and 0.17.2. Rust 1.95.0 also emits a capacity panic descriptor for its own hashbrown 0.16.1. This experiment leaves the node's original lockfile unknown.

| Family | FDEs | Original equal bytes | Exact bytes | Fields |
| --- | ---: | ---: | ---: | ---: |
| fallible_with_capacity | 3 | 1,200 | 1,284 | 21 |
| HashMap insert | 2 | 1,182 | 1,206 | 6 |
| rehash_in_place | 4 | 2,514 | 2,616 | 32 |
| reserve_rehash | 2 | 2,051 | 2,132 | 26 |

All 7,238 [linked bytes](linked-code.bin) match without masks. This adds 291 equal bytes across 11 bodies. Moving all 85 destinations by eight changes 85 bytes. Each of the 160 alternate encodings fails. No candidate is selected by inspecting its measured displacement. No trial, helper, first-party or additional FDE credit.

## Placement evidence

* The [earlier revm 41 experiment](../RE-002-node115-hashbrown-seed-link/partial-comparison.json) placed each insert through offset 561, leaving the reserve slot unresolved. The new object uses the same unlinked bytes and names a different reserve specialization. Its 1,094-byte compiler section has a single fixed-byte match at 0x5be4ac0. The unique RELATIVE slot 0x64e6c90 resolves both calls. The earlier 1,083-byte helper remains a failed prediction. The replay repeats the outside foldhash seed and vector discovery.
* The original path, line and column identify a unique 24-byte Rust descriptor at 0x641cc98. Outside panic calls selected by this descriptor and the verified panic_fmt slot agree on one of seven literal copies. The search excludes every Wave 4 hashbrown body. Named allocator, unwind and memory references use the earlier jemalloc census, exact allocation wrapper and ELF dynamic tables.
* The two closure copies have disjoint 124-byte FDEs, reference the same verified seed, and each calls a different 171-byte array hash matching the compiler. Group cleanup copies as 182-byte and 81-byte sections in that order. Twelve pairs reproduce the source lengths and 16-byte alignment. Every short copy also agrees at its deallocator slot. Place references through the nearest pair of each type and nearest matching rehash body. All alternate pair members remain negative controls.
* **Local swap specializations.** In both revm_database and revm_precompile the identical 654-byte rehash_in_place section names a local core::ptr::swap_nonoverlapping_bytes in the next executable section, aligned to 16. The swap sizes differ at 271 and 191 bytes. Using only the 191-byte form rejects three calls at offset 388. The [initial results](initial-partial-comparison.json) and [partial bytes](initial-partial-code.bin) retain those failures.
* Use that same section order for all four placements. Three successive swaps at 0x1543080, 0x5be4170 and 0x5c06100 are independently registered raw-equal core sections of 319, 271 and 191 bytes. The fourth at 0x1450e90 is an **inferred outside helper**. Its entire 531-byte FDE disassembles as a leaf. The replay checks word count, six two-way vector exchanges and the scalar 8-, 4-, 2- and 1-byte exchange sequences between the two argument pointers. This corroborates its role and location. Its exact compiler specialization remains unproven.

## Offline replay

From the repository root with a populated Cargo cache, Python 3.11+, pyelftools 0.33, Capstone 5.0.7 and Rust 1.95.0. The independent builds produced identical bytes and reports. The build emits two unused import warnings. Neither executable was run.

```sh
set -e
r=research/work-items/RE-002-node115
p=$r-hashbrown-alloy-link
mkdir -p work
tmp=$(mktemp -d "$PWD/work/hashbrown-alloy.XXXXXXXX")
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/baseline.json"
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline --target "$target" \
  --target-dir "$tmp/build" --manifest-path "$r-thinlto-wave3-census/w3_alloy25/Cargo.toml" -j 2
python3 -B "$p/rebuild.py" "$tmp/baseline.json" "$tmp/build/$target/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
