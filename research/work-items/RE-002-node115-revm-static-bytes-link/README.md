# RE-002 · Static Bytes tables and revm precompile wrappers

The [linked sections](linked-code.bin) match all **2,984 bytes across 24 complete FDEs** in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The 18 previously registered windows improved from 2,582 to 2,688 matching bytes. Six further functions add 296 exact bytes. This was a static comparison against the checkout at `1be086991fa0c2cfed7c72961074473ba3140f56`.

The [report](linked-comparison.json) records source sections, hashes, field placements, offsets and lengths. Six BN254 wrappers were in the [vendor census](../RE-002-node115-vendor-census/census.json). Twelve more wrappers shared one 146-byte template in [wave 18](../RE-002-node115-revm-alloy-wave18-census/census.json). A thirteenth instance at 0x5c165b0 is the BLAKE2 wrapper. Five 30-byte functions implement static buffer cloning at 0x5c0be50, 0x5c155b0, 0x5c16880, 0x5c1f710 and 0x5c3be40.

## Placement and verification

The existing [sv2 harness](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) includes [bytes 1.12.2](BYTES-LICENSE) and [revm-precompile 36.0.3](REVM-LICENSE-MIT), compiled with [Rust 1.95.0](RUST-LICENSE-MIT). Cargo checks the published packages against the [lockfile](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock), SHA-256 `cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc`. The replay reads the post-ThinLTO codegen units of both crates.

Each wrapper references a 40-byte source table with five R_X86_64_64 relocations. Their ordered roles are `static_clone`, `static_to_vec`, `static_to_mut`, `static_is_unique` and `static_drop`. The [source helper search](../RE-002-node115-ark-bn254-link/rebuild.py) checks section bytes against full FDEs of the same length, excluding each helper's own source relocation fields during lookup. Both conversion routines have unique placements. The short clone, uniqueness and drop templates have many matches.

Five contiguous sets of RELATIVE pointer relocations fit all five methods and have clones in the precompile range 0x5c09000 through 0x5c3bfff. The replay assigns each wrapper to the first subsequent clone, then links each clone back to its independently identified table. The clone's measured displacement is excluded from placement. Only the complete linked code sections enter the byte total.

For each of the 19 wrappers the compiled call reference names its run function. Each run body has a unique helper match and a single GOT slot. The 13 common templates divide into five groups by the first clone after each run function. Sorting source symbol names within each group and pairing with ascending FDE addresses tests the ordering hypothesis. This distinguishes three modular exponentiation schedules, six BLS12-381 operations, BLAKE2, pairing, RIPEMD-160 and signature recovery.

The linker fills 24 PC32 and 19 GOTPCREL fields from source addends and independent placements using signed `S+A-P` or `GOT(S)+A-P`. Every final comparison checks the entire FDE with no masks. Rotating run targets alone within groups with alternatives rejects all eleven substitutions with 19 differing bytes. Changing the table and call targets rejects all 24 candidates with 74 total differing bytes.

The reused code patterns, external callees and method tables do not establish the original graph, all helper bytes or complete ELF equivalence. In particular, the one-byte drop and three-byte uniqueness stubs receive no credit. No whole-component gate advances.

## Offline replay

From the repository root with cached crates, Rust 1.95.0 and pyelftools 0.33, run

```sh
packet=research/work-items/RE-002-node115-revm-static-bytes-link
harness=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2
target="$PWD/work/revm-static-bytes-link"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --target x86_64-unknown-linux-gnu --target-dir "$target" --manifest-path "$harness/Cargo.toml" -j 4
python3 -B "$packet/rebuild.py" "$target/x86_64-unknown-linux-gnu/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The fresh locked build and a separate sv2 build produced identical output.

```text
72052a06bc443e0425a99df4bc7b011859d51c941521207da7e2e3e8e5f85889  linked-code.bin
d209cb83d6540143e61841ad4ed7c17c6ac99588f721bebe0076dbf88de018e0  linked-comparison.json
```
