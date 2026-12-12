# RE-002 · BN254 field and curve code in node #115

All **168,268 bytes in 21 registered FDEs** match the linked Rust source objects. The previous unlinked candidates matched 167,665 bytes. The 603 additional matching bytes resolve all outstanding differences in these windows. The Linux x86-64 node #115 SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The baseline checkout was `1be086991fa0c2cfed7c72961074473ba3140f56`. The captured ELF is only read for static analysis.

The [report](linked-comparison.json) identifies the complete target FDEs, unlinked source hashes, post-ThinLTO codegen units, symbol names, individual relocation destinations, controls and offsets into the [concatenated linked bodies](linked-code.bin). The functions implement finite-field arithmetic, extension-field operations and projective doubling. They include three distinct placements of a 16,367-byte cubic-extension multiplication routine and a 34,580-byte cyclotomic squaring routine. The accounting covers 18 prior [ThinLTO wave 2](../RE-002-node115-thinlto-wave2-census/census.json) and three [zforks wave 2](../RE-002-node115-zforks-wave2-byte-matches/records.json) windows. No new windows are added.

## Inputs and placement

The existing [sv2 harness](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) has [lockfile](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock) SHA-256 `cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc`. It builds [revm-precompile 36.0.3](REVM-LICENSE-MIT) with [ark-ff, ark-ec and ark-bn254 0.5.0](ARK-LICENSE-MIT). Cargo checks the crates against the locked checksums. The replay reads the 16 post-ThinLTO revm_precompile objects and selects the compiled section matching each earlier source SHA-256. The same public source build independently reproduces all three earlier zforks multiplication bodies.

The candidate layout uses the previously recorded function starts and validates every extent against `.eh_frame`. The replay resolves the following source fields without using their measured displacements.

* **152 PLT32 calls.** A compiled helper body is searched among complete FDEs of the correct length, excluding only its own four-byte source relocation fields during the helper search. The report retains every matching address. For duplicate helpers the nearest placement is used, except for a local ThinLTO square copy emitted after its caller. The two 662-byte relocation-free `sum_of_products` bodies are at 0x145cbd0 and 0x5c3a9c0. The latter placement resolves 96 calls.
* **30 PC32 references.** The 192-byte and two 384-byte tables have unique occurrences. For 16-byte and 32-byte pooled vectors, the first naturally aligned copy in target rodata is a placement hypothesis. The cubic-extension panic location is identified by the public source suffix, the target's vendor prefix, the compiled line and column and a RELATIVE file pointer.
* **16 GOTPCREL references.** The `memcpy` slot follows from its named GLOB_DAT relocation. The `Option` unwrap panic helper uses the unique GOT slot pointing at its [previously identified standard-library body](../RE-002-node115-std-census/census.json). Its body hash is checked before use.

For each original zero field, the linker writes the signed 32-bit value `S+A-P` or `GOT(S)+A-P`. The final comparisons use zero masks. Helper searches alone confer no credit for helper bytes. Functions called from another measured window must independently pass the same full comparison to appear in the total.

## Negative controls and remaining scope

The initial nearest-copy choice for two local square calls from 0x5bf3f60 placed them at 0x5bef530 and left eight differing bytes. The emitted local copy follows the inverse in its codegen unit, selecting 0x5c03fd0. Both alternatives are recorded. For each field the control uses another complete helper candidate when available and otherwise moves the destination by 16 bytes. All 21 functions then fail, with 557 differing bytes in aggregate.

These results establish a working public build and placements for the selected operations. Other arkworks functions, the fork history, whole-program inlining and link order, the original Cargo graph and whole-node equivalence remain unresolved.

## Offline replay

The source build used rustc 1.95.0, target x86_64-unknown-linux-gnu, ThinLTO, opt-level 3, overflow checks and saved intermediate objects. Comparison used Python 3.14.8 and pyelftools 0.33. With the locked dependencies in Cargo's cache, run from the repository root.

```sh
packet=research/work-items/RE-002-node115-ark-bn254-link
harness=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2
target="$PWD/work/ark-bn254-link"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --target x86_64-unknown-linux-gnu --target-dir "$target" --manifest-path "$harness/Cargo.toml" -j 4
python3 -B "$packet/rebuild.py" "$target/x86_64-unknown-linux-gnu/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Replaying the fresh locked build and a separate existing sv2 build produced identical outputs.

```text
5efba075ad2d860274566807b8e10e5218f822ac2cfcddac8bb6413ebeae1e0a  linked-code.bin
f2cc0a603372314f8f9934c6ab68734ed2dccfb088c583cdd7b164652dfc8975  linked-comparison.json
```
