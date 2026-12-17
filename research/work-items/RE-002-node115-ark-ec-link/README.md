# RE-002 · BN254 group and field code in #115

All **53,821 bytes across 17 more registered FDEs** match the independently linked Rust sections for Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The previous candidates matched 53,164 bytes. The 657 remaining differences in this set all resolved. Static analysis only, baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

The [report](linked-comparison.json) indexes [concatenated linked code](linked-code.bin) by canonical window ID, offset and length. It retains the original and final hashes, codegen unit, symbol, individual field placements and controls. Coverage includes equality, doubling, addition, on-curve tests, subgroup membership, serialization, Frobenius operations and field arithmetic. Twelve IDs come from [ThinLTO wave 2](../RE-002-node115-thinlto-wave2-census/census.json), four from [zforks wave 2](../RE-002-node115-zforks-wave2-byte-matches/records.json) and one from the [vendor census](../RE-002-node115-vendor-census/census.json). No IDs overlap the [earlier 21 BN254 functions](../RE-002-node115-ark-bn254-link/README.md).

## Method

The [sv2 harness](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) uses [revm-precompile 36.0.3](REVM-LICENSE-MIT), [ark-bn254, ark-ff and ark-ec 0.5.0](ARK-LICENSE-MIT) and [Rust 1.95.0](RUST-LICENSE-MIT). Cargo verifies downloaded sources against the [lockfile](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock) with SHA-256 `cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc`. The first six matches come from the ark_bn254 post-ThinLTO objects and the other eleven from revm_precompile. Each selected source section matches a previous source digest and a complete target FDE extent.

* For 110 PLT32 calls, the [earlier arkworks helper search](../RE-002-node115-ark-bn254-link/rebuild.py) compares an independent callee section to FDEs of the same size, excluding its own source relocation fields only for candidate lookup. Identical copies use the local placement rule. The final comparison of each named window checks every byte.
* For 81 PC32 references, data placement comes from the source bytes, sizes and alignments. Pooled vectors use the first naturally aligned occurrence, with up to two choices recorded. The earlier and later groups use the first and second copies of three 64-byte constants respectively. Rust panic records use the original file suffix, line and column together with a RELATIVE file relocation. The seven identical `fq.rs:3:10` records are assigned in ascending caller order. The serializer's 24-byte error object requires both the source record and its exact message. Among duplicates the closest record to the first field panic in the same compilation unit is used.
* For 18 GOTPCREL references, names and slots follow from the [RustCrypto import replay](../RE-002-node115-k256-link/rebuild.py) and [BN254 import lookup](../RE-002-node115-ark-bn254-link/rebuild.py).

The linker fills the original four-byte zero fields with signed `S+A-P` or `GOT(S)+A-P`. It never obtains a destination from the measured operand. Addresses are placement hypotheses, checked against the complete raw image. These results do not establish the original build graph or independently verify all helpers.

## Controls and scope

Choosing the first copy of every 64-byte constant leaves 54 wrong bytes in `mul_by_char` at 0x5c30450. The alternate-destination controls, using other candidate addresses when available and a 16-byte shift otherwise, fail on every window with 651 total mismatches. The earlier results are retained. Other candidates such as `find_naf`, `from_be_bytes_mod_order` and `exp_loop` still need allocation and unwinding references. No overall gate is advanced.

## Offline replay

From the repository root with Rust 1.95.0, cached crates and pyelftools 0.33, run

```sh
packet=research/work-items/RE-002-node115-ark-ec-link
harness=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2
target="$PWD/work/ark-ec-link"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --target x86_64-unknown-linux-gnu --target-dir "$target" --manifest-path "$harness/Cargo.toml" -j 4
python3 -B "$packet/rebuild.py" "$target/x86_64-unknown-linux-gnu/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Replaying a fresh locked build and an independent sv2 build produced identical outputs.

```text
aea88c1f473c68ab0fbf71e61c353b43ec096d2d48c4b14432fa919355614e04  linked-code.bin
50768c76146affc9d1ca3bd7bb31e92d34bb031bcac9facf965dbd1ae0568272  linked-comparison.json
```
