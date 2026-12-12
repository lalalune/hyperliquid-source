# RE-002 · BLS12-381 and BN254 pairing

The [linked sections](linked-code.bin) match **13,902 bytes across nine complete registered FDEs** in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Previous candidates matched 13,198 bytes. The 704 remaining differences resolve using compiled source fields. Static analysis only, baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

The [report](linked-comparison.json) gives the canonical IDs, original hashes, source units, final hashes, per-field placements, controls and offsets. Six routines come from the [sv2](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) build. The [wave 5](../RE-002-node115-rust-vendor-wave5-census/w5_evm_alloy_revm41/Cargo.toml) build supplies the 4,802-byte BLS12-381 pairing check, the 4,207-byte BN254 multi-pairing function and a 796-byte G2 input extractor. These use published [revm-precompile 36.0.3 and 41.0.0](REVM-LICENSE-MIT), [arkworks 0.5.0](ARK-LICENSE-MIT) and [Rust 1.95.0](RUST-LICENSE-MIT). Cargo verifies dependencies against the three lockfiles identified in the report.

## Resolving the G2 extractor

The [earlier caller replay](../RE-002-node115-revm-crypto-link/README.md) identified the extractor at 0x5c38f70 by its ordered helper calls. Its sv2 candidate was 902 bytes, missing the extent by 106 bytes. Wave 5 produces the correct 796-byte section and resolves all fields. The [non-LTO overflow build](../RE-002-node115-vendor-overflow-census/README.md) independently produces the same unlinked section from revm-precompile 36.0.3. The recorded source digest is `85720f1fa6b437cde12f42b3bb63268745198486d6e210fc30dafdc60e69037f`. The complete linked SHA-256 is `7375d41474b3c8ffa97c0f4e8d71ebed301e83b3e03b0c6e9713669cebb75879`. These results leave the exact fork and compiler settings open.

## Placement and controls

* **98 PLT32 fields.** The [arkworks helper search](../RE-002-node115-ark-bn254-link/rebuild.py) checks the original callee section against complete equal-size FDEs while excluding each helper's source fields during lookup. The nearest copy is tested for repeated functions. The multi-pairing allocation slow path has 35 matching placements. The nearest copy overall fails, while the nearest preceding copy at 0x5c1f670 passes. The unwind stub follows from its named jump slot.
* **79 GOTPCREL fields.** The [allocation replay](../RE-002-node115-aurora-modexp-link/rebuild.py) identifies the jemalloc and Rust allocation helpers. The [earlier BLST rebuild](../RE-002-node115-blst-server-link/linked-code.bin) supplies independently checked native function addresses. Calls use their unique GOT entries. Named dynamic relocations locate libc imports. The [RustCrypto replay](../RE-002-node115-k256-link/rebuild.py) supplies additional panic helpers.
* **32 PC32 fields.** Literal searches require the complete source value and section alignment. The two repeated 64-byte field constants use the second aligned occurrence. Panic locations require matching source suffixes, relocated file pointers, line and column. For two repeated Rust iterator locations the closest copy to an unambiguous arkworks location in the same function is selected.

All links write the four original zero bytes with signed `S+A-P` or `GOT(S)+A-P`. Candidate placements do not use the measured displacement. Retesting the initial nearest allocation routine and first aligned constants leaves 19 differing bytes in multi-pairing and seven in the exponentiation loop. Alternate placements, or an eight-byte shift where no alternative is available, reject all nine functions with 326 total mismatches.

The first cross-build report comparison differed in build-local `.llvm.<digits>` suffixes. Only the displayed symbol labels now omit those suffixes. All lookups retain complete symbol names. Raw compiled sections and final code comparisons are unmasked. External helper searches alone confer no credit. Remaining precompiles, data and whole-binary equivalence stay open.

## Offline replay

From the repository root with cached crates, Rust 1.95.0 and pyelftools 0.33, run

```sh
r=research/work-items/RE-002-node115
packet=$r-revm-pairing-link
work="$PWD/work/revm-pairing"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$r-thinlto-std-vendor-census/sv2/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --target-dir "$work/sv2"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$r-rust-vendor-wave5-census/w5_evm_alloy_revm41/Cargo.toml" \
  --target-dir "$work/wave5"
mkdir -p "$work/rv/src"
cp "$r-vendor-census/gcc-revm4003/Cargo.toml" "$r-vendor-census/gcc-revm4003/Cargo.lock" "$work/rv/"
touch "$work/rv/src/lib.rs"
RUSTFLAGS='-C overflow-checks=yes' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$work/rv/Cargo.toml" --target x86_64-unknown-linux-gnu --target-dir "$work/non-lto"
python3 -B "$packet/rebuild.py" "$work/sv2/x86_64-unknown-linux-gnu/release/deps" \
  "$work/wave5/release/deps" "$work/non-lto/x86_64-unknown-linux-gnu/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The committed non-LTO manifest references an absent empty library file. The archived harness confirms a zero-byte source file. The commands create this file only in the scratch copy and preserve the committed dependency graph. Fresh builds and separate archived objects reproduced both hashes.

```text
9f1551dd69a6fd9d406f2e852870da641f731676b2fea5659f2b85d8bf195213  linked-code.bin
e04c6713880e1bcf09e67deaf2d63625fca823ff1134e26d3a5df12ba8b0cdcd  linked-comparison.json
```
