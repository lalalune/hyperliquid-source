# RE-002 · Prime-order curve arithmetic

[Seven complete FDEs](linked-code.bin) match 16,705 bytes of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Prior registered candidates matched 16,344 bytes. Source linking resolves their remaining 361 differences. The [report](linked-comparison.json) includes the original IDs, both sets of hashes, assembly member names, offsets, placements and wrong-placement controls. Static analysis only at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

| Address | Routine | Earlier equal bytes | Linked equal bytes |
|---|---|---:|---:|
| 0x15b5d00 | PublicKey::from_secret_scalar | 1,579 | 1,683 |
| 0x5c074c0 | add | 5,340 | 5,363 |
| 0x5c089c0 | double | 3,447 | 3,467 |
| 0x5c16d50 | decompress | 1,365 | 1,389 |
| 0x5c172c0 | from_encoded_point | 2,226 | 2,315 |
| 0x5c1a500 | to_affine | 363 | 378 |
| 0x5c1a680 | projective multiplication | 2,024 | 2,110 |

## Evidence and limits

The [sv2](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) build provides five [primeorder 0.13.6](PRIMEORDER-LICENSE-MIT) routines within revm-precompile code units. The [alloy25](../RE-002-node115-thinlto-wave3-census/w3_alloy25/Cargo.toml) harness supplies from_encoded_point. The [revm41](../RE-002-node115-thinlto-wave3-census/w3_revm41/Cargo.toml) harness supplies [elliptic-curve 0.13.8](ELLIPTIC-LICENSE-MIT) public key construction, originally recorded by the sv1 census. Each unlinked section must reproduce its prior SHA-256 exactly. Other source notices cover [Rust](RUST-LICENSE-MIT), [revm](REVM-LICENSE-MIT), [p256](P256-LICENSE-MIT), [k256](K256-LICENSE-MIT), [crypto-bigint](BIGINT-LICENSE-MIT), [sec1](SEC1-LICENSE-MIT) and [subtle](SUBTLE-LICENSE).

The public key constructor references three constants. Only one occurrence of the 120-byte generator data is aligned to 16 bytes. Only one occurrence of the other 120-byte constant is immediately followed by the compiled 88-byte value. This recovers all 21 PC-relative data fields in the constructor. For primeorder the earlier [ECDSA placement](../RE-002-node115-ecdsa-link/README.md) supplies the formatting vtable, error records, panic routines and black box. The two subtle 541:1 assertions select the record closest to the encoded point formatting vtable. The 11- and 72-byte literals use the final copy in read-only data. Arithmetic vectors use the first aligned occurrence.

These copy choices are layout hypotheses tested against the target. I compared candidate encodings while investigating alternatives. Replay derives destinations from compiled data, FDE helper matches and ELF relocations before comparing the measured fields. Direct and GOT calls use Rust symbols and the matching target sections. Helper matching excludes only that helper's source relocation fields. The linker writes signed differences with the object addends into 55 PC32, 35 GOTPCREL and nine PLT32 placeholders. No mask is applied to final comparisons. Displayed symbol names omit only build-local numeric LLVM suffixes.

Choosing first copies leaves 58 differing bytes. Alternate locations and eight-byte offsets reject every function with 160 total differences. This comparison gives no independent credit to helpers, data records, other functions or full dependency and ELF equivalence.

## Offline replay

From the repository root with Rust 1.95.0, cached crates and pyelftools 0.33, run

```sh
r=research/work-items/RE-002-node115
packet=$r-primeorder-link
work="$PWD/work/primeorder"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 4 \
  --manifest-path "$r-thinlto-std-vendor-census/sv2/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --target-dir "$work/sv2"
for harness in w3_revm41 w3_alloy25; do
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 4 \
    --manifest-path "$r-thinlto-wave3-census/$harness/Cargo.toml" \
    --target x86_64-unknown-linux-gnu --target-dir "$work/$harness"
done
deps=x86_64-unknown-linux-gnu/release/deps
python3 -B "$packet/rebuild.py" "$work/sv2/$deps" "$work/w3_revm41/$deps" "$work/w3_alloy25/$deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The two wave 3 harnesses built with unused import or unnecessary mutability warnings. The fresh builds and separately archived objects reproduced both hashes.

```text
5bc28dd3239a5568fa1119dabe4faac764dd38db50019cdcc9daa45c2944035f  linked-code.bin
a3e0c840479e16cf1253cbab1be0afead337e46778a8f6500aab411e3d290f95  linked-comparison.json
```
