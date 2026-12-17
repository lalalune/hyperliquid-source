# RE-002 · ChaCha, ECDSA and revm cryptographic operations

All **20,995 bytes in 22 registered functions** match Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Previous candidates matched 20,486 bytes. The 509 differences resolve using source relocations. Static analysis only, baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

The [report](linked-comparison.json) maps canonical IDs to offsets and lengths in the [reconstructed bytes](linked-code.bin). Six functions cover rand_chacha. The other sixteen cover BN254 point operations, BLS12-381 operations, BLAKE2 compression, hash and modular exponentiation wrappers and ECDSA signature parsing. Sixteen IDs are from the [vendor census](../RE-002-node115-vendor-census/census.json), five from the [overflow census](../RE-002-node115-vendor-overflow-census/census.json) and one from [ThinLTO wave 2](../RE-002-node115-thinlto-wave2-census/census.json).

## Provenance and method

The locked [sv2 harness](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) includes [rand_chacha 0.3.1](RAND-LICENSE-MIT), [ppv-lite86 0.2.21](PPV-LICENSE-MIT), [revm-precompile 36.0.3](REVM-LICENSE-MIT), [arkworks 0.5.0](ARK-LICENSE-MIT), [ecdsa 0.16.9](ECDSA-LICENSE-MIT), [subtle](SUBTLE-LICENSE), [sha2 0.10.9](SHA2-LICENSE-MIT) and [ripemd 0.1.3](RIPEMD-LICENSE-MIT). The [lockfile](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock) SHA-256 is `cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc`. The source compiler is [Rust 1.95.0](RUST-LICENSE-MIT). The target names `z_forks/revm-precompile` in its panic records. Published sources reproduce the selected bytes, leaving the precise fork revision open.

The replay reads generated post-ThinLTO objects, requires the previous unlinked source hashes and checks each target extent against the FDE. All 155 source fields were four-byte zero placeholders. The linker uses signed `S+A-P` or `GOT(S)+A-P` without reading a measured field to place it. Raw comparisons use no masks.

* **61 PC32 fields.** Source data determines literal size and contents. Pooled vectors use the first naturally aligned occurrence. Panic records require a relocated pointer to the matching file, length, line and column. When the SHA-2 file has two copies, choose the one nearest the already located revm panic records in the same compilation unit.
* **73 GOTPCREL fields.** Named dynamic relocations determine libc slots. Rust panic helpers and the subtle black box use [earlier source placements](../RE-002-node115-k256-link/rebuild.py). Each BLST slot has a unique pointer to a [previously linked C body](../RE-002-node115-blst-server-link/linked-code.bin) checked again against the ELF. The standard-library detector has a unique matching FDE outside this set. Its cache slot immediately precedes the initializer slot and points to aligned BSS storage. This placement was also observed in the separate uncredited detector.
* **21 PLT32 fields.** An independent callee section is searched among equal-size FDEs, excluding its own relocation placeholders only for that helper lookup. For repeated copies, the closest match is used. The same search locates the Rust functions behind indirect calls where possible.

Two helpers have different code generation. The 902-byte G2 input extractor lacks a complete match. Its source specifies four alternating `memcmp` and `blst_fp_from_bendian` calls followed by curve and subgroup predicates. A scan in the precompile range finds one FDE with that ordered call signature at 0x5c38f70, length 796. The 11,254-byte SHA-256 dispatcher also differs. Its source calls the [previously linked SHA-NI block routine](../RE-002-node115-p256-keccak-sha2-link/README.md). The unique direct caller within 128 KiB of that routine is the 11,391-byte dispatcher candidate at 0x5c63ed0 with a unique GOT entry. These are placement hypotheses tested by complete caller comparisons. No helper bytes are counted from these searches.

## Controls and limits

The two available rand_chacha versions both produce the unlinked 113-byte AVX helper. The 0.9.0 source needs a missing vendor path and line 257. Version 0.3.1 points to the present file and line 243, columns 30 and 31. It also reproduces the five refill functions. Using the first matching SHA-2 location pair left six differing bytes. The alternate-destination controls use an alternative copy when available or a 16-byte shift and fail in all 22 functions with 207 total mismatches.

The distinct helper lengths, fork revision, further precompiles, unmeasured imports and whole binary remain open. Earlier negative results are retained. No overall gate is advanced.

## Offline replay

From the repository root with cached crates, Rust 1.95.0 and pyelftools 0.33, run

```sh
packet=research/work-items/RE-002-node115-revm-crypto-link
harness=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2
target="$PWD/work/revm-crypto-link"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --target x86_64-unknown-linux-gnu --target-dir "$target" --manifest-path "$harness/Cargo.toml" -j 4
python3 -B "$packet/rebuild.py" "$target/x86_64-unknown-linux-gnu/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The fresh locked build and a separate sv2 build reproduced both output hashes.

```text
f118dc6e705c521b27d109e02f173228151c429b5b84d293365c91a19c1ea792  linked-code.bin
a267ed416e8d695d6ea45b96fa818547263aa72367737ae7588f6c3af52f8ffd  linked-comparison.json
```
