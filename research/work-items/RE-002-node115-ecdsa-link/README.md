# RE-002 · ECDSA and BN254 wrappers

The [reconstructed code](linked-code.bin) matches all **6,186 bytes in seven registered FDEs** in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The earlier unlinked candidates matched 5,828 bytes. All 358 remaining differences in these windows resolve. Static analysis only, baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`. Neither node nor generated harnesses were executed.

The [report](linked-comparison.json) indexes the code by canonical ID, offset and length. It includes prehashed signing and verification, signature construction, public key decoding, P-256 verification and the BN254 G1 multiplication and encoding wrappers. These are dependency code comparisons only.

## Sources

The [sv2](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml), [wave 3 revm41](../RE-002-node115-thinlto-wave3-census/w3_revm41/Cargo.toml) and [wave 3 alloy25](../RE-002-node115-thinlto-wave3-census/w3_alloy25/Cargo.toml) harnesses supply codegen units from published [ecdsa 0.16.9](ECDSA-LICENSE-MIT), [k256](K256-LICENSE-MIT), [p256](P256-LICENSE-MIT), [subtle](SUBTLE-LICENSE), [crypto-bigint](BIGINT-LICENSE-MIT), [sec1](SEC1-LICENSE-MIT), [primeorder](PRIMEORDER-LICENSE-MIT), [elliptic-curve](ELLIPTIC-LICENSE-MIT), [revm-precompile](REVM-LICENSE-MIT), [arkworks](ARK-LICENSE-MIT) and [Rust 1.95.0](RUST-LICENSE-MIT). The report identifies all three lockfiles and their digests. Cargo checks source packages against their pinned checksums.

## Placement

Each original section must match its previous source digest and complete target FDE extent. The replay uses only compiled objects, earlier independent anchors, target data and helper searches to form candidate addresses. During exploration, candidate encodings were compared to narrow ambiguous placements. The retained rules are hypotheses tested against #115. The replay does not extract any destination from the operand being measured.

* **27 PLT32 fields.** The [arkworks helper search](../RE-002-node115-ark-bn254-link/rebuild.py) checks the fixed bytes of the complete compiled callee against equal-size FDEs. Its source relocation fields are excluded for that lookup only. The 377-byte sv2 encoded-point candidate lacked a matching extent. The 373-byte alloy25 candidate matches the registered source and target, also resolving the P-256 wrapper's call.
* **42 GOTPCREL fields.** The [RustCrypto import replay](../RE-002-node115-k256-link/rebuild.py) places the subtle black box and common panic paths. The [allocation replay](../RE-002-node115-aurora-modexp-link/rebuild.py) supplies deallocation and unwinding. Other external helpers come from the locked objects and pinned sysroot. Repeated GOT slots generally use ascending order. For the repeated assertion routine used by P-256, the slot nearest the scalar routine slots is selected.
* **34 PC32 fields.** Source literals are matched at the section alignment, using natural alignment for 16-byte and 32-byte constants. Pick the last aligned copy for the 88-byte point and 11-byte tag message. The length word precedes the [independently located zero](../RE-002-node115-aurora-modexp-link/README.md). The one-byte assertion constants are adjacent to the first copy of a compiled 65-byte signed-digit sequence and the last copy of the compiled parity error text. Panic records require the public source suffix, line, column and a RELATIVE file pointer. Repeated locations use the later records in the precompile cluster, with distinct placements for the two subtle assertion sites. Debug tables require the full compiled header and compatible method pointers.

The linker writes signed `S+A-P` or `GOT(S)+A-P` into original zero placeholders. Only displayed LLVM names omit the build-local numeric suffix. The final function comparisons are completely unmasked.

## Controls and scope

The first-choice control leaves 44 wrong bytes across four functions. Alternate placements or eight-byte shifts reject all seven functions with 143 mismatches. These source matches do not prove unique upstream versions, runtime behavior, exact helpers outside the reported functions, the complete cryptographic stack or whole-image equivalence. No overall gate advances.

## Offline replay

From the repository root with Rust 1.95.0, cached crates and pyelftools 0.33, run

```sh
r=research/work-items/RE-002-node115
packet=$r-ecdsa-link
work="$PWD/work/ecdsa"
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
13bd3c9aa850e5b19dae07a7f10dd3823a44f8cb7697a522285b8d9d7d88aa10  linked-code.bin
702e4984168b1ab988d96c973019ffdfb296ca24cdaa774ddd16dabb827d4a5c  linked-comparison.json
```
