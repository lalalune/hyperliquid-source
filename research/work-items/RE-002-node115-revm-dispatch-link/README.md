# RE-002 · revm cryptographic dispatch and precompiles

All **14,781 bytes across 18 registered FDEs** match Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The previous candidates matched 14,110 bytes, leaving 671 differences now resolved. Static analysis only, baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

The [report](linked-comparison.json) indexes the [reconstructed bytes](linked-code.bin) by canonical ID, offset and length. Seventeen previous source hashes come from the [ThinLTO census](../RE-002-node115-thinlto-std-vendor-census/census.json) and the KZG wrapper from the [vendor census](../RE-002-node115-vendor-census/census.json). Coverage includes BLS12-381 pairing, point mapping, addition and multi-scalar multiplication, BN254 operations, BLAKE2, other hash precompiles, signature recovery and identity.

## Inputs

The [sv2 harness](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) uses [revm-precompile 36.0.3](REVM-LICENSE-MIT), [bytes 1.12.2](BYTES-LICENSE), [arkworks 0.5.0](ARK-LICENSE-MIT) and [Rust 1.95.0](RUST-LICENSE-MIT). The [lockfile](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock) SHA-256 is `cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc`. The replay loads post-ThinLTO objects, checks all prior source hashes and requires a complete target FDE for each compiled function. As in the [pairing replay](../RE-002-node115-revm-pairing-link/README.md), only displayed symbol names omit build-local LLVM suffixes.

## Global data and calls

The 24-byte initial value of `revm_precompile::interface::CRYPTO` occurs at 52 aligned positions in writable data. Only 0x64fe3d8 has a matching GOT reference, at 0x64ec358. The two 256-byte multi-scalar multiplication discount tables appear at 0x942e9e and 0x942f9e. The source words and GOT pointers distinguish them.

Five-slot promotable Bytes tables use the ordered source relocations. The distinct even and odd clone methods and their common uniqueness method independently constrain the table base. The two tables are at 0x64040e8 and 0x64040c0. The other three methods lacked exact helper matches in this build and receive no credit. The [static Bytes tables](../RE-002-node115-revm-static-bytes-link/README.md) use all five method templates. The identity wrapper needs both a local table and an external copy from the Bytes crate. The latter uses proximity to the independently located even clone.

Each 56-byte iterator table requires its complete source header and the intersection of possible bases from four method placements. Matching the two identical next-method templates alone leaves the G1 and G2 tables ambiguous. The advance and nth methods distinguish the two tables. Other data uses source constants, vendor-relative suffixes and relocated panic file pointers with matching line and column. Repeated 32-byte vectors use the first naturally aligned candidate.

The [allocation replay](../RE-002-node115-aurora-modexp-link/rebuild.py) supplies named allocator helpers and the unwind stub. The [arkworks helper search](../RE-002-node115-ark-bn254-link/rebuild.py) uses compiled callee sections against equal-size FDEs, excluding only their original relocation placeholders during lookup. The BN254 multi-pairing call uses the separately verified [wave 5 body](../RE-002-node115-revm-pairing-link/linked-code.bin) because its sv2 callee failed that search.

The linker fills 144 GOTPCREL, 39 PLT32 and 33 PC32 original zero placeholders using signed `GOT(S)+A-P` or `S+A-P`. All destinations are chosen without the measured operand. The final comparison checks every raw byte.

## Controls and scope

Using the nearest allocation growth routine instead of the sole candidate in the precompile range leaves one differing byte. Treating the external static Bytes table as local leaves three. Substitution of alternate placements or eight-byte shifts rejects all 18 candidates with 244 total mismatches. These tests do not establish all method implementations, runtime state, original fork revision, complete crate or whole binary. No overall gate advances.

## Offline replay

From the repository root with Rust 1.95.0, cached crates and pyelftools 0.33, run

```sh
packet=research/work-items/RE-002-node115-revm-dispatch-link
harness=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2
target="$PWD/work/revm-dispatch"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --target x86_64-unknown-linux-gnu --target-dir "$target" --manifest-path "$harness/Cargo.toml" -j 4
python3 -B "$packet/rebuild.py" "$target/x86_64-unknown-linux-gnu/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

A fresh locked build and a separate archived sv2 build reproduced both hashes.

```text
58c27da501a9553baff238e4d4fe8b56cfd9ec779fca025dfaed35ff2a361871  linked-code.bin
f8797e90060805898972aec037132d68c5d049590ca96913730130d12d69b8a3  linked-comparison.json
```
