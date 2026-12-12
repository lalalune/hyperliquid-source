# RE-002 · Modular exponentiation and non-adjacent form

All **15,319 bytes across 12 registered FDEs** match Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The previous candidates matched 14,138 bytes. This resolves 1,181 differences in the selected functions. The analysis is static, based on checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

The [report](linked-comparison.json) maps canonical IDs to [concatenated source-generated function bodies](linked-code.bin) by offset and length. It covers the eleven registered aurora-engine-modexp operations in this range and the neighboring ark-ff integer `find_naf`. Nine previous candidates came from the [ThinLTO census](../RE-002-node115-thinlto-std-vendor-census/census.json) and three from the [overflow census](../RE-002-node115-vendor-overflow-census/census.json). Alignment gaps receive no credit.

## Sources and reconstruction

The existing [sv2 harness](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) uses [aurora-engine-modexp 1.2.0](AURORA-LICENSE-CC0), [ark-ff 0.5.0](ARK-LICENSE-MIT) and [Rust 1.95.0](RUST-LICENSE-MIT) for the selected bodies. The first crate declares CC0-1.0. Its license text is the SPDX CC0-1.0 text. Cargo checks all packages against the [lockfile](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock), SHA-256 `cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc`. The replay requires the original source digest and a complete FDE extent for every candidate.

* **208 GOTPCREL fields.** The [native census](../RE-002-node115-native-libs-wave3-tls-census/census.json) supplies named jemalloc malloc, calloc and sdallocx candidates. The [standard-library census](../RE-002-node115-std-census/census.json) identifies RawVec error handling, 128-bit unsigned division and remainder and arithmetic panic helpers. Each such target digest and extent is verified before requiring a unique GOT entry. Other panic slots come from the [RustCrypto](../RE-002-node115-k256-link/rebuild.py) and [arkworks](../RE-002-node115-ark-bn254-link/rebuild.py) source replays. The left-shift overflow path is additionally linked from the pinned sysroot against the exact message and panic formatting slot. Dynamic relocations name memcpy and memset.
* **42 PLT32 fields.** Named JUMP_SLOT and PLT entries identify the unwind stub. Direct calls use the compiled helper section to find complete equal-length FDEs with matching fixed bytes. Only original relocation fields are excluded during helper lookup. This method also locates the remaining Rust allocation helpers behind GOT entries. The nearest matching placement is used for repeated copies.
* **59 PC32 fields.** The source file suffix, target vendor spelling, compiled line and column, and RELATIVE file pointer identify the 57 Rust location records. Two references need a pooled eight-byte zero constant. An independent scan for RIP-relative LEA encodings in code starting at 0x1480000 excludes this entire cluster. The most frequently referenced aligned zero in rodata is at 0x459348 with 91 possible references. The next candidate has 47. These counts are a placement heuristic, without a claim that every byte sequence is an instruction.

The linker writes signed `S+A-P` or `GOT(S)+A-P` into the 309 original zero fields. It does not recover addresses from measured operands. Every final function comparison is unmasked.

## Controls and scope

Choosing the first aligned zero leaves three differing bytes each in `monsq` and `monpro`. The replay retains this control. Substituting this zero, adjacent location records and shifted call destinations together rejects all twelve functions with 324 total mismatches. The results do not establish the exact original graph or prove all helpers, allocation paths, data, padding or the entire ELF. No overall gate is advanced.

## Offline replay

From the repository root with Rust 1.95.0, cached crates and pyelftools 0.33, run

```sh
packet=research/work-items/RE-002-node115-aurora-modexp-link
harness=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2
target="$PWD/work/aurora-modexp-link"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --target x86_64-unknown-linux-gnu --target-dir "$target" --manifest-path "$harness/Cargo.toml" -j 4
python3 -B "$packet/rebuild.py" "$target/x86_64-unknown-linux-gnu/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Replaying a fresh locked build and a separate sv2 build reproduced both output hashes.

```text
f26279cf29ca08423c98793774e425062b85b52f6edc36dd0079bf77200e4a41  linked-code.bin
b09f0f2069463449b3d872876d9065e7c99133661aa7332232f2232e17405894  linked-comparison.json
```
