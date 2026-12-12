# RE-002 · BLAKE3 Rust dispatch and portable hashing

[Seventeen complete FDEs](linked-code.bin) match 9,175 bytes of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The 14 earlier unlinked sections matched 8,322 of their 9,040 bytes. Linking resolves all 718 differences. Three unregistered formatting routines add 135 bytes. The [report](linked-comparison.json) gives IDs, hashes, source members, offsets and every field destination. Static analysis only at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

The [sv1 ThinLTO build](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml) and [runtime census archive build](../RE-002-node115-rust-tls-runtime-census/rt_rlib_tls_ovf/Cargo.toml) use [BLAKE3 1.7.0](BLAKE3-LICENSE-CC0), [arrayvec 0.7.8](ARRAYVEC-LICENSE-MIT) and [Rust 1.95.0](RUST-LICENSE-MIT). Their lock digests and original object hashes appear in the report. Each prior body must match its precise census source hash.

## Comparison

* The chunk update, output reader, subtree compression, finalization, CV stack merge, platform detection, platform dispatch and portable hash_many routines reference 11 native assembly functions. The [earlier native packet](../RE-002-node115-native-dependency-recovery/README.md) verifies those implementations separately from BLAKE3 1.8.5 assembly. Recheck its hashes and locate GOT slots by RELATIVE entries. Identical linked assembly does not distinguish upstream releases.
* The standard library detect_and_initialize helper is separate from these measured windows. Check its unique source match and full census hash before following its one source-declared CACHE GOT reference. The measured Platform::detect uses the same compiled global. No standard library bytes are credited by that lookup.
* Reconstruct jump-table arms from local symbol offsets in the compiled objects. Check all signed differences against read-only tables. The two common panic literals occur 44 and 96 times in isolation. They occur together once immediately before the aligned 40-byte table of compiled sizes. Each source location needs an exact vendor file suffix, line, column, string length and relocated pointer.
* The two eight-byte arrayvec error vtables occur together in ThinLTO section order. Their methods point to 0x160c3f0. The preceding 32-byte array variant in the archive points to 0x160c430. Those two 58-byte Debug sections use the same source pattern. The error text descriptor is the nearer of two copies. One 19-byte Display candidate lies within the BLAKE3 range at 0x160bda0. All three helpers are compared without masks.

There are 105 GOTPCREL, 76 PC32 and 11 PLT32 fields. The replay computes signed differences from the original ELF addends and chosen placements. Candidate encodings were tested during exploration. Replay derives all locations independently before comparing measured fields. Only helper searches ignore the source relocation placeholders. Reported symbol labels omit numeric LLVM suffixes.

Choosing first copies leaves 13 differing bytes. Changing to alternative placements or moving a single-choice location by eight bytes rejects all 17 functions with 208 differences. The 2,350-byte FDE at 0x160b3a0 remains open. The archive's Hasher::update candidate was only 1,792 bytes. No complete dependency, original build or whole-image equivalence is inferred.

## Offline replay

Run from the repository root with cached crates, Rust 1.95.0 and pyelftools 0.33.

```sh
r=research/work-items/RE-002-node115
packet=$r-blake3-rust-link
work="$PWD/work/blake3-rust"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$r-thinlto-std-vendor-census/sv1/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --target-dir "$work/sv1"
cargo +1.95.0 build --offline --locked --release -j 3 --package blake3@1.7.0 \
  --manifest-path "$r-rust-tls-runtime-census/rt_rlib_tls_ovf/Cargo.toml" \
  --target-dir "$work/runtime"
python3 -B "$packet/rebuild.py" "$work/sv1/x86_64-unknown-linux-gnu/release/deps" "$work/runtime/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Fresh and separately archived objects reproduced both hashes.

```text
1f294c598e8905130bc0d1deee80cb2a54022d8a3fe62ad89b918cac4f8617d0  linked-code.bin
6d35705d835651309be49c8b13f7e20423a0ba258b4f26d6ad941a514129fbd6  linked-comparison.json
```
