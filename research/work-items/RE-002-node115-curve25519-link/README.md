# RE-002 · Curve25519 serial u64 operations in node #115

All **21,622 bytes** in the contiguous range `[0x168be70, 0x16912e6)` match. The range comprises **23 complete FDEs covering 21,445 bytes** and 177 bytes of generated 0xcc alignment. The Linux x86-64 node #115 SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The baseline checkout was `1be086991fa0c2cfed7c72961074473ba3140f56`. No captured program was run.

The [linked code](linked-code.bin) and [report](linked-comparison.json) cover 20 previous relocation-qualified functions, two already-exact functions and one newly identified function. The 20 prior candidates moved from 18,034 of 19,113 bytes to all 19,113 bytes. The two exact functions retain their 825 bytes of prior coverage. The newly identified 1,507-byte FDE at 0x168c760 implements `FieldElement51::sqrt_ratio_i`. The original rlib version has a different length of 1,026 bytes. Its negative result and source hash are retained.

## Source and placement evidence

The [sv1 lockfile](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock) supplies [curve25519-dalek-ng 4.1.1](CURVE-LICENSE) and [subtle-ng 2.5.0](SUBTLE-NG-LICENSE). The replay uses an optimized release rlib and a separate ThinLTO build of [a small Rust driver](exercise.rs). The driver forces code generation for point decompression and variable-time double scalar multiplication. It is only compiled. The comparison accepts library codegen units exclusively.

All 22 previously measured object section hashes agree with the [vendor](../RE-002-node115-vendor-census/census.json), [overflow](../RE-002-node115-vendor-overflow-census/census.json) or [wave 3](../RE-002-node115-thinlto-wave3-census/census.json) evidence. Exactly one FDE between these remains after accounting for the old candidates. Its extent selects the ThinLTO square-root routine. Every function in the range is aligned to 16 bytes and the full linked range is compared with no masks.

* The 179 GOTPCREL and four PLT32 fields resolve through the library's complete source symbols and the target's GOT RELATIVE addends. Symbol association ignores the Rust build hash and optional LLVM suffix, preserving the operator and concrete type. Every resolution requires one corresponding address. The [k256 replay](../RE-002-node115-k256-link/rebuild.py) supplies external Rust panic and memcpy bindings.
* Two complete relocation-free 11-byte `black_box` helpers exist. Only the slot at 0x64e2008 falls among the neighboring curve library GOT bindings. The alternative 0x64e0bb0 is retained as a control.
* The 97 PC32 fields refer to locations and constants. The independent compiled file suffix, line and column identify each target location by the vendor path and the RELATIVE file pointer. The reference set covers all 69 curve source locations. The public tables and constants, including a 7,680-byte table, require a unique raw occurrence in target rodata.

The replay writes each signed field from the independently determined destination, its source addend and its placement. No measured operand is used to populate a field.

## Operator disambiguation and controls

The previous census at 0x1690f30 selected an addition symbol among identical unlinked sections. The addition and subtraction candidates have the same unlinked instructions and five identical fields. Their sixth field, at offset 219, binds a different projective helper. The addition contract misses exactly byte 219. **The subtraction contract matches all 331 bytes.** Owned and borrowed variants of this operator remain ambiguous. The source name in the report identifies one working representative.

Substituting the other `black_box` binding and moving the other destinations by eight bytes changes 294 bytes across the 21 bodies containing relocations. The two relocation-free bodies are unchanged. These observations do not establish the original Cargo graph, runtime behavior, unwind metadata or whole-node equivalence.

## Offline replay

The tested tools were rustc 1.95.0, GNU ar, Python 3.14.8 and pyelftools 0.33. With the locked crate archives cached, run from the repository root.

```sh
packet=research/work-items/RE-002-node115-curve25519-link
manifest=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml
triple=x86_64-unknown-linux-gnu
a="$PWD/work/curve-rlib"
b="$PWD/work/curve-thin"
CARGO_PROFILE_RELEASE_LTO=false cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$manifest" --target "$triple" --target-dir "$a" --package curve25519-dalek-ng@4.1.1
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$manifest" --target "$triple" --target-dir "$b" --package curve25519-dalek-ng@4.1.1
python3 -B "$packet/rebuild.py" "$a/$triple/release/deps" "$b/$triple/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Two replays using the same release rlib and separate ThinLTO input builds reproduced the same digests.

```text
f16e29c38c93cd49d5d175974d70ed376a78336902a455fb63083dd321262da5  linked-code.bin
88232f147ebbc677b073d01ee320615d653ef2f1d14bb0d8265b5f160cc348f7  linked-comparison.json
```
