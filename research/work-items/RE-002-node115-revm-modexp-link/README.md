# RE-002 · Modular exponentiation gas schedules

The [linked functions](linked-code.bin) match all **7,438 bytes in six registered FDEs** in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The earlier candidates matched 7,162 bytes, leaving 276 differences now resolved. Static analysis only, baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

The [report](linked-comparison.json) records original source hashes, target hashes, placements and controls. The [sv2 build](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) provides Berlin, Byzantium and Osaka runners. The [wave 3 build](../RE-002-node115-thinlto-wave3-census/w3_revm41/Cargo.toml) supplies the three corresponding gas calculations. The two builds use [revm-precompile 36.0.3 and 41.0.0](REVM-LICENSE-MIT), [bytes](BYTES-LICENSE) and [Rust 1.95.0](RUST-LICENSE-MIT). Cargo checks the public sources against both original lockfiles. Their digests are recorded in the report.

## Placement

The replay requires matching source section digests and complete target FDE extents. The three runners call the GOT slots pointing to their respective gas functions. The [dispatch replay](../RE-002-node115-revm-dispatch-link/README.md) supplies the independently placed CRYPTO object, Bytes tables and related helpers. The [earlier census](../RE-002-node115-thinlto-std-vendor-census/census.json) identifies the 222-byte vector conversion at 0x161cc70 after the 230-byte sv2 candidate for that helper failed the extent check. Its target hash and GOT entry are checked. Rust panic locations come from the compiled line and column and the target's `z_forks/revm-precompile/src/modexp.rs` path. Among repeated slice error messages, the nearest copy preceding the G1 discount table is used.

The wave 3 `ruint` division helper is 5,775 bytes and lacks an equal-length helper match. The replay looks for GOT-addressable FDEs within 25% of the compiled length and checks the ordered file names and columns of 13 division panic locations. Lines must agree up to a constant shift in each file. Two candidates fit. Both have zero shifts except `knuth.rs`, which has a seven-line shift. The replay splits the source into 16-byte chunks and excludes chunks containing source relocation fields. Of the remaining 337 chunks, 102 appear in the 5,874-byte routine at 0x144dde0 and 40 in the 6,477-byte routine at 0x43c1f50. The higher-scoring hypothesis resolves all four GOT references across the three gas functions. Selecting the other candidate leaves eight wrong bytes and rejects all three functions. Neither division helper earns credit.

With these placements the linker writes 68 GOTPCREL, 14 PC32 and nine PLT32 fields using signed `GOT(S)+A-P` or `S+A-P`. No placement uses the displacement being measured. The final comparison checks every byte without masks. Rotating gas schedules, using a different slice message and shifting other placements leaves 102 incorrect bytes and rejects all six candidates. Original graph, helper implementation, other functions and complete image equivalence remain open.

## Offline replay

From the repository root with Rust 1.95.0, cached crates and pyelftools 0.33, run

```sh
r=research/work-items/RE-002-node115
packet=$r-revm-modexp-link
work="$PWD/work/revm-modexp"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 4 \
  --manifest-path "$r-thinlto-std-vendor-census/sv2/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --target-dir "$work/sv2"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 4 \
  --manifest-path "$r-thinlto-wave3-census/w3_revm41/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --target-dir "$work/wave3"
deps=x86_64-unknown-linux-gnu/release/deps
python3 -B "$packet/rebuild.py" "$work/sv2/$deps" "$work/wave3/$deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The unchanged wave 3 harness compiled with warnings about an unused import and unnecessary mutability. Replays against the fresh builds and separately archived objects produced identical outputs.

```text
68cf87e5cf59d628628d0b5b1eebd60391bff1d739738cc7bccefb194844035c  linked-code.bin
954d8a05bcc9bfb9c3671072b55e8da3799c958e894a8af58012c876bbd04dc5  linked-comparison.json
```
