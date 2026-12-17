# RE-002 · KZG evaluation and Arkworks formatting

[Two complete FDEs](linked-code.bin) match all 801 bytes in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The earlier unlinked candidates matched 736 bytes. The [comparison](linked-comparison.json) records the 19 source fields, original hashes, linked hashes and controls. This packet uses static analysis at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`. No captured executable or generated harness ran.

| Registered interval | Source | Length | Prior equal bytes | Wrong placement differences |
|---|---|---:|---:|---:|
| node115-w2-thinlto-5bee620 | ark-serialize error Debug | 391 | 350 | 28 |
| node115-vendor-5c3afb0 | revm-precompile KZG run | 410 | 386 | 8 |

The sources are [ark-serialize 0.5.0](ARK-LICENSE-MIT), [revm-precompile 36.0.3](REVM-LICENSE-MIT), [bytes](BYTES-LICENSE) and [Rust 1.95.0](RUST-LICENSE-MIT). The [sv2](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) ThinLTO output contains the formatter in a revm-precompile code unit. The [non-LTO candidate](../RE-002-node115-vendor-census/gcc-revm4003/Cargo.toml) provides the KZG runner and OnceLock helper. Both lockfile hashes appear in the report.

## Source placements and controls

The formatter's jump table has four compiled targets within its own FDE. One read-only table reproduces all four signed relative branches. The four variant names occur together once in object section order, spanning 47 bytes. Several punctuation strings occur thousands of times individually. The eleven ordered core strings between the first and last references form a unique 140-byte run. The three compiled PadAdapter methods intersect in a single 48-byte vtable. The 19-byte write_fmt method alone has 83 placement candidates.

The formatter calls a nine-byte adapter twice. Its fixed instruction pattern matches 101 FDEs. The compiled reference to the standard library IO error representation identifies one 1,237-byte helper outside its own relocation fields and then one GOT slot. Eight adapter bodies use that slot. The closest one to the formatter predicts both calls. This local-copy rule is a layout inference. During investigation I compared independent candidate encodings against the target. Replay uses the compiled references, code and independent data before comparing the measured bytes.

The KZG runner shares a 24-byte CRYPTO object with the [dispatch replay](../RE-002-node115-revm-dispatch-link/README.md). Both builds have the same initial data. There is one matching GOT-addressable global. The source vtable has the five [Bytes methods](../RE-002-node115-revm-static-bytes-link/README.md) in order. Choose the table with the first following static clone. A 64-byte constant occurs once. The 69-byte OnceLock initializer has one FDE matching all non-relocation bytes.

The final linked sections use signed PC-relative displacements and source addends. There are no final masks. Choosing first literals and table plus the nearest unfiltered adapter leaves 25 bytes wrong. Alternate addresses or an eight-byte shift reject both routines with 36 differing bytes. No helper, data, source graph, complete dependency or whole-ELF equivalence follows from this comparison.

## Offline replay

Use cached crates, Rust 1.95.0 and pyelftools 0.33. The committed non-LTO manifest refers to a missing empty library file. The archived harness has a zero-byte file. Recreate it only in the scratch copy.

```sh
r=research/work-items/RE-002-node115
packet=$r-kzg-ark-link
work="$PWD/work/kzg-ark"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$r-thinlto-std-vendor-census/sv2/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --target-dir "$work/sv2"
mkdir -p "$work/rv/src"
cp "$r-vendor-census/gcc-revm4003/Cargo.toml" "$r-vendor-census/gcc-revm4003/Cargo.lock" "$work/rv/"
touch "$work/rv/src/lib.rs"
RUSTFLAGS='-C overflow-checks=yes' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$work/rv/Cargo.toml" --target x86_64-unknown-linux-gnu --target-dir "$work/non-lto"
python3 -B "$packet/rebuild.py" "$work/sv2/x86_64-unknown-linux-gnu/release/deps" \
  "$work/non-lto/x86_64-unknown-linux-gnu/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Fresh and separately archived objects reproduced both hashes.

```text
aa58dca77e4810b487288d89b77e6afb3ccc3072abcb11927f991f0badc9c985  linked-code.bin
a3c73bc7c5077e4b6322488258f4695a511a4119d7cde5d3be18b3e609604fd4  linked-comparison.json
```
