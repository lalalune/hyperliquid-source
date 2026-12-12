# RE-002 · Precompile registry

[Three complete FDEs](linked-code.bin) match 9,403 bytes of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The earlier registered sections matched 8,910 of these bytes. The [comparison](linked-comparison.json) gives the prior IDs, offsets, hashes and all 157 source relocations. No captured code executed. Baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

| Address | Function | Earlier equal bytes | Linked equal bytes | Wrong placement differences |
|---|---|---:|---:|---:|
| 0x5c17bd0 | Precompiles::extend | 2,263 | 2,316 | 18 |
| 0x5c184e0 | Precompiles::extend | 1,847 | 1,906 | 20 |
| 0x5c18c60 | init_precompiles | 4,800 | 5,181 | 143 |

## Placement evidence

The [wave 5 build](../RE-002-node115-rust-vendor-wave5-census/w5_evm_alloy_revm41/Cargo.toml) of [revm-precompile 41.0.0](REVM-LICENSE-MIT) emits the exact unlinked section hashes recorded by [zforks wave 2](../RE-002-node115-zforks-wave2-byte-matches/records.json) and [wave 4](../RE-002-node115-zforks-wave4-byte-matches/records.json). The public dependency graph includes [Rust](RUST-LICENSE-MIT), [alloy-primitives](ALLOY-LICENSE-MIT), [hashbrown](HASHBROWN-LICENSE-MIT) and [foldhash](FOLDHASH-LICENSE-ZLIB). The lockfiles and both source layouts are recorded in the report. The alloy license comes from [its Cargo VCS commit](https://github.com/alloy-rs/core/blob/87080853083c909b34f8c8cff3622570c114985d/LICENSE-MIT).

* For the three jump tables, the source ELF describes each arm by a local text symbol and addend. Computing all destination addresses from the FDE start yields one table per function in .rodata with 19, 19 and 38 entries. Every signed 32-bit difference relative to the table start must match.
* The 23 precompile descriptors each occupy 56 bytes with one function pointer relocation at offset 24. Search .data.rel.ro for each compiled record with a RELATIVE entry at that position. Intersect the possible run starts in source section order. There is one full run at 0x64c04c8. Each method points to a known FDE. No credit is claimed for descriptor or method bytes by this test.
* The four array cleanup routines have identical fixed code. Using their wave 5 object order leaves nine differing bytes. During investigation I compared alternative helper orders against the complete functions. The [wave 3 revm41 build](../RE-002-node115-thinlto-wave3-census/w3_revm41/Cargo.toml) predicts the matching order independently at replay. Pair the initializers, the longer extend routines and the shorter extend routines, then pair their ordered array cleanup references. Map the four wave 3 source section indices to the four matching FDEs in address order. This is a tested layout hypothesis. It does not prove the original compiler graph. The replay computes the chosen addresses before the comparisons and tests all 24 permutations. The other 23 orders leave between six and seventeen differences.
* Inter-routine calls resolve by source symbol. The 662-byte Default helper has one full-length match outside its source fields, including four TLS fields excluded for this helper lookup alone. Other helpers use the [pairing](../RE-002-node115-revm-pairing-link/README.md) and [Aurora](../RE-002-node115-aurora-modexp-link/README.md) placement checks and the pinned Rust core archive. No helper search confers independent credit.

The linker replaces four-byte zero fields using the object addend and the PC-relative difference to the selected location or GOT entry. The final comparison is unmasked. Choosing the nearest cleanup routine and first descriptor leaves 36 differing bytes. Substituting another placement where possible and shifting unique ones by eight bytes leaves 181 differences. Remaining precompiles, dependencies and whole-ELF identity remain open.

## Offline replay

With cached crates, Rust 1.95.0 and pyelftools 0.33, from the repository root run

```sh
r=research/work-items/RE-002-node115
packet=$r-revm-precompiles-link
work="$PWD/work/revm-precompiles"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$r-thinlto-wave3-census/w3_revm41/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --target-dir "$work/wave3"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$r-rust-vendor-wave5-census/w5_evm_alloy_revm41/Cargo.toml" \
  --target-dir "$work/wave5"
python3 -B "$packet/rebuild.py" "$work/wave3/x86_64-unknown-linux-gnu/release/deps" "$work/wave5/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Fresh and separately archived release objects reproduced these hashes.

```text
e92dcbbff5e4ff3fc4f3308db01314cd31a7785b5eca595cce252b70c03fafd0  linked-code.bin
ca726552a54006d8d4ff716cd0d0f5ce52dfa3f4f567744de2d5c4f2c29ebb12  linked-comparison.json
```
