# RE-002 · zmij float formatting immediately before BLST in node #115

One clean build of [zmij 1.0.23](https://static.crates.io/crates/zmij/zmij-1.0.23.crate) reproduces all four original object hashes across three discovery cohorts. The [source-linked bytes](linked-code.bin) match **3,226 of 3,226 bytes** in four complete FDEs in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Including 38 bytes of LLD alignment through the first BLST function gives an exact 3,264-byte interval [0x5d0e0a0, 0x5d0ed60) with SHA-256 `2539124a013c9443d9fe3245a215b7cf723cf1c7da3f5d66559e0baf88b1de58`.

| Source | VA | Equal before placement | Raw matched bytes | Fixups |
|---|---|---:|---:|---:|
| [f32 formatter](../RE-002-node115-rust-tls-runtime-census/README.md) | 0x5d0e0a0 | 939 | 1,050 | 37 |
| [f64 formatter](../RE-002-node115-thinlto-wave3-census/README.md) | 0x5d0e4c0 | 868 | 945 | 26 |
| [to_decimal](../RE-002-node115-vendor-overflow-census/README.md) | 0x5d0e880 | 549 | 603 | 18 |
| [to_decimal](../RE-002-node115-vendor-overflow-census/README.md) | 0x5d0eae0 | 574 | 628 | 18 |

## Placement and controls

* Rust 1.95.0 builds the unmodified library with optimization level 3, overflow checks enabled, embedded bitcode off, stripped debug information and the source prefix remapped to /home/ubuntu/hl/code_Mainnet/z_vendor/zmij. This preserves the file paths in panic locations. A forced single codegen unit produces incompatible 697- and 728-byte decimal functions.
* The entire 17,152-byte STATIC_DATA table occurs once at 0x950b00. Each live file location has a source filename reference, path length, line and column. RELATIVE slots to the corresponding path and the complete 24-byte source records locate the 25 live entries, in compiler input order, at [0x64c7f40, 0x64c8198). Their end independently coincides with the [RocksDB data start](../RE-002-node115-rocksdb-snappy-source-link/README.md). The first record for bit.rs at line 517 also occurs at 0x64bf0f8. Only 0x64c7f40 supports the full ordered run. Substituting the other address causes two mismatches in each decimal function.
* The [standard library census](../RE-002-node115-std-census/README.md) anchors panic_fmt. The verifier separately links six panic_const overflow helper bodies from the pinned Rust libcore archive using the corresponding messages and panic_fmt GOT slot. Each helper has one complete matching FDE among GOT destinations. The remaining imports use the dynamic GOT. The [field records](linked-comparison.json) retain 44 PC32, four PLT32 and 51 GOTPCREL references. Moving the first destination by one byte breaks each full comparison. No node instruction operand supplies the candidate bytes.
* GNU as and Rust LLD reproduce the source's 16-byte section alignments in the placement order. The final interval is compared unmasked. Helper checks carry no further credit. The result identifies a working source build and leaves exact historical flags, runtime semantics and whole-image equivalence open.

## Offline replay

The crate SHA-256 is `29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b` at upstream commit `7b7cc48b58028e8af7be87e94c0c1c8936f1a57c`. The [MIT license](LICENSE-MIT) applies to the retained source-built functions. Use rustc 1.95.0 with its x86-64 Linux standard library and bundled LLD, GNU as and ar 2.47, Python 3.14.8 and pyelftools 0.33. Run from the repository root.

```sh
p=research/work-items/RE-002-node115-zmij-source-link
python3 -B "$p/rebuild.py" ~/.cargo/registry/cache/*/zmij-1.0.23.crate
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two clean builds and static comparisons produced the same outputs. No node or linked candidate was executed.

```text
41eab7fbae05c1b6cd8729625af204eca4421b31206614d3568f8af5c0a183a2 linked-code.bin
0e59c1b149e8d8929ec70874ec09db0b29df3ead10898edc39b63396fd642669 linked-comparison.json
```
