# RE-002 · Completing the Zstandard text interval in node #115

All **881,442 consecutive bytes** of [0x620dd50, 0x62e5072) agree with the independently linked source for Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The complete interval consists of 485 C FDEs totaling 875,139 bytes, a 2,418-byte assembly section and 3,885 linker alignment bytes.

At baseline `1be086991fa0c2cfed7c72961074473ba3140f56`, the registry already included 440 C FDEs and two assembly spans here. The [additional code](linked-code.bin) covers 45 disjoint FDEs with **668 of 668 bytes** matching after placement, up from 577 unlinked. The [records](linked-comparison.json) identify each new interval by its hexadecimal start VA with the node115-zstd-link prefix. The extra bodies include the three previously uncounted pool witnesses and the ZSTD_isError helper. They cover cold sections, small thunks, scalar accessors and dispatch wrappers. Equal machine code alone cannot uniquely distinguish aliases.

## Live sections and placement

The [RocksDB and Snappy source link](../RE-002-node115-rocksdb-snappy-source-link/README.md) resolves 20 calls to distinct public Zstandard or dictionary entry points. Feeding only those names to LLD with section garbage collection retains exactly the 485 C function sections and the assembly section. The [preceding text end](../RE-002-node115-rocksdb-snappy-text-tail/README.md) and object alignments place every section in link order. This placement agrees with all 20 external destinations, every matching FDE start and end, and the 440 original source hashes. The probe's uniform 0xcc fill supplies padding between sections.

The replay uses the [initial source link](../RE-002-node115-zstd-source-link/README.md) for the source read-only tables, import binding and linker formulas and the [second source link](../RE-002-node115-zstd-tail-link/README.md) for the small string and BSS placements. It recomputes the full interval using compiler-produced bytes and relocation records. No masks or target operands are used to assemble it. The 26 new bodies with 28 source fixups reject a one-byte destination change. Each of the 19 bodies without fixups rejects an opcode bit flip. The full range also fails at a one-byte shifted address. These are static checks for a foundation dependency interval. Other data, unique wrapper identity, runtime behavior and full node equivalence remain open.

## Replay

Use Ubuntu 24.04 GCC 13.3.0-6ubuntu2~24.04.1, binutils 2.42, Cargo/rustc 1.95.0 with LLD 22.1.2 and Python 3.14.8 with pyelftools 0.33. The [locked manifest](../RE-002-node115-native-libs-wave2-census/zstd2013-156/Cargo.lock) pins [zstd-sys 2.0.13+zstd.1.5.6](https://static.crates.io/crates/zstd-sys/zstd-sys-2.0.13+zstd.1.5.6.crate). Its C and assembler sources retain the [upstream BSD license](ZSTANDARD-LICENSE). From the repository root with the locked archives cached, run

```sh
p=research/work-items/RE-002-node115-zstd-text-tail
w=research/work-items/RE-002-node115-native-libs-wave2-census
u="$PWD/work/ubuntu-gcc13/bin"
export CC="$u/gcc" AR="$u/ar" RANLIB="$u/ranlib"
cargo +1.95.0 build --offline --locked --release --manifest-path "$w/zstd2013-156/Cargo.toml" --target-dir "$PWD/work/obj" -j4
python3 -B "$p/rebuild.py" --zstd-dir work/obj/release/build/zstd-sys-*/out
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier authenticates libzstd.a with SHA-256 `f6cd47bcac27b3d0833ce7e07ad65aad29ce7a274d8ab8d94f9f1aee91736b29`. Two offline relinks produced these results.

```text
45 new FDEs, 668 new bytes, 881442 contiguous bytes
c840ef422a669a42247fe3e94e3e6d8d057539684b38c8098049583b26de6905 complete Zstandard interval
a9b0bed63b12c8e36df2eef80f121ecae70cd8e821226e72fb4a7289d79bdef2 linked-code.bin
c19a30da284d31f1ffe9cb942b7567fb48adf6fa1d15265c3462382573ebf26d linked-comparison.json
```
