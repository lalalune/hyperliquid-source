# RE-002 · Eight remaining Zstandard census bodies in node #115

All **19,811 bytes** across the eight FDEs held out of the [initial source link](../RE-002-node115-zstd-source-link/README.md) match Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The unlinked objects agreed at 18,860 positions. The 301 relocations comprise 97 PC32, 174 PLT32 and 30 REX_GOTPCRELX fields. The [raw linked bodies](linked-code.bin) use no masks, target operand bytes or target instruction patching. [Per-field records](linked-comparison.json) identify every address, FDE, body hash and rejected alternate binding.

Together the two Zstandard packets and 76 original raw matches account for all **440 disjoint census windows and 874,471 code bytes** in the foundation component's two native cohorts at baseline `1be086991fa0c2cfed7c72961074473ba3140f56`. This result covers the census only. Further code and data outside the census, the precise version of the Rust wrapper, the original full link and runtime behavior remain open.

## Independent placement evidence

1. A separate LLD probe of the [locked RocksDB build](../RE-002-node115-native-libs-wave2-census/rocksdb0210/Cargo.lock) links only librocksdb.a and libsnappy.a. The roots are the public open, get, put and close C entry points. Section garbage collection is enabled. External references may remain unresolved because this probe tests layout only and is never executed. The highest four .bss addends of GOT RELATIVE relocations have slot spacings of 0, 120, 128 and 136 bytes and addend spacings of 0, 320, 448 and 736 bytes relative to the first. Exactly one group of node GOT relocations has both patterns. Its first slot is 0x64edf98 with addend 0x6507fe0.
2. From that anchor the [link map records](linked-comparison.json) cover 158 aligned input sections ending at Snappy's pattern table. The distance from the fourth anchor to the end is 0x1340 bytes, predicting 0x65082c0 + 0x1340 = 0x6509600. This uses no Snappy or Zstandard instruction displacements. The inferred following .bss layout packs the four referenced Zstandard input sections in object order derived from function placements, using each section's own alignment. The byte in zstd_decompress.o starts at 0x6509600, the fastcover.o time and display-level words at 0x6509608 and 0x6509610, and the pool.o context at 0x6509614. NOBITS storage has no file-backed contents to compare.
3. The three pool functions referenced by live source sections fit in order between COVER_selectDict and the v01 FSE_readNCount body. All three linked helper FDEs compare exactly at 0x62adf30, 0x62adf40 and 0x62adf50, including the predicted context address in POOL_create. They are witnesses outside the eight-body count. POOL_create_advanced and POOL_joinJobs have equivalent shapes to two of these stubs, but the source references select POOL_create and POOL_free.
4. Of 19 live byte-aligned, NUL-terminated source string fragments, 17 have a single whole-string hit following a NUL in .rodata. Their enclosing interval [0x431220, 0x450001) contains just one standalone one-space string at 0x433058 and one empty string at 0x4376fd. Across .rodata they have 186 and 164,710 candidate positions respectively.
5. The replay places the other fields using the original packet's source sections, data tables, compiler addends and ELF imports. Each field is computed as destination plus addend minus field VA. All 14 formerly unresolved bindings have independent negative controls. Substituting another occurrence with identical string contents, moving a zero-storage binding by eight bytes or swapping the two pool call targets breaks the corresponding full-FDE comparison. A separate control checks POOL_create's context address.

## Offline replay

Use Python 3.14.8 with pyelftools 0.33, Ubuntu 24.04 GCC/G++ 13.3.0-6ubuntu2~24.04.1, binutils 2.42 and rustc/Cargo 1.95.0 with its bundled LLD 22.1.2. The source cache needs the locked archives for both manifests. The [librocksdb-sys 0.11.0+8.1.1 archive](https://static.crates.io/crates/librocksdb-sys/librocksdb-sys-0.11.0+8.1.1.crate) is checked against its lockfile. Only section and relocation metadata from that separate link is retained. All eight emitted bodies come from [zstd-sys 2.0.13+zstd.1.5.6](https://static.crates.io/crates/zstd-sys/zstd-sys-2.0.13+zstd.1.5.6.crate), SHA-256 `38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa`, under the [upstream BSD terms](ZSTANDARD-LICENSE). Its own locked source is unpacked and built afresh on each verification.

```sh
p=research/work-items/RE-002-node115-zstd-tail-link
r=research/work-items/RE-002-node115-native-libs-wave2-census/rocksdb0210
u="$PWD/work/ubuntu-gcc13/bin"
export CC="$u/gcc" CXX="$u/g++" AR="$u/ar" RANLIB="$u/ranlib"
cargo +1.95.0 build --offline --locked --release --manifest-path "$r/Cargo.toml" --target-dir "$PWD/work/rdbfresh" -j6
python3 -B "$p/rebuild.py" --toolchain "$u" --cache ~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f --rdb-dir work/rdbfresh/release/build/librocksdb-sys-*/out
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The clean RocksDB build and a preexisting build produced identical archive hashes. Both inputs are pinned in the replay.

```text
932ae219fa902027d7e62c676642801e8b44d7eabffd4803b0074de04a1fc477  librocksdb.a
9e2209344ec444814762d98895538b87f995bc5f167c9b0a6c0641f7e40ff5db  libsnappy.a
8 newly matched bodies, 19811 code bytes, 301 fixups, 14 rejected bindings
8b2ad82f751aaba15b1d2774e02b3232d237540ece4a03e17ccf2de469c81c26 linked-code.bin
26587ad9fcbb9127c45ceb575f7c0f01b3edb8960d6df8b69bd3c61c8c56661e linked-comparison.json
```
