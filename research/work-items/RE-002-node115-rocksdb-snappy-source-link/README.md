# RE-002 · RocksDB and Snappy source link for node #115

The [source-built code](linked-code.bin) matches **4,334,398 of 4,334,398 bytes** across 6,890 complete dependency FDEs of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Unlinked objects agreed at 3,995,758 positions. This includes 6,114 windows from the [vendor census](../RE-002-node115-vendor-census/README.md) and 776 from the [second native census](../RE-002-node115-native-libs-wave2-census/README.md). Fifteen Snappy bodies contribute 9,455 of the new bytes.

The verifier also checks the 336 previously equal bodies. At baseline `1be086991fa0c2cfed7c72961074473ba3140f56`, the combined librocksdb-sys denominator in those two foundation cohorts is **7,226 disjoint FDEs and 4,385,788 bytes**, all raw equal after placement. The scope excludes 2,995 more FDEs in the surrounding link layout. The packet makes no whole-library, Rust wrapper, runtime, original lockfile or whole-ELF claim.

## Header version and licensing

The original [RocksDB probe](../RE-002-node115-native-libs-wave2-census/rocksdb0210/Cargo.toml) pins rocksdb 0.21.0, using the [librocksdb-sys 0.11.0+8.1.1 archive](https://static.crates.io/crates/librocksdb-sys/librocksdb-sys-0.11.0+8.1.1.crate) with SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`. The retained objects come from its public RocksDB and Snappy sources. The [RocksDB Apache license](ROCKSDB-LICENSE), [LevelDB terms](LEVELDB-LICENSE) and [Snappy BSD notice](SNAPPY-LICENSE) accompany this packet. Upstream terms continue to apply.

The [original lock](../RE-002-node115-native-libs-wave2-census/rocksdb0210/Cargo.lock) built librocksdb.a SHA-256 `932ae219fa902027d7e62c676642801e8b44d7eabffd4803b0074de04a1fc477`. Three functions at 0x5e21b00, 0x60e40e0 and 0x616c010 reference the zlib header version. The initial libz-sys 1.1.31 build emits the string 1.3.2, absent from the authenticated node. The [block-importer lock](../RE-002-node115-vendor-census/org-block-importer/Cargo.lock) instead supplies a testable [libz-sys 1.1.22 archive](https://static.crates.io/crates/libz-sys/libz-sys-1.1.22.crate), SHA-256 `8b70e7a7df205e92a1a4cd9aaae7898dac0aa555503cc0a649494d0d60e7651d`. The [alternate probe lock](rocksdb-zlib131.lock) changes only that package. Its header emits 1.3.1, placed uniquely at 0x433f30. The replay rejects the earlier archive and checks the negative literal observation. The matched header is evidence for zlib 1.3.1. Multiple Rust releases may bundle it.

## Static reconstruction

1. The [50 C roots](roots.txt) are a reachability hypothesis. We started with an LLD probe of four public C entry points and used source section order, same-size FDEs and source bytes outside relocation fields to constrain the surviving C wrappers. These include the basic, TTL, read-only and secondary open variants, checkpoint creation, iterator operations, cache, write-batch and options methods. The final link uses section garbage collection, leaving unresolved externals for independent placement. Its 10,221 text sections reproduce every FDE start and size in [0x5d2ca00, 0x620dd46) with a single translation. Every registered source hash agrees. Omitting rocksdb_writebatch_destroy leaves 10,220 sections and fails the layout check. Equivalent short wrappers, aliases and repeated COMDAT bodies limit unique naming. The selected source unit, section index and symbol are recorded per build.
2. A unique read-only type-name anchor and input section order give a contiguous 83,842-byte read-only run at 0x96c500, including 1,022 signed compiler switch cells, merged two-byte constants and alignment gaps. Every file byte agrees. The replay places 3,107 merged strings and 501 fixed-width constants by the unique shortest aligned interval covering every distinct fragment of each class. A four-byte float also occurs inside the previously placed eight-byte pool. Excluding that overlap leaves one placement.
3. All 6,146 RELATIVE function-pointer entries determine the aligned 1,116-section .data.rel.ro run at 0x64c8198. One more pointer locates six .data sections at 0x64fee68. All 72,952 and 48 unrelocated bytes respectively agree. Seven GOT addends determine the .bss run of 702 aligned input sections at 0x65000e0..0x6509600. These addresses describe NOBITS storage with no file contents. The only self-referential RELATIVE slot supplies __dso_handle.
4. Named dynamic imports supply PLT and GOT slots. The native censuses and [Zstandard placements](../RE-002-node115-zstd-source-link/README.md) supply the other external library locations. Six small helpers are checked against independent source objects or the pinned Rust compiler-builtins archive. Identical LZ4 release functions are distinguished by object order relative to LZ4_loadDict, LZ4_setStreamDecode and LZ4_createStreamHC. The short ZSTD_isError helper follows ZSTD_versionNumber. The compiler's sqrt body occurs once in the node text. These six checks give no additional census credit.
5. The [comparison records](linked-comparison.json) retain all 99,702 source fixups. Each PC-relative field uses the destination or GOT slot plus the source addend minus the address of the field. Local REX_GOTPCRELX MOV references relax to LEA. CMP and ADD references retain their slots. The comparison covers the full raw source-linked FDE without masks. Changing the first destination by one byte breaks every newly accepted comparison. All target instructions are used only for comparison or source placement outside fixups. No node operand is copied into the build.

## Reproduction

Use Ubuntu 24.04 GCC/G++ 13.3.0-6ubuntu2~24.04.1, binutils 2.42, rustc and Cargo 1.95.0 with bundled LLD 22.1.2, and Python 3.14.8 with pyelftools 0.33. Prepopulate the Cargo cache with the locked archives, including libz-sys 1.1.22, and use an empty probe build directory. Run from the repository root. The isolated probe uses the retained manifest and an independently generated lock. This process never runs the node or the intermediate link.

```sh
p=research/work-items/RE-002-node115-rocksdb-snappy-source-link
w=research/work-items/RE-002-node115-native-libs-wave2-census
u="$PWD/work/ubuntu-gcc13/bin"
export CC="$u/gcc" CXX="$u/g++" AR="$u/ar" RANLIB="$u/ranlib"
out=$(mktemp -d "$PWD/work/rocksdb-115.XXXXXXXX")
cp -R "$w/rocksdb0210" "$out/probe"
cargo +1.95.0 update --offline --manifest-path "$out/probe/Cargo.toml" -p libz-sys --precise 1.1.22
cmp "$p/rocksdb-zlib131.lock" "$out/probe/Cargo.lock"
cargo +1.95.0 build --offline --locked --release --manifest-path "$out/probe/Cargo.toml" --target-dir "$out/rdb" -j6
cargo +1.95.0 build --offline --locked --release --manifest-path "$w/lz4-194/Cargo.toml" --target-dir "$out/lz" -j2
cargo +1.95.0 build --offline --locked --release --manifest-path "$w/zstd2013-156/Cargo.toml" --target-dir "$out/zstd" -j4
python3 -B "$p/rebuild.py" --rdb-dir "$out"/rdb/release/build/librocksdb-sys-*/out --lz4-dir "$out"/lz/release/build/lz4-sys-*/out --zstd-dir "$out"/zstd/release/build/zstd-sys-*/out
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The fresh archive build and two independent relinks produced the following offline results. Both archive hashes are required by the verifier.

```text
4bdf7eda51d279cef81fb17920d4773352abf5efb440633d6872a7f512573a45  librocksdb.a
9e2209344ec444814762d98895538b87f995bc5f167c9b0a6c0641f7e40ff5db  libsnappy.a
6890 newly matched FDEs, 4334398 code bytes, 99702 relocations, 3995758 equal unlinked positions
d98e8243f6bb2c50b590be48b2aaed5778e8de93cb669fd6748daa71e0fab0cf linked-code.bin
86a31e3bec91a69b8e58786cd9fc05d42eea1e2009b1f65f617417a417b8b45e linked-comparison.json
```
