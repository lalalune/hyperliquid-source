# RE-002 · jemalloc source link for node #115

The [static replay](rebuild.py) matches **682,485 consecutive bytes** at [0x6349360, 0x63efd55) in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The interval includes 1,165 complete functions identified by their unwind FDEs, totaling 675,903 bytes, plus 6,582 bytes of LLD alignment gaps. All comparisons are raw and unmasked. The interval SHA-256 is `768612615b44733ac52041e92a2e6d51d585b1864cbd881000f3938824a42bd4`.

At baseline `1be086991fa0c2cfed7c72961074473ba3140f56` all 935 registered windows intersecting the interval belong to the three jemalloc censuses. The replay checks their extents, original source and target hashes and the prior raw comparison. The [new code bytes](linked-code.bin) and [records](linked-comparison.json) exclude the 40 already equal windows covering 25,145 bytes. All other census IDs are retained. Additional IDs use node115-jemalloc-link and the hexadecimal start address.

| Scope | FDEs | Equal unlinked positions | Raw matched bytes | Fixups |
|---|---:|---:|---:|---:|
| [Vendor census](../RE-002-node115-vendor-census/README.md) | 229 | 85,712 | 89,770 | 1,203 |
| [Second native census](../RE-002-node115-native-libs-wave2-census/README.md) | 612 | 389,834 | 418,590 | 8,778 |
| [Third native census](../RE-002-node115-native-libs-wave3-tls-census/README.md) | 54 | 123,577 | 135,709 | 3,376 |
| Other FDEs in the interval | 230 | 5,906 | 6,689 | 244 |
| Combined supplement | 1,125 | 605,029 | 650,758 | 13,601 |

## Source, placement and controls

The original [profiling and stats probe](../RE-002-node115-native-libs-wave2-census/jemalloc061-stats-prof/Cargo.toml) uses the public [tikv-jemalloc-sys 0.6.1 archive](https://static.crates.io/crates/tikv-jemalloc-sys/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7.crate) with SHA-256 `cd8aa5b2ab86a2cefa406d889139c162cbb230092f7d1d7cbc1716405d852a3b`. It bundles jemalloc 5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7. The retained code is subject to the [upstream license](JEMALLOC-LICENSE). Debug sections in the archive can include the build path. The verifier checks a digest of live input names, sizes, alignments, file content hashes and relocations in link order. Separately merged material has per-class hashes.

1. Ten public roots select the surviving archive sections through LLD garbage collection. The first known source hash and all 1,165 ordered FDE sizes give one translation of the text layout. Omitting the 11-byte _rjem_rallocx wrapper leaves only 1,164 sections. The source placement determines which unit and symbol each record lists. The 1,125 new records have 1,099 distinct linked hashes, so identical bodies can admit other names.
2. R_X86_64_RELATIVE function pointers constrain 89 .data.rel.ro and 49 .data input sections through 418 and 9 independent references. Testing every possible initial adjustment below the maximum alignment gives one full file-content match in each case. The first two .data flags start at 0x64ffab0, 16 bytes beyond a simple translation of the probe. The 165 .bss inputs are packed after the final [Zstandard pool state](../RE-002-node115-zstd-tail-link/README.md) at 0x6509618, with a confirming GOT anchor at 0x6711b40. The .bss addresses have no file bytes.
3. The first compiler jump table has a unique location using only its source edges and the node's read-only data. All 2,352 bytes of the 19-section run agree at 0xb9e110, including 128 PC-relative cells. Of 670 merged fragments, 641 have a unique aligned placement. The remaining 29 each have one placement in the corresponding [RocksDB merge interval](../RE-002-node115-rocksdb-snappy-source-link/README.md).
4. The 2,632-byte jemalloc thread-local initializer occurs exactly once at the end of .tdata. PT_TLS fixes its thread-pointer offset at −4264. All 119 GOTTPOFF relaxations use the probe linker's own instruction encodings and this signed offset. Other PC-relative destinations use the placed source sections, named imports and GOT entries. Local REX_GOTPCRELX MOV loads relax to LEA. The records retain the offset, ELF kind, symbol or section, destination or thread offset and source addend per field.
5. The external atexit and pthread_atfork wrappers use Ubuntu libc_nonshared.a with the unique self-referential RELATIVE entry for __dso_handle and named PLT entries. The round and __popcountdi2 helpers use the Rust 1.95.0 compiler-builtins archive. Each wrapper and round has one complete matching FDE. The popcount body occurs once in .text. The helper locations are independently established without reading caller operands and receive no new credit here.
6. Every reconstructed body replaces its entire probe section while the original probe alignment gaps remain intact. The verifier compares the resulting interval against the authenticated target. It also changes the first displacement by one for each of 1,050 new bodies with fixups and flips one bit of the first byte of each of the remaining 75. All 1,125 controls fail raw comparison. No target instruction operand is used to construct the candidate.

The match establishes this contiguous text interval for the specified source hypothesis. The original wrapper release, complete dependency graph, other ELF sections and runtime behavior remain unproven.

## Offline replay

Use Ubuntu 24.04 GCC/G++ 13.3.0-6ubuntu2~24.04.1, binutils 2.42, rustc and Cargo 1.95.0 with bundled LLD 22.1.2, and Python 3.14.8 with pyelftools 0.33. The local toolchain's root/usr/lib/x86_64-linux-gnu directory supplies libc_nonshared.a with SHA-256 `3341391290ddd596521a61152b4e2612f4625cc85f737d875b918f6cfb2b2786`. With the [locked archives](../RE-002-node115-native-libs-wave2-census/jemalloc061-stats-prof/Cargo.lock) cached, run from the repository root.

```sh
p=research/work-items/RE-002-node115-jemalloc-source-link
w=research/work-items/RE-002-node115-native-libs-wave2-census
u="$PWD/work/ubuntu-gcc13/bin"
export CC="$u/gcc" CXX="$u/g++" AR="$u/ar" RANLIB="$u/ranlib"
out=$(mktemp -d "$PWD/work/jemalloc-115.XXXXXXXX")
cargo +1.95.0 build --offline --locked --release --manifest-path "$w/jemalloc061-stats-prof/Cargo.toml" --target-dir "$out/jem" -j4
python3 -B "$p/rebuild.py" --jemalloc-dir "$out"/jem/release/build/tikv-jemalloc-sys-*/out --toolchain "$u"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The fresh build and a second archive from a separate build directory both reproduced the following output without executing the node or the probe image.

```text
1125 additional FDEs, 650758 code bytes, 682485 contiguous bytes
768612615b44733ac52041e92a2e6d51d585b1864cbd881000f3938824a42bd4 complete text including alignment
b8849a4a3fbd2e57104fe46e81b39073fa0f42248068716f01ed51438786df9e linked-code.bin
9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0 linked-comparison.json
```
