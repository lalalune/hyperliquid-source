# RE-002 · LZ4 source link for node #115

The [replay](rebuild.py) reconstructs **113,539 consecutive bytes** at [0x62e5080, 0x6300c03) in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The interval covers 113,330 bytes in 26 complete .text FDEs and 209 bytes of LLD alignment gaps. The unmasked comparison agrees throughout. The entire interval hashes to `a4d46fa6211281aa02c01ff2d26ac5df38b0b0cb66ef486c9a72c5fe92b23a71`.

At baseline `1be086991fa0c2cfed7c72961074473ba3140f56` the registry intersects this interval in eight vendor and thirteen wave 2 FDEs. The [retained bytes](linked-code.bin) and [field records](linked-comparison.json) exclude three already equal vendor FDEs totaling 122 bytes. The verifier checks these three again. Eighteen original IDs are retained. Five additional records use the node115-lz4-link prefix and hexadecimal start VA.

| Scope | FDEs | Equal unlinked positions | Raw matched bytes | Fixups |
|---|---:|---:|---:|---:|
| [Vendor census](../RE-002-node115-vendor-census/README.md) | 5 | 220 | 252 | 9 |
| [Second native census](../RE-002-node115-native-libs-wave2-census/README.md) | 13 | 111,588 | 112,816 | 317 |
| Other FDEs in the interval | 5 | 125 | 140 | 5 |
| Combined supplement | 23 | 111,933 | 113,208 | 331 |

## Placement and controls

The unmodified [probe lock](../RE-002-node115-native-libs-wave2-census/lz4-194/Cargo.lock) pins [lz4-sys 1.9.4](https://static.crates.io/crates/lz4-sys/lz4-sys-1.9.4.crate), archive SHA-256 `57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900`. The retained source-linked code carries the original [LZ4 license](LZ4-LICENSE).

1. The [RocksDB source records](../RE-002-node115-rocksdb-snappy-source-link/README.md) supply fourteen public LZ4 symbol names. The verifier ignores caller destinations. LLD section garbage collection selects 26 functions from lz4.o and lz4hc.o. The first censused source hash gives the translation, then every FDE start and end and all 21 original object and target hashes must agree. Omitting LZ4_freeStreamDecode leaves only 25 sections. Three 35-byte free wrappers have the same object instructions and fixups. Reachability and object order distinguish their placements.
2. The dec64table, inc32table and clTable.0 objects each occur once in .rodata, at 0x986260, 0x986280 and 0x9862a0. One eight-byte constant has a unique aligned placement at 0x459d00. The unique shortest aligned interval containing all 21 sixteen-byte source constants is [0x451030, 0x456d10). Each has exactly one hit within the interval.
3. The source linker resolves 241 constant references, 29 direct PC-relative references, 13 direct PLT32 fields and 48 named dynamic PLT calls. Each source field takes the destination plus addend minus field VA. No instruction operand is taken from the node. Moving the first destination by one byte breaks the full raw comparison in every one of the 23 newly matched FDEs. The final interval comparison includes the linker's own padding.

The result covers this text interval and source hypothesis. The original Rust wrapper release, complete dependency graph, runtime behavior and whole ELF remain open.

## Offline replay

Use Ubuntu 24.04 GCC/G++ 13.3.0-6ubuntu2~24.04.1, binutils 2.42, rustc and Cargo 1.95.0 with bundled LLD 22.1.2, and Python 3.14.8 with pyelftools 0.33. Run from the repository root with all locked archives cached.

```sh
p=research/work-items/RE-002-node115-lz4-source-link
w=research/work-items/RE-002-node115-native-libs-wave2-census
u="$PWD/work/ubuntu-gcc13/bin"
export CC="$u/gcc" CXX="$u/g++" AR="$u/ar" RANLIB="$u/ranlib"
out=$(mktemp -d "$PWD/work/lz4-115.XXXXXXXX")
cargo +1.95.0 build --offline --locked --release --manifest-path "$w/lz4-194/Cargo.toml" --target-dir "$out/lz" -j2
python3 -B "$p/rebuild.py" --lz4-dir "$out"/lz/release/build/lz4-sys-*/out
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two builds and independent relinks produced identical outputs. Neither the node nor the probe link is executed.

```text
2a8994638f01bd5e3b314fd1910daba063dc1bc997005feb3e3f2fb51597f376  liblz4.a
23 additional FDEs, 113208 code bytes, 113539 contiguous bytes
a4d46fa6211281aa02c01ff2d26ac5df38b0b0cb66ef486c9a72c5fe92b23a71 complete text including alignment
22af475681da24f7b638a59091a5e3aad7e5ecd9a27ad2654cca9f68c6be0dc8 linked-code.bin
daf9083edfc3f4b586df1930335d92e0dec6accb4d0f51dc50fbf3376a5a1bdf linked-comparison.json
```
