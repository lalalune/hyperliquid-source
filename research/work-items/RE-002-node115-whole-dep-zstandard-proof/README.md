# RE-002 #3929 · Zstandard roots and RocksDB ingress on #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Scope is the native
Zstandard interval [0x620dd50, 0x62e5072) and incoming direct E8/E9
references to its C FDE entries from elsewhere in .text.

## Result

**12 of the 20 observed entry points suffice to retain the entire ordered
text section list.** The other eight have **28 real calls**. In particular
both ZSTD_compress_usingCDict sites and all 12 ZSTD_freeCCtx sites could
be missed by an analysis relying only on dead section elimination.

The [previous relink](../RE-002-node115-zstd-text-tail/README.md) uses 20
distinct names. Counting actual sites gives 75 calls from 36 FDEs, zero
direct jumps. The [first comparison](../RE-002-node115-rocksdb-snappy-source-link/)
accounts for 68. The [tail](../RE-002-node115-rocksdb-snappy-text-tail/)
adds one ZSTD_decompress_usingDict and six ZSTD_freeDCtx calls across
BlobFileReader, both BlockFetcher read paths and cold cache cleanup.
See [offline.log](offline.log) for caller start, instruction VA, raw bytes,
operation, destination VA and source symbol. Addresses are ELF VAs in hex.

Each site requires an entire matching linked caller, matching indexed FDE
extent and record VA, PLT32 field with addend -4, and Capstone decoding
from the caller start through the branch. The decoded target must equal
the source binding and the corresponding placed archive section start.
An independent byte sweep finds the same 75 pairs. The 156 other byte
hits into the interval miss C entries and remain unclassified. Flipping
bit zero of the real displacement at each of 0x616c1c7 and 0x5db1609
breaks the destination check with the original opcode intact.

The verifier runs 42 LLD links with section GC. It compares the full
set, each singleton, each single omission and the set of all roots with
nonzero omission cost. Each omission agrees with the union of the other
singletons. The final twelve-root link reproduces all 486 input section
identities, sizes, alignments and order. Under this archive and GC model
the twelve are individually necessary and jointly sufficient among the
observed roots. The log gives single-root totals and losses relative to
the full set, excluding padding. Dropping ZSTD_decompressStream loses
29 sections (21,692 bytes), dropping ZSTD_compressStream2 loses four
(4,842 bytes). The 877,557 bytes include 485 C bodies and 2,418 assembly
bytes. The prior full replay also checks the 3,885 padding bytes and
linked operands, yielding SHA-256
`c840ef422a669a42247fe3e94e3e6d8d057539684b38c8098049583b26de6905`
over 881,442 bytes. Reduced probes compare layout only and ignore
unresolved external symbols. They are never executed.

## Provenance and limits

Case-insensitive zstd and zstandard searches in the vendor-inventory and
build-provenance JSON files yield no matches. The seed catalogue is empty.
The [locked census probe](../RE-002-node115-native-libs-wave2-census/zstd2013-156/)
enables legacy and zdict_builder. Cargo ignores semver build metadata in
the requirement. Cargo.lock SHA-256
`c0bdb76e605f0446c23d6bd131aa97ccfa070306548a0bed5c3f121d96ce19c0`
pins zstd-sys 2.0.13+zstd.1.5.6, crate SHA-256
`38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa`.
The rebuilt archive hash matches the earlier replay. This supports the
bundled public C implementation without requiring local changes here.
It cannot uniquely identify the original wrapper, fork, flags or Rust
graph. No inference about indirect calls, interior targets, runtime path
feasibility, other data or whole-node identity. Existing caller and callee
windows are already catalogued. No new registerable bytes or gate changes.

## Offline replay

Linux AMD64, GCC 13.3.0 Ubuntu 13.3.0-6ubuntu2~24.04.1, Rust/Cargo
1.95.0, bundled LLD 22.1.2, Python 3.12.3, Capstone 5.0.7 and pyelftools
0.32. Use the populated locked Cargo cache and work/index/node-115-fde.tsv.
Initial cache fill used the same Cargo command without --offline.

```sh
set -e
p=research/work-items/RE-002-node115-whole-dep-zstandard-proof
w=research/work-items/RE-002-node115-native-libs-wave2-census/zstd2013-156
cargo +1.95.0 build --offline --locked --release -j2 --manifest-path "$w/Cargo.toml" --target-dir "$PWD/work/zbuild"
a=$(echo work/zbuild/release/build/zstd-sys-*/out/libzstd.a)
python3 -B research/work-items/RE-002-node115-zstd-text-tail/rebuild.py --zstd-dir "$(dirname "$a")"
python3 -B "$p/verify.py" "$a" >work/z-replay.log
cmp "$p/offline.log" work/z-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
