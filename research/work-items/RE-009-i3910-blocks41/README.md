# RE-009 #3910 · Read LZ4 and LZ4HC data blocks from existing SSTs

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1bdddf242ac2536315b5dd94124278076208a1f1`. The node was parsed as data only.

[Plain and Snappy reads](../RE-009-sst-snappy-block-reader-115/) previously
rejected the first native LZ4 frame with `UnsupportedCompression(4)`
([failure](negative.log)). The [reader](../../../src/node115-db/src/block_reader/block_contents.rs)
now accepts dictionary-free LZ4 and LZ4HC in a block-based table with a
recognized footer. The new [decoder](../../../src/node115-db/src/block_reader/block_contents/lz4.rs)
is independent safe Rust using the existing varint helper. No library, build
flag, default write setting or native ABI changes. The public error enum
gains `InvalidLz4`. External exhaustive matches would need a corresponding arm.

## What is reachable

The [options audit](../RE-009-i3910-option-audit/) establishes default
Snappy on Exchange, Rpc and EvmState, no per-level override, a disabled
bottommost override and WAL compression off. A public RocksDB writer can
also store a plain block. Reading an existing table consults its properties,
footer and individual trailers. An LZ4 table can therefore be read with
these Snappy defaults. The native tests below exercise exactly this distinction.
There is no observation of a live checkpoint containing either tag or of
the ordinary node writer choosing either one.

[verify.py](verify.py) checks the node hash, complete FDE extents and bytes
against the prior [RocksDB](../RE-002-node115-rocksdb-snappy-source-link/),
[tail](../RE-002-node115-rocksdb-snappy-text-tail/),
[LZ4](../RE-002-node115-lz4-source-link/) and
[vendor](../RE-002-node115-vendor-census/) evidence. The 37 previously
matched bodies total 104,267 bytes. [records.json](records.json) contains
their names, offsets, hashes, 50 compiler field to instruction checks,
seven ELF R_X86_64_RELATIVE bindings, excerpts decoded from function
starts and all three 65-entry tables. The verifier rejects one-bit changes
to every checked direct displacement, a neighboring slot for each virtual
method, and one-bit changes to both LZ4 destinations in each decoder table.
The two Rust entry bodies are separately hashed as observations. There is
no new registry credit or global gate change.

### From a Storage pin to a table read

* The [archive point reader](../RE-009-node115-native-block-reads/) at
  `0x2698f40` calls `0x2a0d810` at `0x2698f77`. Its call at `0x2a0d87c`
  uses `0x64e6f60`, relocated to `rocksdb_get_pinned` at `0x5d34e40`.
* On the audited plain-open route `0x5d33cb0` reaches `0x5e65530`,
  `0x5e65470`, `0x5e62c50` and the DBImpl constructor `0x5d85480`.
  The options setter `0x5d356e0` reaches `0x60dbd80` and the block-based
  factory constructor `0x60db710`. Complete and base constructor spellings
  C1 and C2 share the respective compiled bodies.
* For this DBImpl, `0x5d34ecc` saves the +0xf0 method and `0x5d34ee1`
  obtains the default family through +0x3e8. The pointer differs from
  StackableDB::Get at `0x5d2d0e0` via `0x64ed070`. The call at `0x5d34fc8`
  uses the saved method. At `0x5d62b35` the +0x108 method equals
  `0x5d623e0`, selecting the inline path to GetImpl at `0x5d62be1`.
  This excludes an arbitrary DB wrapper or a substituted vtable.

| Constructor vptr | Method slot | Relocation cell | Target |
| --- | --- | --- | --- |
| `0x64c9368` | `+0x3e8` | `0x64c9750` | `0x5d48510` DefaultColumnFamily |
| `0x64c9368` | `+0xf0` | `0x64c9458` | `0x5d62af0` DBImpl Get |
| `0x64c9368` | `+0x108` | `0x64c9470` | `0x5d623e0` timestamp overload |
| `0x64d39b8` | `+0xa0` | `0x64d3a58` | `0x60dae50` NewTableReader |
| `0x64d45e8` | `+0x58` | `0x64d4640` | `0x610a100` BlockBasedTable Get |

When a key needs an SST, GetImpl calls Version::Get at `0x5d61ba1`.
Version calls TableCache::Get at `0x5f738e8`. Opening a missing reader
can go through FindTable at `0x5f40636` and GetTableReader at `0x5f3fceb`.
The latter saves factory slot +0xa0 at `0x5f3e894` and calls through it at
`0x5f3e9d5`. The block-based factory calls Open at `0x60daf48`. Open
installs the table vptr at `0x6120563`. TableCache::Get can take the reader
directly (`0x5f4015e`) or after a successful cache lookup (`0x5f40787`).
It calls the reader's +0x58 slot at `0x5f401db`. This is conditional on
retrieving the corresponding block-based reader. Cache implementations,
all runtime receiver identities, memtable misses and specific keys or
files are outside this proof.

### What selects decompression

Open calls ReadPropertiesBlock at `0x61205de`. The latter asks
CompressionTypeToString for tag zero (`0x61057a5` and `0x61057aa`).
The name table at `0x96d4f0` resolves it to `NoCompression` at `0x433f22`.
The length test at `0x61057ce` and equal-length memcmp at `0x6105989`
produce a difference flag stored at Rep +0x244 by `0x61057db`.
The public `rocksdb/table/block_based/block_based_table_reader.h` initializes
the flag true, and `block_based_table_reader.cc` lines 891, 1500 and 1665
show its update and both data-block uses.

Get calls NewDataBlockIterator at `0x610a88f`. The calls at `0x61091fd`
and `0x61093f9` enter RetrieveBlock for data blocks. With file I/O permitted,
there are two relevant BlockFetcher constructions.

* Direct read. The +0x244 load at `0x6108c39` reaches the push at
  `0x6108ccb`, fourth stack argument to `0x6100110` at `0x6108cdf`.
  Six saved registers, stack allocation 0x1558 and return address put
  it at `rsp+0x15a8`. The copied booleans at `rsp+0x130` are +0xc0
  relative to the fetcher at `rsp+0x70`. At `0x6100289` the +0xc8 and
  +0xd0 fields receive the handle size and that size plus the trailer.
  `0x61003d8` calls ReadBlockContents.
* Cache miss with fill enabled. `0x6108e34` reaches `0x6107ff0`. The +0x244
  flag at `0x610836c` is saved, reloaded at `0x610885b` and duplicated
  at `rbp-0x1450`, again +0xc0 over the fetcher at `rbp-0x1510`.
  `0x61089f5` calls the same ReadBlockContents.

For a present trailer, `0x6158fb6` reads the byte at payload + length.
With verification enabled `0x61596a8` calls VerifyBlockChecksum, then
`0x6159761` reads the same byte and `0x615976d` requires success to
rejoin. Both store the tag at +0x14d1. At `0x615748d` and `0x6157496`
the +0xc0 flag and nonzero tag guard decompression. `0x6158749` stores
the LZ4 tag at UncompressionInfo +0x10. At `0x6158797` RSI points to
that structure, RDX to the payload, RCX holds its size, and R9D holds
footer +8, the format version. `0x616d054` forwards them to `0x616c010`.
See also `table/block_fetcher.cc` lines 322–329 and `table/format.cc` line 514.

| Trailer tag | Footer 0 or 1 | Footer 2 through 5 | Data read |
| --- | --- | --- | --- |
| 0 | bypass | bypass | plain |
| 1 | `0x616c3e8` | same | Snappy |
| 2 | `0x616c5d3` | `0x616c947` | zlib |
| 3 | `0x616c4c3` | `0x616c9c3` | BZip2 |
| 4, 5 | `0x616c318` | `0x616c8a0` | LZ4, LZ4HC |
| 6 | `0x616c928` | same | Xpress unsupported |
| 7, 64 | `0x616c0f0` | same | ZSTD, including legacy tag |
| other | `0x616c840` | same | default |

The version comparison at `0x616c09d` and unsigned branch at `0x616c0a9`
select the signed relative tables at `0x97ba60` and `0x97bb64`. Both
bound the tag by 64. The Snappy length call at `0x616c412` leads on
success to `0x616ca40`. `0x616c43a` is a version diagnostic. Xpress
branches at `0x616c942` to the unsupported-method path. These are static
dispatch observations. This patch covers tags 4 and 5 only.

### LZ4 boundary

* `table/format.h` line 114 and `util/compression.h` lines 1154–1208
  specify two encodings. At `0x616c318` a legacy payload must exceed
  seven bytes. `0x616c6fe` loads a little-endian u32 and skips eight bytes.
  `0x616c8a0` handles a current varint, taking the fast path at
  `0x616cd76` or calling `0x61bd4f0`. Shifts use u32 arithmetic and a
  fifth continuation fails. The Rust reader checks consumption and
  truncates to the same width, including high fifth-byte payload bits.
* `0x616c73a` creates a zeroed stream. A nonempty dictionary goes through
  `0x616c86c`. Otherwise the call at `0x616c77c` reaches
  `LZ4_decompress_safe_continue` with prefix size zero. The branch at
  `0x62ed857` selects `LZ4_decompress_safe` at `0x62eda96`. The stream
  is freed at `0x616c78e`. A negative count fails, and for a valid output
  allocation `0x616c793` through `0x616c7a3` and `0x616c1f7` publish
  the actual returned length. Equality with capacity is a debug assertion
  in the public library.
* The caller supplies the handle and output limit. The reader requires
  the complete footer after the selected frame to determine the format.
  An absent or unrecognized footer preserves `UnsupportedCompression`.
  The reader checks signed input and capacity bounds, limits allocation
  before expansion and never sources bytes before the block. It accepts
  overlapping copies. It rejects zero match distance as invalid under the
  LZ4 block format. Exact agreement on every malformed input, allocator
  behavior, huge signed casts or dictionaries is outside scope.
  It does not discover the table's compression property or load a dictionary.
  A valid dictionary-bearing file can still contain self-contained blocks.
  The caller must select a block requiring no preceding dictionary data.
* `read_block_contents` still returns unverified contents. Use
  `read_stored_block(handle, footer.checksum_type)` for integrity.
  The tests damage the checksum alone and observe the two distinct outcomes.
  There is no change to native reads, replay, manifests or storage durability.

## Offline validation

[reference.cc](reference.cc) generates independent synthetic tables through
the selected vendored RocksDB 8.1.1. Each codec build creates 18 fresh SSTs
with formats 0–5 and plain, LZ4 and LZ4HC writers. It reopens them using
default Snappy options for 36 point reads and performs 18 full checksum
walks. It requires one data block, the expected trailer tag and matching
bytes between native decompression and the plain file. The output includes
the original frames, footers and logical bytes plus 15 boundary cases.
The [Rust tests](../../../src/node115-db/tests/sst_lz4_block_reader.rs)
place those frames at an artificial nonzero offset next to their footers.
Intervening table blocks are omitted. Tests check exact bytes, restart-key
decoding, size limits, checksum damage, truncation, overflow, prefix width,
overlapping copies, malformed matches and final literal constraints.

[native.log](native.log) records both identical runs. The first used the
selected vendored 1.10.0 LZ4 library, the second linked the public 1.9.4 C
sources pinned by the existing LZ4 source match against the same compiled
RocksDB and probe objects. The 1.10.0 headers were used for those objects.
The RocksDB and Snappy archives match the prior options audit by SHA-256.
The final link uses the system static BZip2 archive for unused BZip2
symbols because the Cargo-built archive alone requires a Rust callback.
No BZip2 fixture is credited. Both native outputs match [expected.txt](expected.txt),
SHA-256 `5277e3f15ff1ce1e9c7decb25cb0781692add0ef0be2103edfacdffb1239c400`.

[vectors.cc](vectors.cc) additionally compresses and independently verifies
90 sizes from 0 to 131072, 13 repetition periods and both tags for each
library. [vectors.rs](vectors.rs) checks both size encodings per vector.
[Both passes](vectors.log) decoded 4,680 blocks and 25,113,244 bytes each.
This covers valid native streams and the listed controls. It is separate
from the 11 [focused](success.log) and 201 [full](full.log) passing Rust
tests. Existing vendor warnings remain in the logs.

### Replay

From the repository root after applying the three source files and this
packet, use the materialized target and Python 3.12 with Capstone 5.0.7.
The static [log](offline.log) also validates source hashes and recorded
outcomes. For a separate proposal directory pass `--proposal /path/to/out`.

```sh
p=research/work-items/RE-009-i3910-blocks41
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

The Linux runs used an existing Boat worker at nice 17 with one CPU.
Use GCC/G++ 13.3 on Linux x86-64, the Rust 1.95.0 toolchain, the vendored
paths and a locally cached `lz4-sys-1.9.4.crate`. The archive digest is
verified by [native.sh](native.sh). Existing matching archived inputs
can be used in place of the first Cargo build. The original invocation
used `../marker-reference/native-target` for the read-only native artifacts.

```sh
set -eu
p=research/work-items/RE-009-i3910-blocks41
w=$(mktemp -d)
native="$w/native"
crate=/absolute/path/to/lz4-sys-1.9.4.crate
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
CARGO_TARGET_DIR="$native" CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --offline --locked -j1 \
  --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --lib
bash "$p/native.sh" "$native" "$w/fixture" "$crate"
cmp "$p/expected.txt" "$w/fixture/current.txt"
export CARGO_TARGET_DIR="$w/test"
cargo +1.95.0 test --manifest-path src/node115-db/Cargo.toml --locked --offline -j1 \
  --test sst_lz4_block_reader --test sst_snappy_block_reader --test sst_block_trailer --test sst_footer
cargo +1.95.0 test --manifest-path src/node115-db/Cargo.toml --locked --offline -j1
bash "$p/vectors.sh" "$native" "$w/fixture" "$CARGO_TARGET_DIR/debug/deps"
```

To reproduce the original negative in a separate clean checkout of the
base commit, supply the packet as `$packet` and the current Rust test as
`$testfile`. Only the first test is used because the others name the new
error variant. Its exact hash is in [negative.log](negative.log).

```sh
p=research/work-items/RE-009-i3910-blocks41
mkdir -p "$p"
cp "$packet/expected.txt" "$p/"
python3 - "$testfile" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
first = s.index("#[test]")
Path("src/node115-db/tests/sst_lz4_block_reader.rs").write_text(
    s[:s.index("fn footer(")] + s[first:s.index("#[test]", first+1)])
PY
cargo +1.95.0 test --manifest-path src/node115-db/Cargo.toml --locked --offline -j1 \
  --test sst_lz4_block_reader stored_frames_expand_like_native_plain_tables
```
