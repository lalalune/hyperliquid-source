# RE-009 #3910 · How an SST supplies compression history

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `c295616751a1ad74f1c2441cd8f9eb0902e19035`. The ELF was read
offline. Native runs used locally built public libraries and synthetic
SSTs. There is no production change or additional registry credit here.

**The data block trailer and frame header alone do not determine the
required dictionary.** The table reader seeks the exact key
`rocksdb.compression_dict` in the footer-selected metaindex. On data
reads it supplies that block's raw contents to LZ4, LZ4HC, ZSTD or
ZSTDNotFinal. All 24 native dictionary fixtures required the table's 128
bytes of history. Omitting them produced codec errors. Supplying the
wrong 128 bytes produced successful decodes with different output in
all 24 cases. Every Zstd frame here has dictionary ID zero.

The [options audit](../RE-009-i3910-option-audit/) identifies default
Snappy on the audited family opens. This study is conditional on reading
a file with one of the four tags. It identifies neither an actual
checkpoint with these tags nor an ordinary node writer choosing them.

## Files for reader tests

The following plain text files are suitable for Rust `include_str!`.
Each line has eight whitespace-separated fields and no header.

```text
CASE VERSION TAG DATA_OFFSET DATA_SIZE SSTHEX PLAINHEX DICTHEX_OR_DASH
```

The decimal data handle comes from the first index entry and excludes
the five-byte trailer. SSTHEX includes the entire file. PLAINHEX is
the original uncompressed data block with its restart array, without a
trailer. The last field is the original raw dictionary or `-`. Controls
keep these reference fields even when the file has been altered.

| Input | Contents |
| --- | --- |
| [fixtures.txt](fixtures.txt) | 48 native `sst` files. Footer 0–5, each of 4, 5, 7, 64 with and without history. Total 56,001 binary bytes. |
| [negative.txt](negative.txt) | 52 controls. Thirteen changes to each dictionary file at (version, tag) (0, 4), (1, 5), (2, 7), (5, 64). |
| [special.txt](special.txt) | Six `global-seqno` controls with an updated external sequence number and one `no-checksum` file. |
| [encoded.txt](encoded.txt) | One `encoded` file with an independently valid Zstd stream in the dictionary block. Only the open stage was exercised. |

A concrete example is the version 5, tag 7, 128-byte dictionary file.
Its data handle is (0, 52), index (57, 18), dictionary (80, 128),
properties (213, 867) and metaindex (1085, 67). The five trailers and
53-byte footer account for the rest of the 1,210 bytes. The directory
value starts at byte 1112. [records.json](records.json) gives the
independently parsed handles and sequence field positions for all 48
files.

## Static chain from footer to dictionary

[trace44.py](trace44.py) replays the [Zstd](../RE-009-i3910-zstd43/)
and [LZ4](../RE-009-i3910-blocks41/) ingress evidence including the
Storage pin, DBImpl receiver, TableCache and BlockBasedTable. This
requires a key needing the SST, the corresponding table reader and a
path that actually fetches compressed data. The additional selection
compares 57 complete FDE ranges (99,125 bytes) against the earlier
[RocksDB source build](../RE-002-node115-rocksdb-snappy-source-link/),
[tail build](../RE-002-node115-rocksdb-snappy-text-tail/) and
[raw census](../RE-002-node115-vendor-census/). Thirteen FDEs and ten
selected direct edges overlap the prior selections. There are 73 typed
direct transfer checks, 44 signed data operands, 11 ELF RELATIVE slots
and 618 selected instructions decoded from function starts. Perturbing
each selected direct operand or LEA by one bit fails. The neighboring
slot never supplies the required target. These checks reuse the prior
placements and do not predict new code locations.

1. `BlockBasedTable::Open` calls `ReadFooterFromFile` at `0x611ffac`.
   Its `0x616da6a` call reaches `0x6168780`. The [footer](../RE-009-sst-footer-115/)
   gives a 48-byte legacy tail with CRC32C or a 53-byte current tail,
   version at most 5 and checksum selector at most 4. Calls at
   `0x6168fb2` and `0x6168fd0` decode the metaindex and index handles
   into footer +0x10 and +0x20. `0x6120503` and `0x612050c` copy the
   footer head and first handle into Rep +0x168 and +0x178. The null
   dictionary handle copied to Rep +0x1d0 at `0x6120519` is the pair
   of zero words initialized at `0x616f743`.
2. `0x612058d` calls `ReadMetaIndexBlock`. `0x6105bc6` and
   `0x6105bcd` select that footer and handle, `0x6105ba0` supplies the
   shared empty dictionary, and `0x6105beb` pushes true for possible
   compression. `0x6105bf8` calls `0x6100b80`. Its synchronous fetch at
   `0x6100e48` reaches `0x61572d0`. `0x6105cff` creates a bytewise
   metadata iterator. `0x60f4d80` loads vtable `0x64d43b0` and
   `0x60f4d98` adds 16 before the store at `0x60f4df3`.
3. `0x61205de` reads properties first. `0x61208de` reaches
   `PrefetchIndexAndFilterBlocks`. At `0x611ed09` RDX receives string
   `0x65080a0` and `0x611ed10` selects Rep +0x1d0 for output.
   `0x611ed1d` calls `FindOptionalMetaBlock` at `0x6183f20`.
   Initialization follows `.init_array` slot `0x63f3ab0` to `0x618abc0`,
   constructor argument `0x43853e` and call `0x618ac5b`. The same
   initialized string is referenced at `0x60e7e73` by the writer and
   `0x61015d3` by the type classifier. The writer passes compression
   zero at `0x60e7ebc` and adds the handle via `0x60e7e80`.
4. The iterator seeks via +0x28 at `0x6183f6f`. The method calls
   +0xd8 at `0x60e3468`. `MetaBlockIter::SeekImpl` calls the binary
   search and subsequent key selection at `0x60fa684` and `0x60fa6cf`.
   Status, validity, key and value come through +0x68, +0x10, +0x50
   and +0x60. `0x618401e` checks length and `0x618402e` calls memcmp.
   A neighboring key cannot substitute. The compatibility lookup of
   `rocksdb.stats` is gated on a request for `rocksdb.properties`.
   On absence, `0x6183fd5` copies a null handle and returns the
   iterator status. A seek error is propagated.
5. An exact match calls `BlockHandle::DecodeFrom` at `0x6184058`.
   `0x6167e67` and `0x6167e89` decode offset and size as varint64s.
   Truncation clears both and yields status 2, `bad block handle`.
   This native lookup consumes two numbers and can leave a suffix.
   `0x611ed25` exits on error. `0x611f532` and `0x611f53c` skip a
   dictionary only when both words are zero. The presence test has no
   format-version cutoff.

| MetaBlockIter slot | Relocation address | Method |
| --- | --- | --- |
| +0x10 | `0x64d43d0` | `0x60e1ff0` Valid |
| +0x28 | `0x64d43e8` | `0x60e3450` Seek |
| +0x50 | `0x64d4410` | `0x60e1fd0` key |
| +0x60 | `0x64d4420` | `0x60f3680` value |
| +0x68 | `0x64d4428` | `0x60e3d10` status |
| +0xd8 | `0x64d4498` | `0x60fa5b0` SeekImpl |

## Cache and decoder selection

`0x611f594` reaches `UncompressionDictReader::Create`. The
[public implementation](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/table/block_based/uncompression_dict_reader.cc)
and `0x6156337–0x6156344` select an eager read for prefetch or no
metadata cache. The caller combines prefetch and pin at `0x611f578`.
A successful cached, unpinned prefetch releases the local entry via
`0x615650d–0x6156516`. A retained value is available directly at
`0x6156031`. Otherwise `0x6156166` sets the cache-only tier when
required, `0x6156173` forwards checksum verification and `0x615617a`
gets the cache flag before the call at `0x615619e`.

`0x6155dbc` retrieves the dictionary with empty history. With caching,
`0x611416c` reaches `0x6113360`, which forms the key at `0x6113442`,
looks up the entry at `0x6113534` and can fetch from file at
`0x6113d40`. An unavailable value and cache handle can fall back to
`0x6113f50`. Cache-only at `0x6113f57` returns status 7,
`no blocking io`. The permitted direct path at `0x6114016` calls
`0x6100ea0`. It reads raw bytes with fetcher decompression flags zero.
`0x610117d` constructs the dictionary, whose raw pointer and size
are at +0x30 and +0x38. On success Rep +0x1b0 holds the reader.
The [data iterator](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/table/block_based/block_based_table_reader_impl.h#L63)
uses it for data blocks. The prior proof binds both file and cache
routes to the selected dictionary at fetcher +0xd8.

| Data trailer | Footer 0–1 | Footer 2–5 | Raw history |
| --- | --- | --- | --- |
| 4 or 5 | `0x616c318`, skip 8 bytes and use low 32-bit capacity | `0x616c8a0`, varint32 | `0x616c74d` loads length. Nonzero selects `LZ4_setStreamDecode` at `0x616c86c`, before `0x616c77c`. |
| 7 or 64 | `0x616c0f0`, varint32 | Same | `0x616c1ae` and `0x616c1b6` supply pointer and length to `ZSTD_decompress_usingDict` at `0x616c1c6`. |

A separate control explains why treating every dictionary as compressed
or every dictionary as plain is unsafe outside the writer's contract.
The ordinary writer stores it uncompressed. In the cache-fill route the
fetcher still has zero decompression flags at `0x6113bb4`. The tag at
fetcher +0x14d1 survives in `rbp-0x3f`. `0x6113cdc` reads it,
`0x6113d15` reloads it and `0x611377e` supplies it to
`PutDataBlockToCache`. The test at `0x6112c90` sends zero directly
to dictionary construction at `0x6112f24`. Nonzero can call
`UncompressBlockData` at `0x6112d1a` first.

For [encoded.txt](encoded.txt) the native test replaced just the
128-byte history and its trailer with a valid independent Zstd stream,
a skippable frame completing the extent, tag 7 and a recomputed
checkword. It prevalidated the stream against the intended history.
Open succeeded with zero decoder calls when caching was disabled.
With caching enabled the one call during Open returned exactly those
128 bytes without an external dictionary. No subsequent data read was
attempted on that file. This result does not establish the behavior
of a full read from every nonstandard compressed dictionary.

## Integrity and failure boundaries

`0x6158f9e` gates verification and `0x61596a8` calls
`VerifyBlockChecksum`. `0x6153850` includes the tag in the input length,
`0x6153858` reads the stored little-endian word, and `0x6153860` calls
`0x616bca0`. Selector 0 computes zero. Selectors 1, 2 and 3 compute
masked CRC32C, seed-zero XXH32 and low 32 bits of seed-zero XXH64 on
payload plus tag. Selector 4 uses low 32 bits of XXH3 on the payload
XOR the tag times `0x6b9083d9` modulo 2^32. The checksum selection in
the test files is deliberate. Versions 0 and 1 use selector 1, versions
2 and 3 use their respective numbers, and versions 4 and 5 use 4.
The supplemental version 5 file uses 0. Changing a payload under 0
passes the check. Changing the stored zero word to nonzero fails.

The properties block has a special rule for external SSTs. A comparison
with `rocksdb.external_sst_file.global_seqno` at `0x6187ee5` and
`0x618859d` records the value offset at `0x61885bb`. Following an
initial checksum failure at `0x6189947`, status 2 at `0x61899bf` and
a nonzero +0xc0 at `0x618a365` permit a retry on a copy. `0x618a3dd`
zeros the eight bytes and `0x618a404` retries verification. All six
`global-seqno` files changed that field from 0 to 42 without changing
the stored word. Direct verification failed, while Open and the full
checksum walk both succeeded. The same retry does not apply to a
dictionary.

The [52 controls](negative.txt) use the original version and tag pairs
above. Each row has one named change. The two Open columns refer to
`cache_index_and_filter_blocks` off and on. No iterator ran on damaged
files. The controls never pass a malformed compressed body through
RocksDB's unchecked release wrapper.

| Change | Local block check | Native Open off / on |
| --- | --- | --- |
| `meta-checksum`, `dict-checksum`, `dict-byte`, `dict-type`, `props-checksum`, `index-checksum` | Corruption | 2 / 2 |
| `data-checksum` | Corruption | 0 / 0. Opening alone did not read the data block. |
| `meta-handle`, three continuation bytes | Recomputed and valid | 2 / 2. Handle decoder returned 2 and cleared it. |
| `dict-range`, size 2048 past EOF | Recomputed and valid | 2 / 2. The two varints themselves decoded successfully. |
| `meta-neighbor`, final t changed to u | Recomputed and valid | 0 / 0. No exact key. |
| `meta-null`, three zero bytes | Recomputed and valid | 0 / 0. The first two bytes decode as the null handle. |
| `dict-tagged`, re-tagged raw history | Recomputed and valid | Skipped. Parse-only fixture. |
| `dict-replaced`, 128 exclamation marks | Recomputed and valid | Skipped. The bounded public codec alone returned different content. |

The ordinary data tag and checksum remain unchanged in the last two
cases. Block integrity cannot establish that history is the original
history. A reader without dictionary support can reject dictionary
files explicitly. No claim is made that a checksum-valid replacement
can be detected without independent information about the original.

## Reproduction and evidence

[reference.cc](reference.cc) uses `SstFileWriter` with one data block,
index compression disabled, two synthetic keys and six independent
uncompressed controls. A linker wrapper supplies deterministic writer
session IDs. `db_host_id` is explicitly synthetic to avoid host-specific
metadata. The first trial had used RocksDB's automatic hostname. Those
trial bytes were discarded and all files were regenerated with the
synthetic setting. All 107 then-existing file lengths, data blocks,
handles, logical outputs and history fields were unchanged. The later
encoded control also uses this synthetic setting.

Per codec pair, the 48 positive files were opened under default Snappy
with metadata caching off and on. Each of the 96 readers completed two
fresh iterations with data cache fill disabled, verified both values
and passed a full checksum walk. Linker probes checked decoder input,
dictionary bytes and logical output on every read. With cache enabled,
dictionary miss/add/hit went from `1:1:0` to `1:1:1` and `1:1:2`.
With unpartitioned pinning set to all, 24 additional readers retained
the dictionary at `1:1:0` after two reads. A cache-only data miss
returned Incomplete (7). These modes are controlled experiments. They
do not measure the node's cache configuration.

The [observations](logs/observations.log) contain 230 rows per pair.
`file` gives version, tag, history size, file size, first payload size,
dictionary, properties and metaindex offsets, then bounded decode
outcomes for absent and incorrect history. `read` gives version, tag,
history size, cache flag and the three counters at open and after each
iteration. `mutation` gives version, tag, change, block status, optional
lookup status:offset:size when applicable and both Open statuses.
`pin` gives counters and cache-only status. `sequence` gives the changed
offset, value, raw status, Open and full walk. `none` gives the two
selector-zero results. `encoded` records version, tag, cache flag,
Open status, decoder calls, history loads and decoded length.

[fixtures44.py](fixtures44.py) independently decodes the footer,
restart arrays, exact metaindex handles, property names and flags,
index separator, first data handle, sampled history, checkwords and
two plain entries. It reconstructs each mutation from the original
file. The test parser assumes these single-block synthetic files.
Versions 0–2 use an internal separator, versions 3–5 the user key.
The value length is explicit before 4. The first handle at a restart
remains absolute. The parser checks the entire physical layout for
this writer. Other valid layouts need not have the same ordering.

From the repository root with the materialized artifact, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and a local shared libxxhash with
XXH3 (0.8.3 used), run

```sh
p=research/work-items/RE-009-i3910-dicttable44
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/sources.sha256"
python3 -B "$p/verify.py"
```

The [offline check](logs/offline.log) compares records and retained
results. For fresh native data on Linux x86-64 use one GCC/G++ 13.3
worker, GNU binutils 2.42, system `libbz2.a` and the two local crate
archives `zstd-sys-2.0.13+zstd.1.5.6.crate` and `lz4-sys-1.9.4.crate`.
Both archives have pinned SHA-256 checks. The existing blocks41 debug
archive directory is reusable read-only by assigning `native` to that
Cargo target and omitting the Cargo command. Outputs must be new.

```sh
w=$(mktemp -d)
native="$w/native"
cache=/absolute/path/to/cargo/registry/cache/index-directory
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
CARGO_TARGET_DIR="$native" CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --offline --locked -j1 \
  --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --lib
nice -n 17 bash "$p/codec.sh" research/work-items/RE-009-i3910-zstd43/build.sh "$cache" "$w/codecs"
nice -n 17 bash "$p/native.sh" "$native" "$w/codecs" "$w/run"
python3 -B "$p/verify.py" --native "$w/run"
```

[Codec compilation](logs/codec.log) reuses the pinned licensed
sources from blocks41 and zstd43. The [paired run](logs/native.log)
compares LZ4 1.9.4 and Zstd 1.5.6 with workspace 1.10.0 and 1.6.0
using the same existing RocksDB 8.1.1 archive, workspace headers
and probe object. [A second run](logs/repeat.log) with a fresh output
directory reproduced all files, 54 final ordinary SST paths and logs.
The last two selector-zero writes reuse earlier version-5 file names
after the original data was recorded. [Fresh comparison](logs/recheck.log)
checks all ten retained native result streams. The codec tests do not
establish whole-library, cache-implementation or target runtime identity.
