# RE-009 #3910 · Full Zstd dictionaries in Storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c295616751a1ad74f1c2441cd8f9eb0902e19035` plus the pinned
[dictionary metadata packet](../RE-009-i3910-dicttable44/). The node
was parsed offline. Only separately built public libraries ran on
synthetic inputs.

**An existing SST can require a full Zstd dictionary, including its
entropy tables, repeat offsets, history and ID.** This holds for both
7 and 64 in the version 0–5 table reader. A frame ID of zero skips the
ID check. The frame can still require dictionary tables. The audited
Storage writer defaults to Snappy with zero dictionary budgets. The
Zstd writer paths below depend on other settings. No live table, node
execution, change to production code, registry addition or component
completion is claimed.

## What the native probes establish

| File | Contents |
| --- | --- |
| [fixtures.txt](fixtures.txt) | 12 complete two-key SSTs, one data block each. RocksDB uses `ZDICT_finalizeDictionary`. |
| [trained.txt](trained.txt) | 12 complete SSTs, 32 keys and 32 data blocks each. RocksDB uses `ZDICT_trainFromBuffer`. |
| [negative.txt](negative.txt) | 16 complete files with a changed dictionary and recomputed dictionary trailer. Other blocks are unchanged. |
| [cases.txt](cases.txt) | 37 direct codec cases, including 14 successes and 23 rejections. |
| [dictionary.tsv](dictionary.tsv) | Huffman weights, FSE normalized counts, table boundaries and repeat offsets for the small direct fixture. |

Each complete table line has the same eight whitespace-separated fields
as the metadata packet. All numbers outside the hex fields are decimal.

```text
CASE VERSION TAG DATA_OFFSET DATA_SIZE SSTHEX PLAINHEX DICTHEX
```

Positive rows use `sst`. The handle and uncompressed bytes describe
the first data block including its restart array, excluding its trailer.
DICTHEX is the complete original dictionary. On negative rows the file
contains the changed bytes, while the final field preserves the
original. The controls cover `finalize-` and `train-` at (0,7) and
(5,64). The suffixes `magic` and `id` produce codec error 32. The suffixes
`huf` and `rep` produce 30. These are direct bounded
`ZSTD_decompress_usingDict` results. No malformed input is passed to an
SST iterator.

```text
case NAME PREFIXED_FRAME_HEX DICTHEX_OR_DASH CAPACITY STATUS ERROR OUTPUTHEX_OR_DASH 0
```

The direct rows include the RocksDB varint32 output size before the
frame. Status is `ok` or `codec-error`. The last column is reserved.
The [native log](events.log) distinguishes errors 20, 22, 30 and 32.
The small [frame](frame.bin) omits the RocksDB prefix. It is 51 bytes
and produces [70 bytes](expected.bin) using this
[512-byte dictionary](dictionary.bin). Its first literal header is
`0xf3`, a treeless stream. Three sequences use mode byte `0xfc`, reusing
all three FSE tables. The dictionary ID is 952913033. The history starts
at 119 and has 393 bytes. The frame checksum catches a changed history
byte in the separate `content-corrupt` case.

| Dictionary interval, end excluded | Role |
| --- | --- |
| 0–8 | Magic `37 a4 30 ec` and little-endian ID |
| 8–42 | Huffman weights, table log 11 |
| 42–54 | Offset FSE counts, log 8 |
| 54–85 | Match length FSE counts, log 9 |
| 85–107 | Literal length FSE counts, log 9 |
| 107–119 | Little-endian repeat offsets 1, 4 and 8 |
| 119–512 | Content available to matches |

The direct probe exercises 0-, 1-, 2- and 4-byte frame ID encodings,
an omitted ID with a changed dictionary ID, missing or content-only
history, a truncated history, concatenated frames, and an independent
two-byte output. Seven dictionary bytes beginning with magic succeed on
the independent frame. Eight fail with error 30. Each table is separately
malformed and truncated. For each repeat offset the last content byte is
allowed and zero or one past the content length is rejected.

## Reader evidence

[trace_zd44.py](trace_zd44.py) and [verify.py](verify.py) replay
the pinned table [metadata](../RE-009-i3910-dicttable44/) and
[decoder](../RE-009-i3910-zstd43/) checks. The table must be selected
and a compressed data block must actually reach the fetcher. Metadata
lookup at `0x611ed1d` finds `rocksdb.compression_dict`, the same key
referenced by `0x60e7e73` on the writer. The table lookup at `0x6109170`
supplies the dictionary. Both tag dispatches lead to `0x616c0f0` in
`0x616c010`. The frame pointer after the varint32, allocation capacity,
dictionary pointer and length reach `0x628dee0` via `0x616c1c6`.
This path takes the raw dictionary *bytes* API, which recognizes
both full and content-only forms.

1. For modern frames `0x628d248` reaches `0x628cc30`. The reset sets
   default repeat offsets 1, 4, 8 and clears the ID and entropy flags.
   `0x628cd10`–`0x628cd1d` use the content path below eight bytes or
   without the magic. The full path stores the ID at context +0x75f8
   and calls `0x628c970` from `0x628cd4f`.
2. `0x628c9c9` reads the Huffman table. Calls at `0x628ca0b`,
   `0x628ca9e` and `0x628cb35` read OF, ML, LL normalized counts in
   that order. Maximum symbols are 31, 52, 35 and maximum logs are
   8, 9, 9. Each calls `0x62a97b0` to build a table. `0x628cb97`
   through `0x628cbdb` require twelve remaining bytes for repeats and
   validate all three values against the length *after* those bytes.
   The shared rejection at `0x628cbf0` returns −30.
3. Success reads the two words `1,1` at `0x459b20`, publishes them at
   context +0x7530 and +0x7534 and advances the history pointer by the
   full header length. `0x628b2d1`–`0x628b2e2` check a nonzero frame
   ID against +0x75f8 and return −32 on mismatch.
4. `0x62aa100` reaches the literal decoder. Mode 3 tests +0x7530 at
   `0x62a0610` and can reuse the Huffman table via `0x62a0b12` or
   `0x62a0baa`. `0x62aa150` reaches the sequence header decoder.
   The high two bits select LL, including the `0x62a9f80` flag check.
   The next two pairs select OF and ML via `0x62a9ebf` and
   `0x62a9f3e`. Mode 3 at `0x62a9b4a` reaches the reused-table check.

The release wrapper stores the codec count at `0x616c1cb` and tests
the output allocation at `0x616c1d4`. The vendored size equality is an
assertion. This evidence establishes no clean outer RocksDB rejection
status for codec failures.

## How a writer can supply these bytes

The [options audit](../RE-009-i3910-option-audit/) and [native log](native.log)
agree on the default selector pair `01 ff`. At `0x60b3ff5` the family
constructor loads this pair for +0x220. The 48-byte bottommost and
ordinary compression options start at +0x228 and +0x258. Their +12
and +16 fields are zero. The +20 thread count and +40 trainer flag
are one. See `include/rocksdb/advanced_options.h` in the pinned
librocksdb-sys 0.11.0+8.1.1 source.

* `0x60f3477` constructs the builder Rep. The table options reference
  at +0x28 supplies the 48 bytes copied to Rep +0x858. At `0x60e9f43`
  the max dictionary budget controls state +0xb78. Zero starts
  unbuffered. For data still buffered after flush, `Finish` takes
  `0x60f0ec1` to `0x60f11a3`, calling `0x60ef340`.
* The sample budget is the nonzero training byte count at +0x868 or
  the dictionary budget at +0x864. A zero training budget at
  `0x60ef7b4` takes `0x60ef852` and retains the sampled bytes. Otherwise
  +0x880 selects `ZDICT_trainFromBuffer` at `0x60ef822` or
  `ZDICT_finalizeDictionary` at `0x60f071b`. The latter maps level
  32767 to 3. Both return an empty string on empty samples or a codec
  error. See `block_based_table_builder.cc` lines 1722–1800 and
  `util/compression.h` lines 1446–1539.
* Nonempty data with selector 7 or 64 reaches `ZSTD_createCDict` at
  `0x60f079e`. The initialization path checks the magic at `0x6216397`,
  can take an ID from +4 and calls `ZSTD_loadCEntropy` at `0x62163d6`.
  A synchronous buffered write at `0x60eff96` reaches `WriteBlock`,
  `CompressAndVerifyBlock`, `CompressBlock` and `CompressData`.
  Slot 7 at `0x979c00` and the comparison at `0x60e4138` select
  `0x60e4170`. A prepared dictionary reaches `0x60e4216`, with a
  raw byte API at `0x60e4247` when absent or returning zero.
* `0x60f0f1b` calls `WriteCompressionDictBlock`. A nonempty dictionary
  can be written with compression zero at `0x60e7ec3` and added to the
  metaindex at `0x60e7e80`. The reader obtains the complete original
  bytes including the entropy header.

The [writer controls](fallback.log) use the same two-key input with
version 5, both tags and `zstd_max_train_bytes=16384`. A zero dictionary
budget skips training. A 64-byte finalization budget returns error 70.
Training a 512-byte dictionary on one sample returns 72. All six files
have no dictionary metadata, use the raw API with zero length and give a
132-byte data payload decoding to 565 bytes under both cache choices.

## Scope and replay

The two positive configurations use 512-byte dictionaries and a
16,384-byte training budget. All 24 SSTs use fixed synthetic session
seeds and host `synthetic-sst-host-000115`. The native wrappers observe
396 file data writes using CDict and 816 successful table-to-decoder
calls under both metadata cache settings. [counter.log](counter.log)
preserves the failed assumption of exactly 32 total compressions during
a trainer run. Eight additional calls occur inside training, together
with one nested finalization over 24 samples. The direct and nested
counts are separated in [native.log](native.log).

The [independent parser](fixture_zd44.py) checks all 396 handles and
frames, trailers including the compression type, metadata, expected
data sizes and the 16 resealed mutations. Flipping a frame ID bit
rejects first at the trailer check and then at the ID check after
resealing. A first check assuming every
separator was the original key failed at entry 9. The writer shortens
`acct-1009` to `acct-101` and similarly for entries 19 and 29. Versions
below 3 append the maximum seek suffix `16 ff ff ff ff ff ff ff`.
The verifier checks these exact exceptions and all other separators.

[records.json](records.json) checks 36 complete FDE ranges (59,710
bytes) and 43 direct transfers. Four FDEs and three transfers overlap
the two prior reader selections. [objects.json](objects.json) binds
22 fresh Zstd ET_REL sections, 30,129 bytes, to the previous licensed
source placements. The verifier checks all 245 relocation expressions,
unlinked section hashes and linked bytes, with one-bit controls. These
checks reuse prior addresses. They establish no new independent
placement or whole-program equivalence.

From the repository root with the selected ELF, Python, Capstone,
pyelftools and libxxhash available locally, run

```sh
P=research/work-items/RE-009-i3910-zdtrained44
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

For a fresh offline Linux run, use a new output path, a local
`zstd-sys-2.0.13+zstd.1.5.6.crate` identified in
[build.sh](../RE-009-i3910-zstd43/build.sh), and the same
[Cargo native target](../RE-009-i3910-dicttable44/) with the debug
archives listed in [native.log](native.log). The probe links the public
RocksDB archive with the rebuilt Zstd archive. GCC/G++ 13.3.0 and
binutils 2.42 were used. Zstd retains its BSD/GPLv2 terms, RocksDB
retains its upstream terms. The probes are independently authored.
No captured binary is linked or run.

```sh
nice -n 17 bash "$P/linux.sh" "$PWD" "$ZSTD_CRATE" "$NATIVE_TARGET" "$NEW_OUT"
python3 -B "$P/verify.py" --native "$NEW_OUT"
```

[rebuild.log](rebuild.log) records two matching native runs.
[offline.log](offline.log) and [native-check.log](native-check.log)
give the independent replay outcomes. The native reproduction compares
the complete selected artifacts, including version and archive hashes.
