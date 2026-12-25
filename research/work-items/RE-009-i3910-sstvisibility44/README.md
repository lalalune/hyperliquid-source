# RE-009 #3910 · Local visibility in a block-based table

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `e5492762d03394abe0da53b41bcb0d5a1c51d4f6`.
All node work here reads the ELF statically. The executable tests run public
RocksDB 8.1.1 against deterministic synthetic data. They open no database.

## Result

For a bytewise, zero-timestamp, ordinary point lookup, seek the internal
key with the requested 56-bit sequence and type 22. The first eligible
entry for the user key wins. A value (1) can be empty. A deletion (0)
or single deletion (7) still has a sequence. The low byte orders ties
in descending order. A later range tombstone hides an older point.
Equality preserves the point. A range alone leaves the table-local
result at `kNotFound` and reports the covering sequence separately.

| Native table and query | Point selection | Cover | Table-local result |
| --- | --- | --- | --- |
| `split5`, `b` at 10 | single deletion at 8 | 10 | deleted at 10 |
| `split5`, `c` at 15 | value at 13 | 10 | value at 13 |
| `split5`, `c` at 16 | value at 13 | 16 | deleted at 16 |
| `split5`, `f` at 33 | miss | 33 | miss, no point sequence |
| `old-global`, `a` at 16 | miss, block offsets 0 and 26 | 0 | miss |
| `old-global`, `a` at 17 | value at 17 | 17 | value at 17 |

All these calls return `Status::OK`. The state is in `GetContext`.
[Native output](lookups.txt) and [the independent replay](offline.log)
cover 707 lookups in 12 files. Two additional [ordering controls](ties/)
cover 72 lookups. Another 72 [split-limit controls](limits/) reuse
`split5`. Three access modes per query give 2,553 native calls.

## From the Storage caller

[image.py](image.py) checks [records.json](records.json) against the
pinned ELF. [verify.py](verify.py) first replays the
[Storage pin](../RE-009-i3910-blocks41/), [data block reads](../RE-009-i3910-zstd43/)
and [metadata path](../RE-009-i3910-dicttable44/). The following path is
conditional on a plain DBImpl, its block-based table, the bytewise
comparator and a lookup reaching this SST.

* The archive read `0x2698f40` calls `0x2a0d810`. At `0x2a0d83b` GOT
  `0x64e61a0` reaches `rocksdb_readoptions_create` at `0x5d34c90`.
  Its `0x5d34caa` calls `ReadOptions` at `0x60b21f0`. Zeroed fields
  include the snapshot at +0, ignore-range-deletions at +0x35 and
  timestamp at +0x58. The helper saves the returned pointer in r12,
  checks for null, passes it in rsi and calls `rocksdb_get_pinned` via
  `0x64e6f60` at `0x2a0d87c`. The Rust caller is separately observed.
* The C wrapper saves that argument at `0x5d34e60` and forwards it at
  `0x5d34fb5` to DBImpl's +0xf0 method `0x5d62af0`. The previous
  receiver proof supplies its +0x108 guard. The inlined overload
  builds a request with null callback and calls `GetImpl` at
  `0x5d62be1`. After acquiring the superversion, `0x5d61347` checks
  the snapshot. An explicit snapshot with null callback yields +8
  at `0x5d61d51`. For the default null pointer, `0x5d619c4` uses
  +0x480, cell `0x64c97e8`, for `GetLastPublishedSequence`. At
  `0x5d48724` the DB flag +0x17b2 selects the version set's +0x108
  or +0x120. No runtime sequence is assumed.
* `0x5d61401` calls `LookupKey`. The trailer at `0x5eab143..0x5eab14f`
  is little-endian `(sequence << 8) | 0x16`. If the read needs an SST,
  `0x5d61ba1` calls `Version::Get`. This constructs the context at
  `0x5f736ae` and calls `TableCache::Get` at `0x5f738e8`. The context
  stores its state at +0x108, covering-sequence pointer at +0x1b0
  and optional result-sequence pointer at +0x1c0. A supplied result
  starts at `(1 << 56) - 1`. Tests request that optional observation.
* `0x6120531..0x6120563` installs the block-based vptr. With a cover
  pointer and ignore flag clear, `0x5f40500` reads slot +0x18,
  distinguishes the null stub and calls `0x60fcee0` via `0x64d4600`.
  Absent range data at +0x208 returns null. Otherwise the iterator
  upper bound starts at the maximum sequence at `0x60fcefe`. A supplied
  snapshot replaces it via `0x60fcf19`. For `SnapshotImpl` this method
  returns +8. The constructor at `0x5f31470` stores the bound at +0x70.
  Thus an explicit snapshot drives both limits. With default options,
  the range iterator has its own maximum even when the point seek has
  a lower bound from the database. These controls provide no evidence
  for a live database containing unpublished rows.

## Selection and state

1. The metadata initializer at `0x618ac6e` uses `0x44d22f` for
   `rocksdb.range_del` and constructs `0x6508080`. Open calls
   `ReadRangeDelBlock` at `0x6120872`, which references that object
   at `0x6109c84`, calls `FindOptionalMetaBlock` and passes block type
   5 to `NewDataBlockIterator` at `0x6109d96`. It constructs the
   fragmented list at `0x6109f07` and publishes it at +0x208.
2. Both constructor routes (`0x5f3799f`, `0x5f37ad1`) reach
   `FragmentTombstones`. For each input the loop strips the trailer,
   shifts the sequence at `0x5f36daa`, loads the end from the value
   and sets type 15 at `0x5f36e6a`. Flush calls at `0x5f3706b` and
   `0x5f3722a` reach `0x5f35900`. Its sort calls at `0x5f35c5c`
   and `0x5f35ca4` specialize on `std::greater<unsigned long>`.
   [The source](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/db/range_tombstone_fragmenter.cc)
   also has a sort fallback for unordered starts. These synthetic
   files use sorted, well-formed type-15 ranges. This check does not
   establish rejection of other low bytes or unsorted inputs.
3. `0x5f4055e` asks for maximum coverage of the user key. The seek at
   `0x5f32920` uses an upper bound on fragment ends at
   `0x5f31720..0x5f3178c`, then finds the first descending sequence at
   or below the bound at `0x5f317c0..0x5f317f1`. The remaining check
   at `0x5f3297a..0x5f329a9` requires a valid sequence and start no
   greater than the key. An uncovered key yields zero. The table
   cache only advances the incoming cover (`0x5f40563..0x5f40570`).
   For a fresh zero initial value, this agrees with a scan over all
   visible ranges satisfying `start <= user < end`.
4. `0x5f401db` calls the reader at +0x58 via `0x64d4640`. With a
   positive filter decision, `0x610a5eb` obtains the index iterator.
   For the ordinary binary index, slot `0x64d47f0` reaches `0x6129240`,
   then `0x612948a` calls `Block::NewIndexIterator`. At `0x60f570c`
   the iterator's base sequence override is disabled. Compare stored
   separators using bytewise user order and, for internal separators,
   descending packed trailers. The separate first-internal-key feature
   is outside these fixtures.
5. Seek `0x610a632`, Valid and value `0x610a664` use the index vtable
   at `0x64d41a0` plus 16. `0x610a762` supplies block type 0 to the
   data path at `0x610a88f`. Data and range share `0x6109468`.
   `InitBlockIterator` disables the override for block types 2 and 4.
   Otherwise it loads the resolved global at +0x230 and tail-calls
   `NewDataIterator` at `0x60ff412`. This stores it at +0x110.
6. On the non-hash path `0x610a907` branches to `0x610b9e7` for
   `DataBlockIter::SeekImpl`. Binary seek and scan calls occur at
   `0x60fa424` and `0x60fa46f`. Bytewise comparison uses a prefix
   `memcmp` with a length tiebreaker through `0x64d7140`. For equal
   users, `0x60f5d2a..0x60f5d49` compares the target trailer to the
   candidate's effective sequence and preserved low type byte. The
   disabled path at `0x60f5dd0` uses the stored trailer. Stop when
   the candidate trailer is at most the target. The returned key
   also preserves the type during replacement (`0x610bc1a..0x610bc38`).
   An exhausted block with no decision leads to Next via the index
   +0x38 guard at `0x610b0d5` and +0xe8 method at `0x610b0e6`.
   `0x60f65d4` tail-jumps to `ParseNextIndexKey`.
7. `0x610aa53..0x610aa99` checks the trailer length and separates
   sequence and type. The mask `0x520087` selects 0, 1, 2, 7, 17, 20
   and 22. `0x610aba5` calls `GetContext::SaveValue`. Its bytewise
   equality slot `0x64d7110` resolves to the shared length and
   `memcmp` body at `0x61bd950`. A different user stops the search.
   For a matching point with no callback, `0x6171109..0x6171144`
   fills the optional sequence and takes its maximum with coverage.
   The unsigned branch at `0x6171284` sends strictly older points to
   deletion. From initial state 0, point types 0 and 7 yield state
   2 at `0x6171410`. A plain type 1 yields state 1 at `0x6171675`.
   False from SaveValue takes `0x610abae` to the stop path. The
   continuation at `0x610abcc` exists for other contexts.
8. `Version::Get` assigns the returned status at `0x5f738f7` and
   checks it before state dispatch at `0x5f7393a`. The seven-entry
   table at `0x971284` sends state 0 to the next-file check at
   `0x5f737f8`, where positive coverage prevents another file read.
   State 1 goes to the found path `0x5f73ab8`. State 2 goes to
   `0x5f73b80` and assigns status 1 (`NotFound`) via `0x5f73ba4`.
   These are static observations above the tested single-table API.

## Corpus and controls

[reference.cc](reference.cc) uses the native block-based `TableBuilder`
and `NewTableReader` with bytewise ordering, binary index, no compression
and no block cache. Each mode starts with a fresh context. Calls use
`TableReader::Get` directly, `TableCache::Get` with the same local
reader supplied through `FileMetaData`, and the cache path with
`ignore_range_deletions`. The third agrees with the first. A link wrapper
calls the actual `SaveValue` and records matching input type and sequence.
An in-memory file records the data reads. Synthetic DB, session, file and
host identities are checked on both write and replay.

* [fixtures.txt](fixtures.txt) has whitespace fields
  `sst id version checksum effective_global points ranges sst_hex`.
  Six `split` files span footer versions 0–5. Each has 11 data blocks
  and seven versions of `b`. `packed` uses one block with user
  separators. `points` has no ranges. The other four use an external
  v2 collector. `global` and `old-global` store 17. `assigned` stores
  zero with largest-sequence hint 41. `zero` has both zero.
  [observations.log](observations.log) distinguishes stored, supplied
  and effective numbers. The maximum hint means unspecified.
* [rows.txt](rows.txt) has
  `row id user_hex stored_seq type value_hex`. Type 15 uses the end
  key as its value. The primary ranges are `[b,d)` at 10, `[c,e)`
  at 16 and `[e,g)` at 33. External rows have stored sequence zero.
* [lookups.txt](lookups.txt) has
  `query id user_hex snapshot point_state point_seq point_type point_value_hex cover final_state final_seq final_value_hex offsets`.
  States are `hit`, `deleted` and `miss`. Missing numbers, empty byte
  strings and no reads use `-`. An empty hit is identified by its state.
  Cover is zero by default. Offsets are comma-separated decimal bytes.
  [ties](ties/) has the same formats. [limits](limits/) uses the original
  `split5` bytes and point sequences with a null range snapshot.
* [tables.py](tables.py) independently reads the full files, checking
  both footer encodings, all 158 unique block trailers, metadata, index
  restart entries, extents, internal order, rows and separator bounds.
  It imports the primitive handle, metadata and checksum readers from
  [dicttable44](../RE-009-i3910-dicttable44/fixtures44.py).
  It compares an indexed seek and a full scan, then checks every query,
  logged data offset and per-table total. All block checksum flips fail.
  Positive coverage without a point occurs 54 times. Using inclusive
  ends changes 27 covers. Treating equality as deletion loses 12 hits.
  Skipping later blocks changes 57 read lists. Overriding the index
  sequence changes eight. The deliberate ties refute ascending type
  order in 12 cases. The split-limit experiment changes 31 covers and
  12 final states while keeping point selections and offsets unchanged.

## Reproduction and limits

Run at the repository root with the pinned artifact, Python, Capstone,
pyelftools and a shared xxHash library.

```sh
p=research/work-items/RE-009-i3910-sstvisibility44
python3 -B "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

A fresh Linux x86-64 run uses GCC/G++ 13.3.0, the pinned workspace
sources, the same debug archive set as dicttable44 and system
`libbz2.a`. An existing native target can be reused read-only by
assigning `native` to it and omitting the Cargo command.

```sh
w=$(mktemp -d)
native="$w/native"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
CARGO_TARGET_DIR="$native" CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --offline --locked -j1 \
  --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --lib
nice -n 17 bash "$p/rebuild.sh" "$PWD" "$native" "$w/fresh"
python3 -B "$p/verify.py" --native "$w/fresh"
```

The [compiled inputs](objects.json) contain fresh ET_REL text bytes,
hashes and relocation declarations for 42 functions from eight public
translation units. [compiler.sh](compiler.sh) reads no node. The
[replay](image.py) applies the existing [source link](../RE-002-node115-rocksdb-snappy-source-link/)
and [tail link](../RE-002-node115-rocksdb-snappy-text-tail/) placements,
including 67 TLSGD pairs and 50 MOV relaxations. All 53,431 bytes agree
without masks. Each of 1,013 placed fields and two field-free functions
reject a one-bit change. With 19 previously linked or [censused](../RE-002-node115-vendor-census/)
functions the static checks span 61 complete FDEs and 68,227 bytes.
These historical placements, direct edges, virtual slots and neighboring
slot controls supply evidence for interpretation. No new independent
placement, registry coverage or global gate is claimed.

[Compiler output](compiler.log), [primary](native.log), [ties](ties.log)
and [split limits](limits.log) retain the source, library and output
hashes. Each native program compared two new runs. A separate clean
[rebuild](repeat.log) reproduced all 15 files including logs in
[native-check.log](native-check.log). New probe and verification code
is MIT. Compiled public inputs retain the [RocksDB terms](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/LICENSE.Apache)
and [LevelDB notices](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/LICENSE.leveldb).

Scope excludes merge processing, wide columns, blobs, alternate
comparators, timestamps, custom callbacks, cache-only reads, malformed
input parity, general external-file ingestion, visibility across
multiple files or memtables and production write reachability. No
captured code, network, chain data or user records were used as runtime
inputs.
