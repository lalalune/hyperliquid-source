# RE-009 #3910 · Select and advance through SST data handles by key

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node was read only as ELF data. All observed runtime results below are
from licensed native RocksDB 8.1.1 or the independent Rust implementation
on synthetic inputs.

The [selector](../../../src/node115-db/src/block_reader/block_contents/index.rs)
accepts a decoded single-level index, `IndexPolicy` from the same table, user
key, 56-bit snapshot and end of the data region. It returns the initial data
handle or a definite index miss under the bytewise, zero-timestamp, ordinary
Get path with first-key checks enabled. A handle is only a candidate. The
table caller must still read and validate the selected data block, apply the
snapshot and verify the key. No new dependency, raw pointer or native runtime
was added to the Rust reader.

## Observations in #115

[verify.py](verify.py) checks the ELF digest and each complete FDE against
the previous [RocksDB link](../RE-002-node115-rocksdb-snappy-source-link/),
[tail link](../RE-002-node115-rocksdb-snappy-text-tail/) and
[vendor census](../RE-002-node115-vendor-census/). The
[records](records.json) include 48 matched functions covering 131,855 bytes,
zero masks, 51 call displacements, five virtual dispatches, three named
property references, two option constants and 74 instruction ranges.
Each checked direct displacement fails with one bit flipped. Each virtual
method binding fails at the adjacent slot. The earlier links supply the
names, including C1/C2 constructor aliases. These are existing records with
no new registry attribution or component identity credit.

* The [Storage point read](../RE-009-i3910-blocks41/) reaches
  `rocksdb_get_pinned` on the audited DBImpl route. At `0x5d61401` GetImpl
  calls LookupKey, whose `0x5eab143..0x5eab14f` packs
  `(snapshot << 8) | 0x16` little-endian. When the lookup needs an SST,
  `0x5d61ba1` calls Version::Get and `0x5f738e8` calls TableCache::Get.
  Its `0x5f401db` virtual call at +0x58 resolves for the block-based table
  via `0x64d4640` to `0x610a100`.
* Open passes its footer to ReadFooterFromFile at `0x611ffac`. This calls
  Footer::DecodeFrom at `0x616da6a`. The same cursor decodes the metaindex
  then the index into +0x10 and +0x20 at `0x6168fb2` and `0x6168fd0`.
  Open moves the latter handle to the reader's +0x188 at `0x61204eb`.
  ReadPropertiesBlock calls FindOptionalMetaBlock and
  ReadTablePropertiesHelper. The compiled property names at `0x6187692`
  and `0x61876ac` correspond to `rocksdb.index.key.is.user.key` and
  `rocksdb.index.value.is.delta.encoded`. Their zero tests at `0x61053bc`
  and `0x61053dc` set +0x246 (internal separators) and +0x247 (full
  values). The `0x61053b5` index-type reference leads to +0x1f0. A type
  equal to 3 sets +0x245 (first internal key) at `0x6105430`.
* PrefetchIndexAndFilterBlocks reaches CreateIndexReader at `0x611eee9`.
  Types 0 and 3 converge on `0x61019e2` to BinarySearchIndexReader::Create.
  Get calls NewIndexIterator at `0x610a5eb`, which dispatches through +0x10
  of the reader at +0x1a0. The binary reader cell `0x64d47f0` resolves to
  `0x6129240`. Its `0x61292a4` GetOrReadIndexBlock can issue the read at
  `0x6148357`. The eager route can issue it at `0x612975c`.
* ReadIndexBlock puts the empty uncompression dictionary at `0x65001a0`
  in r9, passes the index handle at +0x188 in r8 and calls the index
  specialization of RetrieveBlock at `0x6148047`. Its uncached and cache
  load paths call BlockFetcher::ReadBlockContents at `0x6100738` and
  `0x61158d9`. The checksum and decompression edges at `0x61596a8` and
  `0x6158797` match the [stored-block route](../RE-009-i3910-blocks41/).
  An index has its own trailer and should be decoded without a table data
  dictionary.
* BinarySearchIndexReader passes first-key, internal and full-value flags
  to Block::NewIndexIterator at `0x612948a`. The iterator stores first-key
  at +0x121 and the inverted internal/full flags at +0x88/+0x120. The
  stack and heap constructions both load the IndexBlockIter vtable. Seek
  at `0x610a632` uses cell `0x64d41d8` and calls the +0xd8 SeekImpl slot
  `0x64d4288` from `0x60f41c8`. SeekImpl strips eight bytes from the search
  target only for a user-key index at `0x60f7c30..0x60f7c46`. The ordinary
  binary path selects a restart and advances until the separator is at
  least the target. See the user comparison at `0x60f7da4` and the reversed
  packed-trailer tie break at `0x60f8209..0x60f8219`. Internal sequence
  comparisons therefore use descending numeric order after equal user bytes.
* ParseNextIndexKey at `0x60f5f30` uses two header lengths for delta
  indexes and three for full values. At `0x60f6005` a zero shared length
  leads to clearing r12d. On the delta route `0x60f6304..0x60f6315` selects
  the previous handle only when the prefix is shared. `0x6168220` reads an
  absolute offset/size pair otherwise. With a base it adds the prior size
  and five trailer bytes to the prior offset, then adds the signed zigzag
  size change. A first internal key, when present, is length prefixed.
  The full-value path also calls DecodeFrom at `0x60f38f9`.
* Get fetches the value through `0x64d4210` at `0x610a664`. With a first
  key and filters enabled it compares the two user portions and exits if
  the target is smaller at `0x610b98c..0x610b997`. Otherwise the returned
  handle addresses the first data iterator at `0x610a88f`. The data
  iterator calls SeekForGetImpl at `0x610a90d`. The native loop can
  continue to another block, as recorded in [lookups.txt](lookups.txt).

## Writer and layout checks

The [layout probe](sequences.cc) reports the public C++ field offsets,
widths and initial values at the top of [sequences.txt](sequences.txt).
The #115 block-based C options initializer at `0x5d34b20` writes index type
0 at +0x20, checksum 4 at +0x30, block size 4096 at +0x58 and index restart
interval 1 at +0x68. The loads from `0x459c38` and `0x452550` supply format
5 at +0xd0, enabled index compression at +0xd4 and alignment off at +0xd5.
These defaults agree with the default synthetic table. The
[option audit](../RE-009-i3910-option-audit/) independently identifies
default Snappy on the audited shard routes. Individual live tables, existing
profiles and effective options on other open paths remain unknown.

The builder promotes version zero to one if the checksum differs from CRC32c
at `0x60f344c..0x60f3455` and `0x60f3578`. The Rep constructor sets the
index delta flag at `0x60e9f5e..0x60e9f7a` for versions above 3 without
alignment. CreateIndexBuilder sets +0x159 for versions through 2 and +0x15a
for type 3. Equal user keys across a block boundary turn +0x159 on at
`0x61456eb` even in later versions. The header properties are authoritative.
The absolute and delta values supplied by ShortenedIndexBuilder reach
BlockBuilder::Add, whose `0x612a29a..0x612a2a4` selects delta bytes only
for a shared prefix. WriteIndexBlock tests the copied +0x624 flag at
`0x60ebf45`. Enabled routes through WriteBlock and CompressAndVerifyBlock,
while disabled calls WriteMaybeCompressedBlock with compression zero at
`0x60ec124`. An enabled index can still be stored plain.

## Native comparison and negative controls

The [writer and read observer](reference.cc) produced two byte-identical
sets using SstFileWriter, synthetic host `synthetic-sst-host-000115` and
fixed synthetic session IDs. Only the writer's session seed was wrapped.
The fixture labelled `default` retains the native Options table factory.
Other profiles use a restart interval of three. The complete files contain
raw users with embedded zero and high bytes, sequence zero, type 1. A
separate in-memory FSRandomAccessFile records actual reads from TableReader
Get with checksum verification on, admission off and filters enabled.
Every returned value is checked against the inserted rows. A separately
constructed IndexBlockIter must predict the observed first data read after
the applicable first-key check. Both the physical read length and the
index-declared handle include the same payload, with five extra trailer
bytes on the read.

| Profile | Version | Checksum | Index tag | Separator | Values | Data blocks |
| --- | --- | --- | --- | --- | --- | --- |
| default | 5 | XXH3 | Snappy | user | delta | 4 |
| v0 | 0 | CRC32c | Snappy | internal | full | 7 |
| v1 | 1 | none | plain | internal | full | 7 |
| v2 | 2 | XXH32 | Snappy | internal | full | 7 |
| v3 | 3 | XXH64 | Snappy | user | full | 7 |
| v4 | 4 | XXH3 | plain | user | delta | 7 |
| v5 | 5 | CRC32c | Snappy | user | delta | 7 |
| first | 5 | XXH3 | Snappy | user | delta, first | 7 |
| firstfull | 2 | XXH32 | Snappy | internal | full, first | 7 |
| align | 5 | XXH3 | plain | user | full | 10 |

Space-delimited fixture columns use decimal numbers, lowercase hex and
`-` for absent or empty fields. Empty user bytes in the query column are
a real key. All written values are nonempty. Read offsets use commas.

```text
sst id version checksum index_offset index_size index_tag includes_sequence full_values kind file_hex index_hex
entry id ordinal separator_hex data_offset data_size data_tag first_internal_key_hex logical_data_hex
query id user_hex snapshot selected_offset selected_size value_hex read_offsets
```

[fixtures.txt](fixtures.txt), [entries.txt](entries.txt) and
[lookups.txt](lookups.txt) describe ten files, 70 data handles and 415
lookups at snapshots zero or the maximum 56-bit value. Among 310 misses,
20 lie past the final separator, 20 skip a read because the candidate
starts too late and 270 obtain a handle. Of those 270, 96 performed two
native data reads. All 105 hits returned the inserted bytes. Each v4,
v5 and first profile contains a nonrestart absolute handle between
prefix-compressed keys and changes in both size directions. The aligned
profile has 439 bytes of padding through the start of the index.

The additional [sequence probe](sequences.cc) builds eight logical indexes
using the licensed IndexBuilder factory. It places different versions of
the same user in separate synthetic blocks and checks 896 native seeks
across versions 2 through 5 and both binary kinds. Its handles represent
synthetic sizes and no data reads are claimed for these eight indexes.
[tables.py](tables.py) separately checks the fixture geometry, raw Snappy
contents, metaindex, properties, separator ranges, data bytes, lookup
positions and read sequences. Native VerifyBlockChecksum and reader Get
supply the checksum results. Checksum type 0 supplies no integrity.

The [Rust comparison](probe.rs) checks the real module and existing codec
with overflow checks and unsafe code forbidden. All 415 initial selections
and 896 logical seeks agree. Rejection tests cover malformed counts and
restart positions, shared prefixes at restarts, impossible length deltas,
overlaps, short keys, late corruption, descending or duplicate separators,
invalid first-key bounds, unsupported index kinds and invalid snapshots.
The empty index uses the standard zero restart followed by count one.
The selector checks every entry with one reusable key buffer and fallible
growth. The caller supplies a bounded decoded block and an exclusive end
for stored data including trailers. Disjoint in-bounds absolute handles may
have gaps. File bounds cannot authenticate the identity of the referenced
data or exclude other metadata without further checks.

The scan is deliberately stricter on malformed inputs. It checks all
separators and handles, even after a match, and rejects unrepresentable
header lengths, malformed full values and arithmetic wrap. Native code
uses restart search and may leave unrelated bytes unexamined. No malformed
input status parity is claimed. Hash and partitioned indexes, custom
comparators, user timestamps, external sequence rewriting, filters that
reject the file before index seek, merge chains, tombstones and DB-level
visibility across files are outside this selector.

## Successor reads

The original `select_index_handle` still returns the first candidate.
`visit_index_handles` accepts a closure and validates the same single
stream of entries. Return `true` after exhausting a block without finding
a row at or beyond the internal seek key. Return `false` on a decisive
hit, a later user, an error or an explicit stop. The first-key comparison
is repeated before every callback. A first-key gap permanently suppresses
additional callbacks. The visitor keeps validating the remaining index.
A late validation error invalidates the proposed result, so commit it
only after a successful return. `length` and `advance` are visible to the
enclosing module for reusable bounded header parsing and separator order
checks. The only public signature remains unchanged.

The [additional static evidence](visitor.json) adds the two previously
linked bodies of Next and NextImpl, 365 bytes with zero masks, to the
initial 48 bodies. The combined inspection covers 50 existing compiler
bodies and 132,220 bytes. The value lookup itself is unchanged. The
important condition for a successor is the exhausted data iterator at
`0x610aa1f` or `0x610abea`. It can reach the clear done flag at `0x610ac44`
and continue past `0x610afa4`. At `0x610b0d5` the loaded +0x38 method
comes from `0x64d41e8`. The GOT slot `0x64edd58` resolves to the same Next
body, `0x60f6730`. Equality takes the fast route at `0x610b0e6` through
+0xe8, cell `0x64d4298`, to NextImpl `0x60f65d0`. That tail-jumps to
ParseNextIndexKey. The fallback calls the loaded +0x38 method at
`0x610b9e0`. The normal user-key or unchanged internal-key path returns
through `0x610b5d8` and the validity check to the same value and first-key
test at `0x610a664..0x610a67a`. [visitor.py](visitor.py) checks the
relocation destinations, adjacent-slot controls, direct displacements,
branches, source pins and changed read counts.

[visits.rs](visits.rs) calls the staged visitor for every native query.
It determines exhaustion from the decoded stored rows using `length` and
`advance`. Only after the callbacks finish does it compare against the
withheld native read sequence and value. Of 415 queries, 40 had no data
read, 279 had one and 96 had two. All 471 offsets and lengths matched.
The callback requested a successor 120 times. Of these requests 96 led
to another read and 24 hit a first-key gap before any additional read.

The [negative control](skip.patch) sets `skip_filters=true` on the
licensed table Get and switches the independent first-key predictor
accordingly. [skip.sh](skip.sh) compares the complete SSTs, decoded data
and logical sequence controls with the original bytes. The two first-key
profiles used no Bloom filter. Each produced ten extra initial reads and
twelve extra successor reads across 40 queries with unchanged values.
The remaining 18 traces per profile were unchanged. [skip.txt](skip.txt)
records `skip id user_hex snapshot read_offsets` from this control.
The controlled setting is outside the Rust visitor contract.

The [Rust tests](visits.log) also check repeated versions of one user,
stopping after a bounded number of visits, empty or out-of-range queries
and late handle or ordering errors after a stop or a first-key gap.
The multi-read probe covers point values in these synthetic files. It
does not implement a general data iterator or merge semantics. A closure
can request more than two reads. No two-block limit is imposed.

The first [records](records.json), [Rust log](rust.log), [native
log](native.log), original fixtures and [initial verifier
output](initial-verify.log) are retained. Reversing [visitor.patch](visitor.patch)
on source `bdf2694242f35d538bb9ad34f1b7a496f1a281b8b5c17dc68e551dccb7b27b66`
recovers `081dc799f74ad0102a1b80c28b329240b5e5e16c55d6a7926bc6b979113b72c5`.
The replay checks both digests, recompiles the previous Rust probe in an
isolated directory and compares its log byte for byte.

## Offline replay

From the repository root, use Python with Capstone 5.0.7 and the digest-bound
ELF. The static replay checks the saved outputs, native and Rust source pins,
and the compiler records without running captured code.

```sh
p=research/work-items/RE-009-i3910-sstindex44
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/verify.log"
```

The original Linux x86-64 run reused an existing low-load Boat worker,
one CPU, nice 17, GCC 13.3 and rustc 1.95.0. [native.log](native.log)
identifies the six read-only archives also pinned by
[blocks41](../RE-009-i3910-blocks41/native.log). Only Snappy and plain
blocks occur in these probes. To rebuild from the existing vendored graph
or reuse a matching native target directory, run the following with
offline dependencies available. Build paths and archive hashes can vary
between machines. Compare the emitted evidence files themselves.

```sh
set -eu
p=research/work-items/RE-009-i3910-sstindex44
w=$(mktemp -d)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
native="$w/native"
CARGO_TARGET_DIR="$native" CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --locked --offline -j1 \
  --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --lib
bash "$p/native.sh" "$native" "$w/fixtures" >"$w/native.log"
for f in fixtures.txt entries.txt lookups.txt sequences.txt observations.log; do
  cmp "$p/$f" "$w/fixtures/run1/$f"
done
bash "$p/skip.sh" "$native" "$w/control" >"$w/skip.log"
cmp "$p/skip.txt" "$w/control/skip.txt"
bash "$p/visits.sh" "$w/rust" >"$w/visits.log"
cmp "$p/visits.log" "$w/visits.log"
```

The [native summary](observations.log), [control](skip.log), [Rust test log](visits.log) and
[static replay](verify.log) are bounded evidence for this lookup contract.
They establish no live checkpoint result, full storage reconstruction or
whole-node equivalence.
