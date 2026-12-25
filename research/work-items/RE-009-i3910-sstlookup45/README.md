# RE-009 #3910 · Single-table Storage lookup

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured ELF was read as data. All execution used independent Rust
or the licensed reference libraries with synthetic local tables.

[OfflineBlockReader](../../../src/node115-db/src/block_reader/block_contents/lookup.rs)
now accepts a complete table and a bytewise user key. It selects a data
block from the footer, metaindex, properties and ordered index, verifies
stored checksums according to the footer, and decodes the block using the
table dictionary when needed. It continues after an exhausted block.
A larger user key or a visible deletion ends the search. An empty value
is a hit. The unsuppressed point and covering sequence remain available
for callers. This is a single-file operation.

## Comparison with the native readers

The [in-crate tests](../../../src/node115-db/src/block_reader/block_contents/lookup/tests.rs)
compare result bytes and data read offsets for all 2,798 requests below.
The partitioned cases compare data offsets only. Their native partition
offsets remain separate evidence.

| Native source and node anchors | Requests | Exercised behavior |
| --- | ---: | --- |
| [Binary indexes](../RE-009-i3910-sstindex44/) | 415 | First key gaps, compressed and delta index values, 96 successor reads |
| [Visibility](../RE-009-i3910-sstvisibility44/) | 779 | Snapshot boundaries, split versions, range deletions and equal-sequence type order |
| [Default read options](../RE-009-i3910-sstvisibility44/limits/) | 72 | Point sequence at last publication, range sequence at maximum |
| [Hash tables](../RE-009-i3910-ssthash45/) | 876 | Total-order lookup with or without a prefix index and data hash annex |
| [Two levels](../RE-009-i3910-sstpartition45/) | 656 | Compressed index partitions, aligned blocks, 44 crossings and a range-only table |

The [public API tests](../../../src/node115-db/tests/sst_lookup_reader.rs)
also read 67 tables with [raw history or sequence edits](../RE-009-i3910-dicttable44/)
and [finalized dictionaries](../RE-009-i3910-zdtrained44/), 384 keys in
12 trained files, 52 damaged files and 16 resealed dictionary mutations.
The first negative run incorrectly expected four replacement histories to
preserve valid entries. Both native codecs decode the substituted bytes
but the first shared length becomes 33 at restart zero. [The corrected
expectation](negative.log) requires rejection at entry parsing. The
[legacy decoder](../RE-009-i3910-legacy45/) adds 540 codec comparisons.

## Scope and replay

One snapshot limit drives both iterators for an explicit snapshot. A
default read uses different limits, following the recorded ReadOptions
and iterator calls. A range covers its start and excludes its end. Only
a strictly greater sequence hides a point. With no visible point, its
covering sequence remains available and the table still reports a miss.
External sequence assignment acts on the data and ranges. Separators
keep their stored trailers. The public caller supplies version metadata.

The reader assumes a correctly built table with bytewise, timestamp-free
internal keys and ordinary point, single delete, delete and range entries.
It validates restart structure and order in decoded blocks, rejecting
unsupported records conservatively. It skips Bloom filtering. It neither
opens a live database nor performs multi-file or merge-operator resolution.
A checksum cannot authenticate a substituted file. These exercises do
not establish identical error handling on all damaged files, a production
snapshot, a complete node link or a new acceptance gate.

The [focused run](focus.log) passed 68 tests. The [whole crate](full.log)
passed 238 including those 68. Both used the same [2,445 source and
fixture hashes](INPUTS.sha256) on Linux x86-64. The [receipt](linux.log)
records the toolchain. Only scratch paths and trailing blanks were
removed from the Cargo logs. The existing vendored shlex warnings remain.

The initial replay failed on the changed directory reader and the previous
LZ4 packet on the dispatcher. The [replay](verify.py) uses the recorded
reverse patches in a private directory, including [the metadata
change](directory.patch). It requires the original pinned files and
outputs for the earlier LZ4, dictionary, Zstd and property comparisons.

Run at the checkout root with the target ELF and verified dependencies.

```sh
p=research/work-items/RE-009-i3910-sstlookup45
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
export CARGO_TARGET_DIR="$(mktemp -d)" CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.95.0 test --manifest-path src/node115-db/Cargo.toml --locked --offline -j1 -- --test-threads=1
```
