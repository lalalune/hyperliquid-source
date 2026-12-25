# RE-009 #3910 · Partitioned SST indexes, partial evidence

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
No captured execution. This packet contains licensed native reference results
and an independent [Rust visitor](../../../src/node115-db/src/block_reader/block_contents/partition.rs).
The existing [index evidence](../RE-009-i3910-sstindex44/) establishes
the binary index and read path. The type 2 branch of CreateIndexReader
at `0x6101792` goes to `0x6101a20`. A fresh compiler comparison of the
complete partitioned route remains open. No new byte or identity credit.

The vendored RocksDB 8.1.1 `partitioned_index_iterator.cc` seeks the target
in both levels on entry and uses SeekToFirst on successor partitions.
`index_builder.cc` uses one key policy for all partitions and the directory,
without first internal keys. `block_based_table_reader_impl.h` restricts
the data dictionary to data blocks. Rust therefore checks and decodes each
selected partition separately with an empty dictionary. It bounds all data
by the first partition offset, checks ordering of traversed data handles
and preserves the stop rule from `visit_index_handles`. On supported
bytewise point separators the minimum seek target is empty user bytes at
the maximum snapshot. Unvisited partitions are not decoded. Consistency
of every unvisited directory separator with its child is outside this scan.

[reference.cc](reference.cc) adapts the project's MIT synthetic visibility
probe. It builds thirteen deterministic tables using fixed synthetic
host and session identities. The two native runs agreed on all outputs.
The profiles cover versions 0–5, compressed or plain index levels,
aligned data, one partition, repeated user versions across partitions,
external sequence assignment, deletions, ranges and an empty top index.
The native reader, TableCache and range-ignore control use the same files.
Out of 656 queries 82 read no data, 385 read one block, 145 read two in
one partition and 44 read two across partition boundaries. Checksum type
zero has no integrity. No live profile is inferred.

`fixtures.txt` and `lookups.txt` use the visibility44 columns with an
extra final comma-separated partition-read column after data-read offsets.
A dash marks no reads or empty bytes. `rows.txt` identifies inserted rows.
`blocks.txt` records top handle, tag, internal/full flags and decoded bytes,
leaf ordinal, separator, handle, tag and decoded bytes, then each data
handle and tag with parent and local ordinals. Top separators equalled
the last corresponding child separator in all generated tables.

The integrated library compiled on an existing Boat 09 worker at nice 17
with one CPU using Rust 1.95.0, offline locked dependencies and the
vendored graph. This worker stopped at the requested wrap-up before
running Rust-to-native differential and corruption controls. The native
counts above are reference observations only. [check.py](check.py)
checks local source, node and fixture hashes and totals.

From the repository root, using the read-only native target archives
identified in [native.log](native.log), reproduce with the following.

```sh
p=research/work-items/RE-009-i3910-sstpartition45
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
w=$(mktemp -d)
CARGO_TARGET_DIR="$w/build" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 \
  cargo +1.95.0 build --locked --offline -j1 --manifest-path src/node115-db/Cargo.toml --lib
bash "$p/native.sh" "$native" "$w/generated"
for f in fixtures.txt rows.txt blocks.txt lookups.txt observations.log; do
  cmp "$p/$f" "$w/generated/run1/$f"
done
```
