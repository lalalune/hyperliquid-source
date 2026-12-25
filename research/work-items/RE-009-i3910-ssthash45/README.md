# RE-009 #3910 · Ordered point reads of hash-indexed SSTs

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static evidence and synthetic native fixtures only. No captured execution.
The Rust changes are hash.rs and the reversible properties.patch in the
block_contents directory of node115-db. The prior properties source remains
reproducible at SHA-256 bed6f1356fe180518143e931e6cfcd5c6cd2afd72578a1a013aa0b5f79c10905.

## Target findings

trace.py reuses the sstprops44 MIT comparison routine against two existing
RE-002 licensed compiler comparisons, checking 22 full FDE bodies without
masks. It checks 39 relocated operands including bit-flip negatives, two
initializer pointers and three literal-to-object-to-reader paths. See
records.json and instructions.tsv. This does not resolve all vtable calls.
An initial proposed dynamic relocation at 0x64d5948 did not verify and is
excluded. No new matched-window credit.

* The table policy byte at Rep+0x1f0 selects 1 at 0x61017a4. Missing table
  extractor at +0x1f8 selects the binary fallback. Open can reconstruct a
  stored extractor via 0x6120761. The literal is rocksdb.prefix.extractor.name.
  The hash reader finds rocksdb.hashindex.prefixes then rocksdb.hashindex.metadata
  at 0x6142d44 and 0x6142eb8. Missing or null handles permit fallback.
  For a recognized transform and both handles the prefixes read at 0x6143240
  propagates corruption. The metadata read at 0x6143810 tolerates failure.
  Unknown extractors bypass both in these controls.
* With a null caller extractor Get tests kind 1 at 0x610a55f, calls
  PrefixExtractorChanged at 0x610bc97 and passes true to the iterator.
  HashIndexReader::NewIterator merges that flag with total_order_seek at
  0x6142950 and invokes the same Block::NewIndexIterator at 0x61429b3.
  A bytewise point reader can scan the ordered primary, using the actual
  user-key and delta flags. Auxiliary blocks can lie between data and primary.
  A matching caller prefix can narrow reads. These fixtures show 25 changed
  misses, identical point results, and identical reads for null, changed
  and explicit total-order cases.
* Independently, the decoded data block up to and including 65536 bytes
  uses bit 31 of the final LE32 for binary+hash and the other bits for
  restart count (0x60f4868, 0x60f48bc, 0x612ceb0). Larger blocks use the
  whole count. Before the packed footer come a LE16 count and, immediately
  before that, its bucket bytes. The preceding fixed32 restart array ends
  at the map offset from 0x612ce30. At 0x612ca95 a restart above 253
  disables hashing. The writer includes the annex in the 65536 estimate.
  The native controls cover estimates 65535, 65536, 65537, 65540 and
  254 versus 255 restarts including reset.
* 0x60fc4d9 looks up the user key, seed 0x18d at 0x612ce64. Collision 254
  goes to ordered seek, empty 255 starts at the final restart, others select
  one interval. A mismatch may terminate the lookup. An exhausted block
  may require its successor. The guard at 0x60fc800 accepts types 0, 1,
  7, 17, 22. Only ordinary values and point/single deletes are tested.
  Full ordered search preserves these point results on valid bytewise
  tables. It does not reproduce optimized positioning or trust arbitrary
  bucket contents. hash.rs checks bounds and hint indices without allocation.
  Entry alignment and zero sharing at restart points remain caller checks.

## Replay and limits

Run in the repository root with the pinned target, Capstone, Python, patch,
Rust 1.95.0 and the existing offline Linux vendored RocksDB 8.1.1 archives
as in sstprops44. No database or public network is needed.

~~~sh
p=research/work-items/RE-009-i3910-ssthash45
python3 -B "$p/verify.py"
bash "$p/rust.sh" "$scratch/rust"
bash "$p/native.sh" "$scratch/native" "$native_target"
for f in fixtures rows lookups blocks seeks aux; do cmp "$p/$f.txt" "$scratch/native/$f.txt"; done
~~~

The static verifier checks digests and recorded results. The two shell
scripts replay the actual Linux experiments. native.log pins the libraries
and compiler. rust.log records 7/7 tests. compatibility.log additionally
records the unchanged sstprops44 reader.sh adapter against the new source.
The native probe builds 12 synthetic tables, v0 through v5, without
compression or filters. Binary table and binary data are independent defaults.
The controls use CappedPrefix.1, the hash-only and data-only alternatives,
a first-key index, packed and split revisions, binary keys and snapshots.
fixtures, rows and lookups use sstvisibility44 columns. Cover is zero.
State, sequence and value come from GetContext. Type is the corresponding
unique input row. The final column is the null-prefix physical data reads.
blocks contains native iterator extents. seeks compares native SeekForGet
against ordered Seek. aux records handles, narrower reads, creation status
and pointer presence, plus modified-table Open outcomes.

The Rust harness independently reconstructs 55 annexes with the existing
hash_index.rs, decodes all 276 rows, compares 112 ordinary, 32 collision,
62 empty and 74 directed seeks, including 50 differing positions, and
checks 876 full-scan results. Its test-only small-table copies use
data_entries.rs. It consumes native extents, so integrated routing remains
a separate check. No general equivalence for malformed data, custom
registries, timestamp comparators, partitioned tables, merge records or
host-specific option strings is claimed. The built-in recognizer was
checked on 29 names against the vendored Linux registry. Out-of-range
numeric magnitudes fail closed for recognition. Production code is
independently authored. The reference harness builds on this repository's
MIT sstindex44 and sstvisibility44 probes. RocksDB implementation sources
under the existing librocksdb-sys vendor directory retain upstream terms.
