# RE-009 #3910. SST properties for bytewise point reads

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source baseline is `c295616751a1ad74f1c2441cd8f9eb0902e19035`.
This extends the
[index-policy evidence](../RE-009-sst-index-properties-policy-115/README.md)
and [table metadata evidence](../RE-009-i3910-dicttable44/README.md)
from decoded property pairs to a bounded properties-block reader. It
uses the existing block-handle codec, footer, stored checksum code and
`IndexPolicy::from_properties`. All inputs are synthetic local tables.
No captured process ran.

## Reader contract

[properties.rs](../../../src/node115-db/src/block_reader/block_contents/properties.rs)
takes a reader, parsed footer, selected properties handle, optional
largest file sequence, and a maximum properties payload size in bytes.
The caller resolves the directory and checks relationships to other
blocks. This parser checks that a non-null properties handle with its
five-byte trailer fits before the metaindex. It supports uncompressed
properties, bytewise user keys and the four index policies recognized
by the existing policy decoder. Policy recognition does not establish
support for navigating hash or partitioned indexes.

Use `None` for an offline open without trusted file metadata. The native
`SstFileReader` uses the maximum 56-bit sequence number for that case.
A known largest sequence comes from metadata for this file. A read
snapshot is a separate visibility bound. `global_seqno = None` leaves
encoded data sequences alone. `Some(0)` is an active zero override.

The parser scans prefix-compressed entries without materializing a
collection. It compares only the differing suffixes, reuses one key
buffer with bounded geometric growth and borrows the selected values.
The restart directory is traversed in place. Before a checksum retry
the key buffer has been dropped. The only retry allocation requests
one payload plus its five-byte trailer. Short lengths, invalid restart
boundaries, out-of-bounds values and duplicate or descending keys fail
closed. A false return from a property varint decoder has its own native
rule below.

## Target observations and interpretation

[trace.py](trace.py) checks the digest and 17 full FDE extents totaling
38,920 bytes against the existing public RocksDB compiler records in
RE-002-node115-rocksdb-snappy-source-link and
RE-002-node115-rocksdb-snappy-text-tail. [records.json](records.json)
includes those input hashes, source symbols, body offsets and hashes,
six relative relocation slots, 11 literal addresses and 57 selected
compiler fields. For each field it recomputes the RIP destination from
the captured instruction, checks the relocation form, then flips one
displacement bit and requires a different destination. The selected
356 instructions are in [instructions.tsv](instructions.tsv). These
checks reuse prior linked evidence and add no independent body matches
to any inventory.

### Metaindex and property block

* The initialized names at 0x65080e0 and 0x65080c0 use the strings
  `rocksdb.properties` at 0x4323d2 and `rocksdb.stats` at 0x442aca.
  `0x6105217` requests the current name. An exact match reaches
  `BlockHandle::DecodeFrom` at 0x6184058. Only absence with good
  iterator status takes the name checks at 0x6183faf and 0x6184074,
  loads the old object at 0x6184081, seeks at 0x61840a4 and checks
  exact length and content at 0x61840dc and 0x618411e. The legacy
  success branch rejoins the same decoder at 0x6184142. A present
  null current handle suppresses legacy fallback. The two-varint
  native decoder accepts trailing handle bytes.
* The property writer passes a restart interval of 0x7fffffff at
  0x6185169. It normally emits one restart at zero. The comparator
  instance from 0x61be810 uses the primary address point 0x64d7038
  and a secondary address point at +0xf8. Slot +0x70 on the first
  resolves to the name method 0x61bd720, which returns
  `leveldb.BytewiseComparator`. Slot +0x10 on the second resolves to
  the comparison thunk 0x61bdd50. In the properties helper the call at
  0x6187e41 and signed comparison at 0x6187e45 route non-increasing
  keys to status 2 and `properties unsorted` at 0x6189250. Separately,
  the stored user comparator is a string defined at 0x441cc4.
* The index flags are predefined numeric fields. The varint call at
  0x6187f43 reads one integer. Failure takes the diagnostic branch
  at 0x6187f4b, leaving the default value. Extra bytes after a complete
  integer are ignored. The adapter passes only successfully consumed
  prefixes to the stricter policy decoder. Zero at +0x28 means the
  index key retains sequence, zero at +0x30 means full index values
  (0x61053bc and 0x61053dc). Type is a little-endian fixed32 at
  0x6105410 stored as one byte at 0x6105412. Thus 256 selects binary
  on this build. Type 3 selects first-key values at 0x6105423.
  Omitted flags use zero and the default type is binary.

### Ingestion and effective sequence

* A successful comparison against the global sequence name at 0x618859d
  records the absolute value position at 0x61885bb. Initial verification
  at 0x6189947 must report corruption (status 2 at 0x61899bf) and the
  saved offset must be nonzero at 0x618a365 to retry. The retry zeros
  eight bytes on a copy at 0x618a3dd and calls the same verifier at
  0x618a404. The effective sequence uses the original field.
* At 0x6105470, all ones disables the override. Missing external version
  or version 1 forbids a global property. Version 0 is invalid. Versions
  at least 2 permit a missing property, initially zero. The version
  is little-endian fixed32 and sequence is fixed64. Bytes after those
  widths do not change their values. The caller's largest sequence
  arrives in R9 and moves to R14 at 0x61051ea. Comparing it to
  0xfffffffffffffe at 0x610549f and 0x61054b3 selects the known path
  below the 56-bit maximum. Zero or absent takes the known largest
  sequence. Any nonzero mismatch is corruption. With an unknown
  largest, the value stays as supplied, or zero if absent. The shift at
  0x61059bb rejects any high eight bits. This makes zero and the
  56-bit maximum valid effective sequences.
* Data iterators put the override at +0x110 at 0x60f519c. Binary seek
  and subsequent comparison use the override shifted by eight and the
  original value type at 0x60fa170–0x60fa18e and 0x60f5d2a–0x60f5d3e.
  Index initialization explicitly disables the base override at
  0x60f570c. For a first-key index with an active override, 0x60f5744
  and 0x60f574a permit a separate state at +0x150. The first key in
  the decoded value gets the packed override at 0x60f6119–0x60f612e.
  The index separator keeps its own stored sequence.

## Linux evidence

[reference.cc](reference.cc) opens tables through RocksDB's public-source
`NewTableReader` implementation, setting the file sequence directly.
The [native build](native.log) pins the same six libraries as dicttable44.
[native-results.log](native-results.log) records four direct iterator
controls and 123 table opens. Of these, 107 succeeded and 16 reported
corruption. Ninety-three successful opens also read two internal keys.
A separator at sequence 137 remains 137 for every iterator control.
With override 42, the data and first key both report 42. Seeking at 42
succeeds and at 41 finds no visible entry.

[reader.log](reader.log) records three passing Rust tests. The focused
build takes the actual handle reader excerpt and the unchanged footer,
index policy and stored-block modules, using [adapter.rs](adapter.rs)
in place of the caller's directory lookup. The adapter receives the
handle predicted from the fixture. Native comparison exercises the
actual directory lookup. [rust-results.log](rust-results.log) records
162 expected results, including 39 Rust-only controls. Four explicit
empty, reverse, embedded-NUL and unknown comparator names are allowed by
native Open and refused by this bytewise-only reader. Short fixed-width
fields are rejected before reading past their value. The native
unchecked loads on these malformed inputs were not exercised. Unknown
index types, compressed properties and strict restart validation likewise
bound this parser's supported scope.

[cases.py](cases.py) uses the pinned dicttable44 files and independently
rebuilds synthetic version 1 tables with new property blocks, metadata
handles and CRC32C trailers. All six original 0→42 ingestion cases
succeed with stale property checksums. An additional 0→96 change
succeeds unless another byte changes or the trusted largest conflicts.
The [initial results](initial.log) include two mislabeled tests caused
by a reused loop counter. The actual six-byte limit and eight-byte
handle are retained as `tiny-limit` and `short-handle`. The corrected
tests reject a limit one byte too small and overlap by one byte.
The [fresh replay](replay.log) runs the Rust process under 32 MiB of
virtual memory. The long-prefix case has 2,048 keys sharing a 64 KiB
prefix, over 128 MiB if fully expanded.

The generated row fields are name, action, largest or dash, properties
offset and size, limit and complete SST hex. Action I reads two internal
keys, O opens only and R runs Rust only. Native success fields after
the name and status are index type, include-sequence flag, full-value
flag, global sequence, property offset of the global value, comparator
hex or dash and optionally two sequence/type pairs. Rust success uses
the same first four fields. All ones represents a disabled override.

New code is MIT. The independently compiled RocksDB 8.1.1 distribution
retains its Apache 2.0 and inherited LevelDB notices. [upstream.sha256](upstream.sha256)
identifies the consulted sources and licenses. This is static #115
and offline reference evidence. It does not establish the result of a
live database query, all SST layouts, or whole-node equivalence.

## Replay

From the repository root, use Python 3.12, Capstone 5.0.7 and the pinned
ELF. The optional Linux rebuild uses GCC/G++ 13.3.0, Rust 1.95.0 and an
existing offline blocks41 native target as documented in dicttable44.

```sh
p=research/work-items/RE-009-i3910-sstprops44
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
w=$(mktemp -d)
native=/absolute/path/to/existing/blocks41/native-target
nice -n 17 bash "$p/replay.sh" "$w/run" "$native" >"$w/replay.log" 2>&1
cmp "$p/replay.log" "$w/replay.log"
python3 -B "$p/verify.py" --fresh "$w/run"
```

For an isolated source staging root, set `PROP_ROOT` for the Linux build
and pass `--proposal ROOT` to the verifier.
