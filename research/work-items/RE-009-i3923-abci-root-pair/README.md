# RE-009 #3923 · Recursive root pair at 0x41c7780 and 0x41b9330

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `63143ce47b`. Static analysis only. This tests whether
the [observed tree encoding](../RE-008-abci-hash-tree-encoding-115/README.md)
also explains the buffered tuple branch and error cleanup of the
complete element writer.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0, use a fresh scratch path.
The script copies the MIT [quorum harness](../RE-009-node115-abci-quorum-row-seq-element/probe/)
there and replaces only the scratch app source with [pair.rs](pair.rs) or [buffered.rs](buffered.rs).
The manifest and lockfile are unchanged. The two ancillary quorum row
instantiations retain the surrounding code generation context.
The unresolved hex formatter is an external Rust ABI boundary.
Neither the linked probe nor the captured node is executed.

```sh
p=research/work-items/RE-009-i3923-abci-root-pair
q=research/work-items/RE-009-node115-abci-quorum-row-seq-element/probe
cargo +1.95.0 fetch --locked --manifest-path "$q/Cargo.toml"
python3 -B "$p/pair.py" --out work/root-pair >work/pair.log
diff -u "$p/offline.log" work/pair.log
python3 -B "$p/buffered.py" --out work/root-pair >work/buffered.log
diff -u "$p/buffered.log" work/buffered.log
objdump -d -Mintel --start-address=0x41b9330 --stop-address=0x41b94ff artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/abci_hash_tree_encoding_115.py --check
objdump -d -Mintel --start-address=0x41c7780 --stop-address=0x41c7b27 artifacts/node/115/hl-node
```

Initial recording added `--register` to each Python build command.
[offline.log](offline.log) records the Cargo command. The profile uses
ThinLTO, opt-level 3, 16 codegen units and checked overflow. Two matching app
compilations and a negative control share locked dependencies. The verifier requires a newly
written object each time and compares both records and bodies.

## Observations

* ELF VA 0x41c7780..0x41c7b27 is one .text FDE, exclusive end.
  0x41444a0 calls it at 0x4144559 and 0x4144689. The two branches
  cover a serializer with an array length and its buffered alternative.
  The first call in the element writer itself, to 0x41b9330, uses
  the buffered serializer. On success it checks the count against
  0xffffffff before incrementing it. The overflow Location at
  0x6481ff8 identifies rmp-serde/src/encode.rs line 525 column 17.
  The rebuilt and target suffixes and coordinates agree. The Cargo
  and vendored path bytes differ. The log includes the source path
  length on the capture host, which can vary with the Cargo cache.
* The direct arm requests length 2 via 0x3d50270 unless config +12
  is 2. It reads a u64 at row +0 for 0x41d2670. The child tag at
  +8 selects a 32-byte leaf at +9 or recursion with the Vec at +16.
  At 0x41c7893 the call returns to 0x41444a0. Both leaf paths use
  a zeroed 66-byte buffer and GOT 0x64e4d08 resolving to 0x2eabb50.
  The direct string writer is 0x41c6110. The finish call is 0x41d3f60.
* [records.json](records.json) preserves every field offset, ELF kind,
  addend, symbol role, destination, GOT resolution and the frame bytes.
  [body.bin](body.bin) is the complete unlinked STT_FUNC. The only
  code masks are the 16 four-byte relocations emitted by rustc. An
  independent instruction decode checks all destinations and the three
  GOT slots. Changing any masked displacement by one bit passes the
  mask alone and fails the destination check. An entry change and
  one-byte truncation or extension fail before binding.
* The frame comparison excludes the CIE distance, initial PC, LSDA
  pointer, trailing DW_CFA_nop padding and CIE personality displacement.
  The target personality slot resolves to 0x5cad7b0. The CFI agrees
  and the 36-byte LSDA including padding agrees without changes.

## Inferences and limits

The core try_for_each closure of rmp-serde 1.3.0 collect_seq over
`(u64, Node)` gives 875/935 raw bytes and 871/871 outside relocation
fields. The indexed search found just this one match. As in the
[neighboring quorum closure](../RE-009-node115-abci-quorum-row-seq-element/README.md)
this is vendored dependency credit only. The enum names are inferred.
Moving hex serialization into a separate Hash implementation in the
negative control kept the extent but moved both leaf address calculations
before buffer initialization. That build had 791 raw bytes equal and 787 of 871 equal outside relocations.

No additional credit for the caller, shared helpers, or a second copy.
This does not reproduce the transitive callees, complete data, final
link layout or root digest function. No indirect vtable dispatch was
identified here. No gate change.

## Buffered branch at 0x41b9330

The second probe uses the same Node and ABI boundary on reference tree
`c6cd5e6279`. Keeping a second sequence of (u32, u32) in the app exposes
a separate tuple finish call. This context is a code generation choice.
There is no claim that the target contains this ancillary type.

* The .text FDE at 0x41b9330..0x41b94ff is 463 bytes. The direct calls
  at 0x41c77c7, 0x41772b7, 0x41772e9, 0x41773ed and 0x417741b all reach
  it. The latter four are in the recursive sequence writer 0x41771f0.
  Both arms of the serializer +28 comparison with 2 append 0x92, at
  0x41b935e or 0x41b937c, reserving one byte when length equals capacity.
  The arms differ in when they load the index. Offset +28 is relative
  to the serializer owning a Vec, distinct from the outer borrowed
  writer's config at +12.
* The uint writer 0x3d51450 consumes the first qword. Its success
  value 2 leads to the row +8 tag check. Tag 1 recurses through
  0x41771f0 at 0x41b93c2. Otherwise the leaf at +9 goes through the
  same GOT hex slot and string writer 0x41c6610. On success
  (0x8000000000000004) the pair ends via 0x41d4150. The error paths
  bypass that call.
* [buffered.json](buffered.json) binds [buffered.bin](buffered.bin),
  the full serde_core reference serializer, to one indexed match.
  Two builds agree. The CIE is identical, there is no LSDA, and the
  FDE range and instructions agree excluding trailing zero padding.
  [buffered.log](buffered.log) gives the seven four-byte relocations
  and controls. Single-bit changes to either array marker, the tag
  comparison or entry fail the comparison. All seven masked field
  changes fail destination checks. Both one-byte length changes fail.
  Replacing the ancillary vector with u32 yields only 406 bytes.
* The helper checks follow symbols in this build. String and reserve
  (0x43bd910) qualify outside relocations. The uint, recursive sequence
  and finish functions differ in length (926/901, 1116/844 and 346/324
  source/target). All five already have separate registry entries.
  The GOT hex formatter is external. There is no vtable edge here.

Across the two selected functions, zero raw-equal and two relocation-
qualified bodies give 1,315/1,398 raw bytes and 1,306/1,306 outside
relocations. The probes use different code generation contexts, so
these are separate dependency comparisons. They do not establish one
linked build or increase first-party ABCI coverage. Next compare the
full 714-byte root step at 0x41c5140 including its error drop.
