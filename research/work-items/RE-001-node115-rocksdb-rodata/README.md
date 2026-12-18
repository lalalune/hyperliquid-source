# RE-001 #3929 · RocksDB and Snappy read-only inputs

Foundation, native-libraries. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Discovery base b2411b4d2c. Which linked read-only inputs from the
[RocksDB source link](../RE-002-node115-rocksdb-snappy-source-link/README.md)
can be compared without counting pooled literals twice?

## Observations

The [replay](replay.py) checks two pinned GCC archive hashes, the source
link's 50 roots and the ordered 10,221 FDE extents. It reconstructs all
83,842 bytes at [0x96c500, 0x980c82) and verifies the complete hash
`5b5a0a5b7f4727f77b20d9809816eb1a319f1849ad4ac457341fcfc3a2ae8f1f`.
These .rodata VAs equal file offsets. A unique 47-byte C++ type name
anchors the layout. The last input is the 34-byte Snappy
UncheckedByteArraySink type name at 0x980c60. The 816 ordered inputs
include a .cst2 pool. Their alignments imply 10,896 bytes of internal
zero fill. No credit for the gap after the last input.

The first pooled word at 0x96dc38 already belongs to the [jemalloc
comparison](../RE-001-node115-jemalloc-rodata/README.md). Verify it in
the full run, then register [0x96c500, 0x96dc38) and
[0x96dc3a, 0x980c82) separately. The two ranges contribute 83,840
distinct bytes. LLD merging explains the shared placement. No inference
of unique crate ownership follows from a pooled occurrence.

### Switch controls

There are 1,022 PC32 cells across 37 input sections. Write each signed
delta as the placed source symbol plus addend minus the placed cell VA.
All destinations land on GNU objdump instruction starts when decoded
with 43 bases from the source LEA relocations. Using the section start
throughout changes 131 destinations, 95 to invalid instruction starts.

For DBImpl::PurgeObsoleteFiles, the LEAs at 0x5e551ff and 0x5e5558f
point to 0x96fdcc and 0x96fdf8. At offset 56 the field uses 0x5e54860
and addend 6092. The first base gives 0x5e55ff4, inside an instruction.
The second gives 0x5e56020, an instruction boundary. Removing the
rocksdb_writebatch_destroy root in the underlying link reduces the live
text input count to 10,220.

### Merged inputs and xrefs

GNU objdump, Capstone, the compiled RELA field and the linked consumer
agree on 251 block references and 10,736 pool references from 1,797
registered FDEs. The previous link's shortest aligned intervals constrain
pool placement. Require each consumer's registered source and target
hashes to equal the linked body, and its unlinked hash to agree with
the new object. Extract the source SHF_MERGE unit from the symbol's
section, width, flags and offset. Check interior offsets against the
decoded effective address.

Exclude 32 previously registered units and one short or ambiguous unit.
The remaining 9,464 references yield 2,901 strings and 448 fixed units,
106,369 raw-equal bytes in total. For example 0x5d7c1d2 selects the
25-byte string at 0x430e45, and 0x5e814ce selects the 881-byte
string at 0x961d30. The two block ranges and the selected pool units
together contribute 190,209 bytes across 3,351 windows. Every window
rejects both one-byte shifts and single-bit changes at distinct first,
middle and last offsets. No masks.

[Compiled bytes](compiled.bin) store the two ranges followed by the
pool units in increasing VA order. The [records](records.json) give
each input VA, length, preceding fill, member, section, cells and
LEA bases. Cell rows give offset, symbol VA, addend and destination.
Fragment rows give VA, size, string flag, alignment and references.
References give consumer start, instruction VA, encoding, effective
VA, field offset, addend and type. Block references also prefix the
symbol address. See the [offline log](offline.log) for totals.

## Reproduce

Run from the repository root, Ubuntu x86-64 GCC/G++ 13.3.0-6ubuntu2~24.04.1,
GNU binutils 2.42, rustc/cargo 1.95.0 with bundled LLD, Python 3.12.3,
pyelftools and Capstone 5.0.7. The prior packet supplies the licenses
and the libz-sys 1.1.22 lock. The dependency probe is only built.
The captured node and probe links are never executed.

```sh
p=research/work-items/RE-001-node115-rocksdb-rodata
link=research/work-items/RE-002-node115-rocksdb-snappy-source-link
m=research/work-items/RE-002-node115-native-libs-wave2-census/rocksdb0210
export CC=gcc CXX=g++ AR=ar RANLIB=ranlib
for dir in work/rdb-a work/rdb-b; do
  mkdir -p "$dir"
  cp -R "$m/src" "$m/Cargo.toml" "$dir"
  cp "$link/rocksdb-zlib131.lock" "$dir/Cargo.lock"
  cargo +1.95.0 fetch --locked --manifest-path "$dir/Cargo.toml" --target x86_64-unknown-linux-gnu
  cargo +1.95.0 build --locked --offline --release -j5 --manifest-path "$dir/Cargo.toml"
  python3 -B "$p/replay.py" "$dir"/target/release/build/librocksdb-sys-*/out > "$dir/result"
  cmp "$p/offline.log" "$dir/result"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

Registration uses --register and make catalogue. Further work includes
indirect-only literals and the unregistered consumer set. The historical
toolchain, remaining helpers and whole-node identity stay open. No text,
descriptor, relocation or unwind credit.
