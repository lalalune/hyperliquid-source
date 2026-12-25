# RE-002 #3929 · Regex type filtering and #115 batch cleanup boundaries

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment base `ab5ab1cd752a69267468105365b65860bedcd530`. Shared HEAD
reached `ae37aeb883fc2edc9737440b36bb9758bf886eec` during replay.
Git diff between those revisions was empty for src/node115-db, both native
window shards and both linked reference files used here.

## Bounded finding

Which side of the batch cleanup boundary contains the count call through
the opaque RocksDB handle? Earlier RE-009-i3923-abci-slot-batch and
RE-001-node115-account-table-delete describe batch branches. This check
joins three separate FDEs to their actual LSDA rows, cleanup destinations
and the count field behind the generated signature. All numbers in the
table are hexadecimal, unrebased ELF VAs. Intervals exclude the end.

| FDE | Prior cleanup range | Landing pad | Range with zero landing and action | Count call |
|---|---|---|---|---|
|125b644|3d4c367–3d4c37b|3d4c40b|3d4c37b–3d4c43d|3d4c3c0|
|125b680|3d4c5ee–3d4c5f8|3d4c64b|3d4c5f8–3d4c678|3d4c5fb|
|125b6d4|3d4c6e4–3d4c6f8|3d4c788|3d4c6f8–3d4c7ba|3d4c73d|

The zPLR CIE uses signed PC-relative four-byte FDE and LSDA pointers.
Each preceding cleanup pad passes RBX to destroy via RELATIVE slot
0x64e6f80, then calls _Unwind_Resume. The outer two call 0x3d54580 first.
The middle range switches exactly at the move into RDI before count.
The zero-pad rows cover count, the conditional write adapter call and the
empty-batch destroy call. A pad for an earlier range can itself lie inside
a zero-pad row. These rows describe local exception handling only.

Assuming SysV AMD64 callee saves, RBX retains the create result in all
three linear instruction spans. Slot 0x64e96b8 resolves to 0x5d34a40,
which tail-jumps via 0x5fbb010 to 0x5fbb000. The latter loads the pointer
at handle+0x40 and returns the dword at pointer+8. Independent constructor
evidence ties this to the serialized count. Create requests 0x60 bytes
and calls 0x5fb9f90 with zero arguments after this. The constructor
initializes +0x40 to point at +0x50, then reserves at least 12 bytes and
resizes the string at +0x40 to 12 with zero fill. The pointer can change.
This agrees with rocksdb/db/c.cc and db/write_batch.cc under the vendored
librocksdb-sys tree (WriteBatchInternal::Count uses DecodeFixed32 at +8).

Each test eax,eax sends zero straight to destroy with RBX. Fallthrough
passes RBX in RDX to 0x3d5eba0, which saves it in R13 and restores RDX
for the write at 0x3d5ebe0. This fits rocksdb-0.21.0/src/write_batch.rs
len and is_empty. The test alone cannot identify signedness or Rust syntax.
Changing the middle LSDA landing offset from 0x20b to 0x20a in memory
redirects cleanup to the preceding ret and fails the placement check.

## Build ownership

Under src/node115-db, rocksdb-checkpoint/Cargo.lock connects librocksdb-sys
to bindgen and regex. vendor/regex-1.13.2/Cargo.toml declares MIT OR
Apache-2.0. On regeneration librocksdb-sys-0.11.0+8.1.1/build.rs blocklists
max_align_t. Bindgen 0.65.1 ir/item.rs checks the type name, regex_set.rs
anchors each expression and regex/src/regexset/string.rs builds the set.
The native probe imports that actual bindgen module with a diagnostic
macro and directly compiles the three vendored regex crates with std,
Unicode and the required automata features. Both recording modes retain
rocksdb_writebatch_t and exclude max_align_t. Adding the batch type as
an alternative reverses the batch decision.

Default GNU Linux x86-64 with no custom header directory copies existing
bindings. Those expose an opaque batch and c_int count. The probe tests
the filter alone. It neither regenerates bindings nor establishes a #115
regex version, build host or runtime dependency. No lowercase regex bytes
were found in the ELF. Absence is inconclusive. Original build metadata
or a separately identifiable regex consumer remains needed for attribution.

## Offline replay

From the repository root with work/ present, Python 3.12.14, pyelftools
0.33, Capstone 5.0.7 (x86-64 detail), and installed rustc +1.95.0.

```sh
p=research/work-items/RE-002-node115-local23-regex-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Replay in a temporary repository layout produced an empty diff. The log
contains raw instruction groups and LSDA tables. Seven existing linked
native bodies from dep-native-libraries-01/02 and the rocksdb-snappy
source-link and text-tail packets matched over 692 bytes after checking
both hashes per body, with no masks. These are reused references. No new
coverage, target execution, full CFG or build equivalence is claimed.
