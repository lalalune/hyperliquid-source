# RE-009 • Hub ownership and the checkpoint directory predicate

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Independent Rust experiment in `hub.rs` and `open.rs`, using the database
and configuration crates from this checkout.

## Observed calls

Both hub constructors reach the directory helper at 0x15020f0 and the
unwrap location db/src/db_hub.rs at line 25, column 38. The default core
template at 0x443e39 appends /hyperliquid_data/db_hub. The custom and EVM
arms pass the string through 0x43b857. The following graph orders the
calls rather than assigning a type from a symbol string.

| Node path | Stored shard bytes | Collection and open | Input release | Handle map cleanup |
| --- | --- | --- | --- | --- |
| Core 0x4e33ef0 | 00 01 at 0x4e33ffd | 0x5165970 → 0x5b77f30 → 0x543e5b0 → 0x57c6530 | 0x524daa0 | 0x524ea80 |
| EVM 0x38b3ad0 | 02 at 0x38b3b94 | 0x37befd0 → 0x4524660 | 0x38fe5f0 | 0x38eee10 |

Both opens read the tree at input +0x18, load the corresponding value
and atomically increment its count before the [home guards](../RE-009-node115-db-shard-guards/README.md).
They share the index location db/src/owned_db_home.rs at line 72, column 37.
The 214-byte input tree drop uses slot 0x64e2100 → 0x1697d00. This final
strong drop uses the build-mode cell, deallocation and the [registration
release](../RE-009-node115-owned-dir-lifetime/README.md) through 0x64e10a0.
The two handle trees instead use 0x64e20f0 → 0x1697b60. Comparing the
masked instructions of the three trees alone would lose this distinction.

The directory predicate 0x1500a60..0x1500b83 is called through 0x64e0928
by the parent check at 0x1502178, [checkpoint discovery](../RE-009-node115-checkpoint-discovery/README.md)
at 0x25d3f95 and [checkpoint receipt](../RE-009-node115-checkpoint-kvs-admission/README.md)
at 0x5a65194. It checks metadata through 0x64e0930 twice on the success path.
A first lookup error returns false. A second lookup error also returns false
after checking the build-mode cell. On success the file type must be a directory.
The Rust projection uses Path::exists and fs::metadata. The error cleanup
at 0x150c590 also matches. The parent check uses path components, UTF-8
conversion, this predicate, then recursive creation with mode 0777 if needed.

## Interpretation and limits

A map of owned directories is consumed to build a map of shared databases.
The fixture uses the same shard keys, an optional GiB override, and actual
synthetic stores. It observes 48-byte input and hub values and an 88-byte
database. These sizes and the matches for the core fold and drops constrain
the layout. They do not establish the internal representation of RocksDB.
The release method in the fixture returns a weak witness for testing only.

The two complete constructors differ (953 versus 949 bytes for core and
763 versus 1,212 for EVM). The EVM collection is outlined in the rebuild.
The parent helper has three different instruction bytes at offsets 105,
108 and 109 in the UTF-8 result test. The error formatter, native opens,
database release, several iterator or cleanup projections and transitive
data, vtables, linked placement and whole-ELF identity remain unresolved.
The fixture uses the repository's offline key/value format. No native
database files or captured binaries were executed.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0 ThinLTO, overflow checks enabled,
Python 3.14.10. Run from the repository root with dependencies cached.

```sh
u=research/work-items/RE-009-node115-db-hub-ownership
bash "$u/check.sh"
(cd "$u" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Three synthetic homes exercise both core paths and EVM.
A final handle outlives its hub and a later owner reacquires the directory.
The missing-Rpc case deliberately panics after opening Exchange. The harness
catches it and checks re-acquisition. A regular file fails the parent check
and a nested directory succeeds without creating the leaf. The verifier
rejects 17 changed operands or data items, including exchanging the release
slots, and one changed entry byte per matched body.

[Records](records.json) retain the target bytes and [rebuilt bodies](rebuilt.hex)
of 39 FDE/FUNC pairs. Of these, 27 match including two raw-equal sort bodies.
Only the four-byte fields of actual PC32, PLT32 and GOTPCREL relocations
are masked. Unequal lengths receive no byte credit. Already registered
windows are excluded from the new total of one first-party body (291 bytes)
and 20 Rust dependency bodies (6,316 bytes).

Runtime logs: [Offline fixture, expected caught panic and comparisons](validation.txt).

## Recheck after the database metadata changes

The [prior report](pre-metadata.json) differs from the current report only
in five generated symbol labels on the directory release at 0x1697d00.
The two offline rebuilds produced identical raw bodies, relocation offsets,
addends, target bindings and comparison outcomes across all 39 pairs.
At +14 and +146 (decimal) the references point 24 bytes past the initializer
at +127. The other two select the Once vtable and the location in
library/std/src/sync/once.rs at 219:20. The verifier checks these in the
linked reconstruction, including vtable shape but excluding method identity.
[Recheck logs](metadata-validation.txt) include both runs. No windows added.
