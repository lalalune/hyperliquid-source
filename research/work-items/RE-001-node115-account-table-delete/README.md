# RE-001 #3929 Storage account deletion at 0x3d4c310

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree fbdd8dc83d536dbe299ba3ef8c869e163f369704. Static only.
[RE-009](../RE-009-node115-db-table-delete/README.md) matched the
slot table delete at 0x3d4c6a0 and left the account sibling open.

## Evidence

The [account removal](../RE-001-node115-checkpoint-removals/README.md)
at ELF VA 0x3c27ba0 calls this storage function at 0x3c27ce8.
The complete .text FDE is [0x3d4c310,0x3d4c43d).
A batch is created before the 20 address bytes are copied. At
0x3d4c328 the first 16 bytes move via xmm0 to stack +0x50.
The last four follow via eax to +0x60. The call at 0x3d4c347 passes
that stack address to [the address key builder](../RE-015-node115-evm-db-table-helpers/README.md)
at 0x3d48020, with the second table at receiver +32. The slot
sibling uses 0x3d47d20. Both call 0x3d9e820 to concatenate two
vectors, the second empty. The delete, count, conditional write,
error string disposal and unwind cleanup share their call targets.

## Implementation and comparison

[delete.rs](delete.rs) adapts the repository's MIT RE-009 slot probe
to alloy-primitives 1.7.3 Address, retaining the key builder and the
RocksDB 0.21.0 write batch. Using a copied Address directly compiles
to 282 bytes. An array constructed by indexing all 20 bytes retains
the vector-first copy and matches 301 bytes. This establishes one
source spelling with the observed code generation. The original
copy expression and database field names are unknown.

[census.py](census.py) checks the RE-009 manifest and builds a scratch
copy with the same Cargo.lock (SHA-256
7010a31b79d2089fe6e4e90780ae66a4b87c02304eaf2c2e46960d53e015ecc2).
It inherits edition 2021, opt-level 3, overflow checks, ThinLTO,
256 CGUs, save-temps and the bindings-only librocksdb-sys fixture.
RocksDB symbols remain unresolved in the probe link. Only post-LTO
objects are read. Neither probe nor captured node runs.

Two builds agree. [bodies.bin](bodies.bin) retains the unplaced
symbol. [census.json](census.json) includes both FDE records, target
bytes and every call. Of 301 bytes, 245 agree raw and 241/241
agree outside 15 four-byte PLT32 and GOTPCREL fields with addend -4.
All 14 non-key references have the same symbol family and target
destination as the independent slot comparison. Each GOT slot is
checked through its RELATIVE addend. Seven fields were left open by the slot comparator.
For six, this replay checks the native-library registry at the reference
tree and the complete linked source windows against the destination
FDEs. These cover [create at 0x5d34a00, delete at 0x5d34ac0 and
three destroy calls to 0x5d3a910](../RE-002-node115-rocksdb-snappy-source-link/README.md)
and [count at 0x5d34a40](../RE-002-node115-rocksdb-snappy-text-tail/README.md).
The linked comparisons inherit their source packets' placement limits.
DBCommon::write is a real mismatch. Both builds produce 370 bytes
against 365 at 0x3d5eba0..0x3d5ed0d. The log retains the object digests.
No shared helper enters the storage count here. The key helper's
full closure also remains separate. The 60-byte FDE agrees outside
CIE, PC and LSDA references. PC and LSDA decode to the expected
addresses and all 20 object exception table bytes agree. CIE and
personality equivalence are open. Length changes and one bit flip
at every byte, including masked operands, are rejected.

## Reproduce

From the repository root, Linux, clang 18, Cargo and rustc 1.95.0,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-node115-db-table-delete
d=research/work-items/RE-001-node115-account-table-delete
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
python3 -B "$d/census.py" > work/delete.log
diff -u "$d/offline.log" work/delete.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Allocate one additional storage interval in the [eight inventories](../RE-001-node115-error-object-tables/README.md)
by mapped storage membership, the second-table layout, the sibling
comparison and the write-batch calls. Keep the ABCI caller distinct.
No progress change. Next compare the shared write path at 0x3d5eba0.
