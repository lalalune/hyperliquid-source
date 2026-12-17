# RE-009 · Loading and releasing three EVM tables

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

What does the loader give each table when a sidecar fails, and which
destructors run before and after a table becomes part of the aggregate?
The [probe](probe.rs) combines the [cache reader](../RE-009-node115-checkpoint-hash-cache/README.md),
[route layout](../RE-009-node115-db-router-construction/README.md) and
[row codecs](../RE-009-node115-checkpoint-hash-batches/README.md).
It extends the [exact-height restore](../RE-009-node115-exact-evm-restore/README.md)
from a triple-wide fallback to independent per-table construction.

## Observations

| Table | Constructor | Scan | Route cleanup | Loaded cleanup | Tree drop |
| --- | --- | --- | --- | --- | --- |
| Ea | 0x3c27f30 | 0x3d4acf0 | 0x3cf05f0 | 0x38ec870 | 0x392e6b0 |
| Ec | 0x3c284f0 | 0x3d4b410 | 0x3cf0290 | 0x38ec5b0 | 0x3934540 |
| Es | 0x3c28210 | 0x3d4a640 | 0x3cf2520 | 0x38ecfe0 | 0x392dd50 |

On the absent branch each constructor reads clock 1, takes the table
at route+32 and clears 0x810 bytes at rsp+0x70. At +0xa4 it sets EDX
to 1,000,000 and at +0xac it passes that record in RCX. Each scan
copies 0x810 bytes from RCX at +0x50. After the scan, the BLAKE3 update
through 0x64df510 has length 0x800, excluding the two counters. The
second clock read and difference helper follow. The [new single-table
entry](../../../src/node115-db/checkpoint-hash/lib.rs) accepts a starting
record, an ascending row iterator and a positive limit. Nonzero seeds
and small limits are local controls. The three native callers pass zero
records. The reconstruction streams the fold without the target's large
typed row buffers or parallel worker dispatch.

Each constructor has one direct edge to its route cleanup. That cleanup
releases the prefix and native handle, calls the optional writer helper
at 0x3d09a90, then dispatches the same tree drop as the original router.
After construction the corresponding handler tests the word at +0x48
itself and calls 0x38f9130 for a present writer. Both writer helpers
reach 0x14c3950, 0x1533e80 and 0x14c4d00. No writer or pending tree
is present on these EVM state routes. The four-word key arrays and
varying value arrays only witness the previously measured entry strides.

At 0x38c29c9 a failure after aggregate construction reaches 0x38f85e0.
This releases offsets 0, 0x908 and 0x1210, then the Arc at 0x1b18.
The incomplete cases at 0x38c29e2 and 0x38c29f7 release contracts and
accounts separately. The last Arc path uses 0x64e6ec8 to reach
0x457c3f0, which passes the map at allocation+40 to 0x392e540.
It decrements the weak count and frees 64 bytes on the last reference.
Two rebuilt map destructors have identical operand-masked bodies.
The one using the same database Arc slow release as all three route
drops also has the OwnedDatabase iteration guard. This distinguishes
it from the map retaining directory registrations.

## Byte evidence

[Records](records.json) include target bytes, the [object byte stream](rebuilt.hex)
offsets, complete FDE decodes and all compiler relocations. Two ThinLTO
build configurations expose different inlining decisions. With 16 code
generation units the three early drops are each 109/139 raw equal and
the database map is 190/214. With one unit the aggregate drop is 124/160.
The [verifier](verify_load.py) binds live FUNCs and checks each target
operand. Masking four bytes at each PLT32 or GOTPCREL field with addend
−4 yields five matching sysroot bodies, 791 bytes. A change to any byte
fails the comparison or redirects the checked operand.

All other measured functions here remain excluded. The loader has
948 rebuilt bytes against 942. Constructors have 696 against 736.
The later drops have 139 against 153, and the optional writer has
244 against 370. All three 849-byte tree drops still differ at the two
sets of register moves beginning at +67 and +500. The hub slow release
has 307 bytes against 121. No equivalence is claimed for those callees,
the remaining cleanup paths, exception tables, original Cargo graph,
component or linked ELF.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, thin LTO, overflow checks, two target directories.
Each configuration used a newly created local database. Supply the same
[static libraries](../RE-009-node115-rocksdb-checkpoint-properties/README.md)
and cached crates as the native snapshot experiments.

```sh
bash research/work-items/RE-009-node115-loaded-evm-tables/check.sh
bash research/work-items/RE-009-node115-checkpoint-hash-batches/check.sh
```

Proof of change: Missing cache rebuilt one account, one contract and
one storage entry with 92, 33 and 84 preimage bytes. With all three tables
changed, a padded stale but valid triple still loaded and was canonicalized.
Truncation forced a fresh triple. A directory in place of the file allowed
the loaded tables to survive both read and refresh failures. Releasing
the caller's handles left four database references, one per table and one
in the hub. After final release, the database reopened under the same name.
The neighboring key remained readable. The hash tests also exercise seed
preservation across full and partial batches and iterator failure.

Runtime logs: [Offline tests and disassembly comparisons](validation.txt).
No captured executable or historical data was run. The fixture assumes
a private stable tree and does not establish concurrent behavior, filesystem
durability, scheduling, cold-path timing or unwind equivalence.
