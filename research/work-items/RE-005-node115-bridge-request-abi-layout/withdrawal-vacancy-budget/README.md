# RE-005 #3917 bridge tag-one vacancy and outstanding vote limit

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base a854727e24be3c31974879016a25bc352f2d78ab.

## Reproduce

Run `bash $P/run.sh` at repository root.
The log combines both streams with root prefixes and trailing spaces
removed. Tool versions, build options, source and lock hashes are in
the script and log. Only synthetic Rust runs.

## Evidence

Change types: non-ui
Test results: 19 tests in each profile. 35 fixtures matched all 1430 bytes at opt levels 0 and 3. Five inverted conditions rejected.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs and lib.rs extend the paired-only model to the internal vacant entry path.
Runtime logs: [offline.log](offline.log)

At ELF VA 0x368b219 a conflicting selection exits before entry creation.
Tree and ring hits at 0x368b249 and 0x368b264 bypass the count.
Misses reach 0x368b26a. The pointer at iterator+72 is frame+0x1a0,
the two staged signer lanes. In 0x43523d0 it becomes R13 via +0x98.
Each outer value supplies a selection at +0 and nested collection at
+40. Zero selects a comparison against +8. Word and 16+4 bytes equal
at 0x4352692 skip that pair alone. Other pairs contribute one on a
primary signer hit via 0x45521d0 or 0x35bd940. Per-group counts are
bounded by row count. Addition across groups saturates at 0x43527f7.
Unsigned JA above 0x897 at 0x368b347 prevents both entry calls.

0x3f185e0 initializes an absent selection and an empty nested ring.
0x3f16aa1..0x3f16ad1 writes two consecutive [0,8,0,0] qword headers.
The tree call passes both by address. The ring call stages both after
the key and returns the value at 96*index+32. This establishes an empty
secondary on creation. The primary update preserves it within this
projection. Only successful quorum inspects the secondary at +32 and
a row leads to UD2. No general invariant for imported states is inferred.

## Implementation and limits

The oracle flattens votes across three groups and excludes selected rows.
It distinguishes an unrelated signer, absent epoch, conflicts, unsupported
tag, both vacancy levels and occupied bypass. An initial unsorted probe
failed binary search and was corrected to honor sorted ring input.
The tracker uses logical outer maps and assumes stable history and empty
secondaries. It stops at the selection write, before clone and cleanup.
The direct tracker entry has wider reach than the guarded 0x44d7210
wrapper. No captured execution, compiled identity, masks, registration
or gate claimed. Next connect the wrapper's pair test to this state.
