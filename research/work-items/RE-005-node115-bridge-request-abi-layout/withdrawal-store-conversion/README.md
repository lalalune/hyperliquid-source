# RE-005 #3917 bridge withdrawal storage transitions

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 5f0602f40b33d309246322c0f5dd6b06105ac3cb.

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-store-conversion/run.sh`.
Tools, lock and source hashes, ELF VA ranges, file offsets, FDE hashes
and selected raw instructions appear in the log with checkout prefix
and trailing whitespace removed. Only synthetic Rust and crate tests execute.

## Evidence

Change types: non-ui
Test results: 18 tests each in debug and release. Both opt levels matched 21140030 bytes across 3502 cases including 666 promotions and 176 demotions.
Proof of change: src/node115-bridge-request-abi/src/slots.rs now completes NeedsConversion in update_store. src/lib.rs exports WithdrawalStore. tests/slots.rs follows successive updates and rejects a bad tag before mutation.
Runtime logs: [offline.log](offline.log)

At 0x3cddd73 NEG overflow identifies the high-bit-only sentinel.
Unsigned length below 32 takes the tree iterator path before lookup.
0x3dbc220 calls dying_next and copies key lanes from index times 32,
then values from 0x168 plus index times 72 to linear 104-byte rows.
The caller installs a zero head. At 0x3cddef8 a ring miss with length
at least 64 takes the opposite path. 0x3884ae0 collects via 0x3dc59d0,
dispatches at length >=21 through GOT 0x64e59f0 to driftsort_main,
then calls bulk_push. The caller installs three result words following
the sentinel, searches again, and reaches insert_entry at 0x3cde25a
on a vacant edge. The pending row is separate from the bulk input.

## Comparison and limits

Four existing dependency windows are rechecked against complete target
FDEs. dying_next and insert_entry are raw equal. bulk_push and
driftsort_main are normalized only with three logged four-byte relocation
fields. All four changed prologues fail. No fresh dependency credit.
The independent bridge object has different extents (update_store
0x2aac versus 0x5a9, dying_next 0x3bd versus 0x3aa, driftsort_main
0xf7 versus 0xe8). No aligned comparison or registration proposed.

The static oracle uses decoded thresholds and assumes ordinary sorted
unique map semantics. It compares representation, return stores and
every logical row for synthetic full rings across split positions and
trees, including empty inputs and every query between neighboring keys.
Native tree shape, allocation, cleanup and invalid native snapshots are
outside this model. No signing, runtime or gate claim. Next isolate the
ring iterator collection at 0x3dc59d0 and compare its two copy spans.
