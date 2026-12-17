# RE-007 #3916 risk | Snapshot traversal through position writeback

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At base 9774199f0a24f3cf3f79b35f5f167dc3d4d30009 Storage::combine_source
queued hits during a drain of the original image and demoted short trees
before searching the source. The tree destination arm now visits a fresh
snapshot and commits each hit before advancing. A short destination
converts only at the first occupied or residual write.

## Reproduce

Run `bash research/work-items/RE-007-position-update-115/snapshot-pass-4205f92/replay.sh`
at repository root. For the uninstrumented regression substitute
tree-source-4206408 for snapshot-pass-4205f92. [Offline log](offline.log)
includes tool versions, hashes, FDEs and selected bytes. No captured execution.
The historical promoted-merge-4205f92 reversal mutation targets the removed
hit queue and requires its historical source. No imported records changed.

## Evidence

ELF text offset = VA minus 4096. The clone at 0x4205f92 feeds the
iterator initialized through 0x4206013. The next call at 0x420610d
returns a node and slot. compare.py feeds decoded clone and cursor
results into 0x4206112..0x42061db. The payload loads overlap at the
tail and restore all 64 bytes at stack +296. The key at stack +104
feeds removal. A missing row loops at 0x42061e8. Hits call 0x448b9d0,
then 0x3cd9410, then test old and new sizes from 0x4206228. The
0x3cd25ef length test applies at write time. A release can therefore
follow a write to a destination already converted into a ring.

## Implementation and comparison

Change types: non-ui
Test results: 37 locked tests per profile. Two rustc builds match 1290496
output bytes and 11562 ordered events in 78 cases. Trace includes 6664
snapshot rows, 892 releases, 3452 occupied writes, 534 count stores and
20 demotions. Residual passes insert 3925 rows.
Proof of change: instrument.sed adds stderr observations in temporary
copies of src/node115-position-transition/src/physical.rs. Compare
events and final stdout independently without byte masks. The oracle
extends tree-source-4206408 with direct snapshot reads, a residual-only
short tree, one shared key at length 31 and a 256-row destination.
Runtime logs: [offline](offline.log).

Assumes successful calls and valid sorted unique live rows with tags 0/1.
Uses synthetic rebased allocations and logical source deletion. Releases
are cursor events, not native frees. Saturation arithmetic and deletion
assumptions follow tree-source-4206408. No compiled window or gate
requested. Next trace borrowing and merging siblings during source
deletion at 0x3903700.

The initial mutation run failed to infer the type of a wrapping-add
receiver and the earlier source-removal mutation no longer affected
tree destinations. Passing a typed ring::Entry into the write closure
restored the shared removal expression. Only compiled mutants with
comparison failures count. The snapshot bypass control distinguishes
node offsets even when the sorted keys agree.
