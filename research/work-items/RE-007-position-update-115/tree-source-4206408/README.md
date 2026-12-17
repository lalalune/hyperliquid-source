# RE-007 #3916 risk | Two-pass position merge with a tree source

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fd2cf91c12fc33fd9989238990aa05ec066bc0b6 had isolated promoted
source deletion. Storage::combine in src/node115-position-transition/src/physical.rs
now accepts a previous physical result on either side.

## Reproduce

From repo root run
`bash research/work-items/RE-007-position-update-115/tree-source-4206408/replay.sh`.
See offline.log for input hashes, toolchain, FDEs, selected disassembly
and exact comparison. No captured execution. ELF text offset = VA minus
4096. Regression excerpts below the comparison come from running the
same command with tree-source-4206408 replaced by each named directory.

## Evidence

The first pass removes a snapshot key at 0x42061db, merges a live
return at 0x448b9d0 and replaces via 0x3cd9410. At 0x42062c6 the caller
reads the remaining source, including its possibly changed representation.
0x42062df compares with the high-bit sentinel. Ring tag 2 selects the
linear branch. Tree tag 1 reaches 0x4206408 and calls 0x390eca0.
A null node or payload tag 2 terminates. 0x4206422 indexes the unsigned
key at node+0x2c8 and shifts slot by six for payload. The load at
0x4206443 preserves signed size across the write at 0x42064cc.
0x42064d1 skips zero. INC followed by CMOVE restores MAX on overflow.
The source active count at +32 is unused. Negative sizes count.

## Implementation and comparison

Change types: non-ui
Test results: 36 locked tests per profile. Two Rust builds each match
1021465 unmasked bytes over 66 cases with 2940 hits and 2977 residuals.
34 residual passes use trees, 20 rings and 12 have no survivors.
Proof of change: keyed saturation order and full zero-initialized rebased
destination images including active count agree. The probes cover empty
ring destinations, short tree demotion followed by promotion, 31/32
survivors, unsigned keys crossing bit 63, complete overlap and no overlap.
Mutations change signed activity, lookup key or first residual.
Runtime logs: [offline](offline.log).

compare.py extends the promoted-merge arithmetic and physical-merge
decoded loop. After logical dictionary deletion the oracle reconstructs
a fresh survivor tree using target insertion blocks, follows decoded
cursor transitions and supplies those node/slot pairs at the next call.
For ring survivors it uses equivalent logical order from head zero.
Entry registers at 0x42062ff are modeled. Assumes live sorted unique
rows, tags 0/1, returning reports and successful allocations. No physical
source rebalance or allocator comparison. The initial comparator lacked
SHL for the tree stride. Adding the decoded shift enabled both runs.
No compiled registration or gate. Next compare the actual clone shape
and allocation sequence behind 0x4205f92.
