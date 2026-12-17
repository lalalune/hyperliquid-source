# RE-008 #3926 · Stolen inline timeout spans

Consensus, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bff8085d9b2df0db08c50da10fa5bacf2acf27ff. Independent MIT Rust.

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/stolen-inline/check.sh`.
[Offline log](offline.log) gives tool versions, lock and source hashes, complete
linked VA disassembly of three FDEs, independent signer/digest vectors from
[reclaimed-fold](../reclaimed-fold/), locked debug/release runs and mutations.

## Observations and inference

[0x59e4d50,0x59e52c4) copies the right group to stack+80 and queues that
address beside RIP-relative 0x59e4e60 - 0x380180. The resolved body
[0x5664ce0,0x566506c) consumes the saved pointers, subtracts half from
length, loads budget and minimum and passes the right pointer in r9.
0x5664d78 supplies one in edx for the call at 0x5664d80. Compare zero on
the reclaimed edge at 0x59e5132. The returned low byte reaches job+80.

[0x5b37b70,0x5b38114) tests cancellation and minimum before DL.
A migrated child bypasses the zero-budget leaf and sets its descendants'
budget to max(budget >> 1, pool[+520]) by unsigned CMOVBE. This connects
the [bridge relation](../../RE-008-tc-parallel-abort-115/PROOF.md) to
the queued function and actual variant-two recovery loop in
src/node115-certificate-caller/src/timeout_lane.rs. In a serialized
observation the first error cancels the unstarted sibling, so the join
has only one possible error record.

## Comparison

Previously seven contiguous rows with two workers always folded as
1,2,2,2. Stealing the last four gives 1,2,1,1,1,1 in left-first order.
tests/reclaimed_fold.rs checks both orders at seven failure positions
and success plus a second steal of the zero-budget pair at 4200.
17/17 new cases and 36/36 crate tests per profile. Removing refresh,
forcing exhausted folds or reversing stolen-first order fails replay.
The schedule, stable pool size, initialized scratch and curve are inputs.
No overlapping recoveries, native scheduler, panic path, compiled comparison,
mask, registration or gate claim. Next resolve the outer job at 0x59df0ad.
