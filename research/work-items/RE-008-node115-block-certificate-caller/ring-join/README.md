# RE-008 #3926 · Timeout ring producer and locally reclaimed join

Consensus, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 48ad76877afa790b39e7ae089ac1e45b0745b10f. Independent MIT Rust.

From the project root run
`bash research/work-items/RE-008-node115-block-certificate-caller/ring-join/check.sh`.
[Offline output](offline.log) includes tool versions, source and lock hashes,
eight complete FDE disassemblies with linked VAs, debug and release tests,
and mutation failures. Only local Rust and static analysis run.

## Caller evidence

After high QC success 0x5960750 passes TC+104 to [0x4da8e80,0x4da8f20).
Excluding the signed-min tree case, the nonempty path subtracts capacity
once when head >= capacity. Admission bounds head below twice capacity.
JA at 0x4da8eca strictly distinguishes crossing the endpoint from equality.
The result words are base+104*start, first count, base, excess count.
The caller copies them to closure+24. 0x564b550 selects inline for the
nonzero first pointer. 0x5aac312 places the second pair at stack+0 and
0x5aac316 the first at +56. The active worker path calls 0x59defb0.

The new mapping resolves a gap in the
[conditional merge proof](../../RE-008-tc-parallel-abort-115/PROOF.md).
0x59df13b loads +56/+64 for the direct bridge at 0x59df1c5.
When the queued function and job address match at 0x59df2af,
the saved +0 pair goes to 0x5447ff0 and its bridge at 0x544807c.
Both receive minimum one, migrated zero. The local return path
0x59df3e2..0x59df451 stores the direct result first, reclaimed at +72.
The inline failure store at 0x564c3a2 cancels subsequent work. The next
bridge observes this before loading count and writes success only.
0x5aac563 selects the error record or 0x5aac5af updates only the tag.

## Comparison

Previously replay_timeout_ring flattened both spans. The new
replay_timeout_ring_join in src/node115-certificate-caller/src/timeout_verify.rs
retains admission and invokes an ordinary uncancelled bridge per physical
span. Synthetic initialized slots in tests/ring_join.rs have distinct
signers and frozen address and row expectations. 17/17 cases per profile
cover five layouts, five successful joins, seven bridge failures and
five high QC bypasses. 33/33 crate tests per profile. All three source
mutations rejected. No native pointer access, stolen tasks, allocation,
unwind, compiled identity, masks, registry or gate claim. The callback
still supplies each bridge result. Next connect the nonmigrating recursive
split at 0x5b37e5e to timeout_lane.
