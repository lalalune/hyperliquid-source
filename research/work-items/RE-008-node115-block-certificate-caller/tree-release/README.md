# RE-008 #3926 last block storage order across both tree layouts

Consensus, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 33e0c563a22a32095fa6ead1737c30dee6dac5d1. Independent MIT projection.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/tree-release/check.sh`.
[Offline log](offline.log) records tool versions, inputs, complete target FDEs,
test results and raw bytes. The script checks the host compiler and prior
writer-depth Rust source before replacing its allocator declaration in work/.
Only the compiled synthetic harness and reconstruction run. No node execution.

## Evidence

Previously the block replay stopped at each tree. The adjacent block-release
packet rechecks callers and the deallocation slot 0x64df4a0. edges.py checks
that same slot on both paths. Timeout drop [0x524e570,0x524e8c1) descends
edge zero at +0x458. At 0x524e6a0 it saves the parent (+0x370) and edge
(+0x454), frees the exhausted node, then compares against parent length
(+0x456) before taking the following child. Final ascent at 0x524e80e
includes the root. Leaf/internal sizes are 1112/1208.

QC callers loop on [0x51dda90,0x51dde3a) until the output pointer is null.
At 0x51ddc90 parent is at zero, edge and length at +0x3fc/+0x3fe, children
at +0x400. The zero-remaining path at 0x51ddb39 drains the right spine.
Sizes are 1024/1120. Inference for complete valid trees with ordinary returns
is left-to-right postorder. Both dependency bodies already have coverage.
No new byte placement, masks, registration or full gate requested.

## Results and limits

src/node115-certificate-caller/src/tree_release.rs expands RetainedRow events
into ordered address and size pairs. The integration test combines parent,
timeout, proof and empty allocated QC root with truncation, parent, index,
cycle and repeated ownership controls. Invalid snapshots are host errors.

live.rs observes only process-local Rust BTreeMap allocations with the pinned
compiler. It reads initialized metadata before drop using the above offsets
and captures actual System deallocation arguments. For both caller profiles,
90 maps yielded 5,578 matching ordered frees each profile, with 90 changed
counts rejected. Ascending, descending and permuted insertions span 0 to
4096 elements, including a singleton emptied before drop. This tests order
and sizes independently of the projection. No jemalloc internals, partial
iterator consumption, native corruption semantics or destructor unwind
equivalence claimed. Next trace cleanup after an interrupted parent drop
through the optional QC and proof landing pads.
