# RE-009 #3923 ABCI small-tree publication

Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 440cb9536b91228458733ed21965895f05942c26.
Independent MIT Rust in src/node115-abci/src/apply_block_115.rs.
Cargo.lock and dependencies unchanged.

## Evidence

Change types: non-ui

ELF VA observations in target.log. The writer prefixes at 0x4dd45c0
and 0x4dce8b0 combine overflow of negating the first word (the tree tag)
with unsigned old length below 32. A null root forces zero length.
At 0x4dd4689 and 0x4dce979 the calls pass the consuming iterator,
including its remaining length at +0x40. The complete collector FDEs
[0x5b74f20,0x5b751c1) and [0x5b9b710,0x5b9b9b1) load this length,
scale by 8 then 5, and retain the original count as capacity.
The zero-size path uses pointer 8. Calls to 0x51e06d0 consume ordered
rows with stride 40. The writers publish capacity and pointer, a zero
head at 0x4dd471a and 0x4dcea0a, and length. Both then call 0x57f8bb0.
See sibling ring-write for caller edges, growth and insertion.

## Implementation and comparison

Proof of change: the former publish_history_row declined every tree
below 32. Pack before lookup even on replacement, discard obsolete
leaf counts and use the existing ring insertion path. With 31 old
rows a miss produces a ring of length 32. With 32 old rows the tree
path remains active. The adapter checks supplied shape before mutation.
These checks describe valid input assumptions, not native error handling.

## Reproduce

Run from repository root. Versions and offline test results in checks.log.

    p=research/work-items/RE-009-i3923-apply-block-emulation-115/tree-demotion
    bash "$p/replay.sh"
    cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Compare against a Rust BTreeMap consumed into VecDeque, using spare-slot
filling to recover the physical head. For each length 0 through 31
cover every key and gap plus u64::MAX, null and allocated empty roots,
single leaves, and valid two- and three-leaf shapes when applicable.
Include replacement at a separator at length 32 and five malformed
descriptors with unchanged-state checks.

Static only. No captured execution, compiler identity, registry
request or gate change. Allocator failure, physical node ownership and
integration into the surrounding application remain open. Next trace
which caller supplies each map descriptor and row.

The key load at 0x5b75060 or 0x5b9b850 indexes +0x168 by eight,
while the two 16-byte value loads index by 32. The stores put the
key at destination minus eight and the value at destination and +16.
This supports packing the original values without re-encoding.

For the before control, use the same differential.rs against a build
of the base revision. The first assertion fails on the empty null-root
case with outer None. The length-32 control was added after that run.
The after run also repeats the sibling ring-promotion/replay.sh.

Runtime logs and test results: checks.log records 19,094 agreed
demotions, five invalid inputs rejected unchanged, and 58,550
promotion cases with their follow-up writes. The 32-row control
also passed. No change to the separate tree-only API.

## Full collector comparison

Both 673-byte target bodies have 154 instructions. 631 bytes agree
raw. All 617 bytes outside the fourteen final four-byte call operands
agree. The comparator resolves each operand, requiring equal direct
destinations or equal RIP-relative slots, including unwind paths.
The six slot calls use four R_X86_64_RELATIVE records listed in
target.log. In-memory single-byte changes to the second collector at
+0x13, +0x36 (slot displacement) and +0x127 (direct displacement)
are rejected. This comparison is between target instances only.
No Rust machine-code credit or claim about callee internals.
