# RE-005 #3912 governance voter pair

Action-wire, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base be004396338e6518501faf06d16a305770fa0578. Independent Rust and static
observations. The voter role is inferred from the parent votes field.

## Reproduce

From root run
`bash research/work-items/RE-005-node115-action-named-wire/proposal-vote-pair/test.sh`.
tests.log retains versions and locked offline debug/release results with
checkout prefix removed. Recreate pair.asm with
`objdump -d -Mintel --start-address=0x228dc90 --stop-address=0x228dedf artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//'`.
Only the RE-015 static evaluator reads target instructions.

## Evidence

target.log lists ELF VA FDE bounds (exclusive ends), hashes and the hex GOT
resolution. At 0x2235a15 the collection takes the second pointer at +24
and calls this pair writer at 0x22359ab on its direct output path.
With serializer +28 zero, 0x228dccc writes 92 regardless of +27.
0x228dd08 passes the first pointer to 0x22962a0, where 0x2296398 formats
20 bytes and 0x22963a4 sends a 42-byte string. Only success reaches
0x228ddc8 with the saved second pointer. The previously documented
RE-005-node115-vote-choice-weight-source record reads weight at +0 and
choice at +8. Success continues into 0x22999e0. Injected string and
integer helper errors preserve the written prefix and propagate all three
result words without a later value call. Reserve models exact requested
growth and memcpy copies synthetic bytes.

## Implementation and comparison

Previously the governance crate had no pair writer. Vote::append in
src/node115-governance-codec/src/proposal.rs shares address formatting
with Proposal and the unsigned writer in lib.rs with quorum. Existing
Cargo.lock unchanged. Both builds compare 80 vectors with two capacities
(160/160 per build). Static replay covers both capacities plus 160/160
fault injections at tight capacity, with representative errors logged.
Three altered immediates (pair marker and two key fragments) change output.

## Results and limitations

Valid stable modes 0 and 1 only. The Rust Vec models success. Helper
errors are static controls only. Buffered tuple mode, allocation failures,
unwind and native ABI are open. No compiled comparison, masks, registration
or gate request. Next trace wrapped votes from 0x2d57390 into 0x2235830.
