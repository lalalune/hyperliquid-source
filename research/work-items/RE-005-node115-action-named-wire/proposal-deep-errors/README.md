# RE-005 #3912 proposal error propagation across two tree levels

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 014fac2690906de832ef5932bd5857577e181f1e.

## Reproduce

From root run `bash research/work-items/RE-005-node115-action-named-wire/proposal-deep-errors/test.sh`.
tests.log records tool versions and locked offline tests with checkout
prefix removed. Cargo.lock unchanged. Only synthetic static inputs.
target.log includes exclusive ELF VA FDE limits and body digests.

## Evidence

See ../proposal-tree/tree.asm for the iterator and ../proposal-votes/ring.asm
for both sequence paths. The synthetic root holds one key and two children
with five keys each. Twelve leaves supply sixty more votes. In-order index
35 visits the root, 5 and 65 visit internal nodes. At 0x22359ab the pair
call feeds a comparison at 0x22359b5. The mismatch branch at 0x22359b8
(0f85e7000000) reaches 0x2235aa5, which copies two payload words then
the tag. See ../proposal-record/caller.asm for e8c99d9300 at 0x241d5c2
and the branch at 0x241d5cb to 0x241d67b forwarding all three words.
The static probe follows these paths with the proposal-years time model
and pair helper models. It injects at 0x25e8bf0 or 0x25e9f10 entry and
checks that every failure retains exactly the successful prefix up to
that helper, with no later traced calls. Fault rows give mode, zero-based
vote index, voter (0) or weight (1), prefix byte count and result bytes.

## Implementation and comparison

Previously Vote::append could only succeed. In
src/node115-governance-codec/src/proposal.rs the new try_append_votes
lets Proposal::append stop within a pair and return the caller's error.
The Rust tests compare the two injected error words using a fixed outer
tag in the test harness. They check iterator consumption, field calls,
wire bytes and an existing buffer prefix. Each profile matched 2/2
complete proposals and 44/44 injected errors. Three changed operands
(key offset, value stride and pair marker) changed the result.

## Results and limitations

Tree construction and comparison order remain open. The Rust API takes
an ordered iterator. No native error ABI, actual I/O failures, allocation,
compiled comparisons, masks, registrations or gate claims. Next trace
the named votes and proposer key errors at 0x241d5a9 and 0x241d5e7.
