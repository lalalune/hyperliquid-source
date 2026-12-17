# RE-005 #3912 Proposal helper failures

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c324f30f44201e7b4f41944f8d356c2606cddfea. Static observation and Rust projection.

## Reproduce

From root run
`bash research/work-items/RE-005-node115-action-named-wire/proposal-helper-errors/test.sh`.
tests.log records versions, source digest and locked offline runs with checkout prefix removed.
Cargo.lock unchanged. No captured process ran.

## Evidence

target.log gives the exclusive ELF VA FDE interval and digest, then raw bytes.
See ../proposal-record/caller.asm for the entire caller. The two direct
string calls at 0x241d5a9 and 0x241d5e7 compare RAX with two and branch
on inequality to 0x241d669. The stack holds the adjusted tag, RAX and
RDX before forwarding at 0x241d67b. Earlier text errors use 0x241d636.
Inline title, description and end keys lack those result checks.
Stop rows give mode, title length, one-based call, callee VA, prefix
length within the preceding wire and the three returned words in hex.

## Implementation and comparison

Previously only end and votes could fail. Proposal::try_append in
src/node115-governance-codec/src/proposal.rs adds the five other
helper calls plus two named keys. Both Rust profiles checked 80/80
first errors including exact prefixes, call counts and callee. The
test supplies the observed triple as opaque callback error. The static
probe independently checked both capacities, using the prior nested
markers c0 and 90, category 3, maximum quorum and T strings across
both short length transitions. Changing comparison two to three still
rejected injected one. The retained controls change both comparisons
individually to one and perturb the tag adjustment. All three detected.

## Results and limitations

No native ABI, allocator, nested marker semantics, compiled identity,
normalization or registration claimed. No gate request. Next check the
combined inner integer and address failures with real time and votes.
