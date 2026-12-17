# RE-005 #3912 One proposal writer through date, wrapped votes and quorum

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 252973db06c4493c995c67be1e587ce6dc6f6865. Static observation and Rust projection.

## Reproduce

From root run `bash research/work-items/RE-005-node115-action-named-wire/proposal-value-stream/test.sh`.
tests.log records tool versions, source hashes and both locked offline builds
with checkout prefix removed. Cargo.lock unchanged. Only synthetic fixtures.
The probe uses the existing static evaluator with proposal-years formatting
stubs, proposal-votes multiplication and proposal-vote-pair fault injection.
No node execution.

## Evidence

target.log includes exclusive ELF VA FDE endpoints and SHA-256, then complete
wire rows (named flag, vote count, payload). Each stop row gives a one-based
call, argument (s hex bytes or u decimal), retained length and error triple.
The last nine call rows give VA, destination and 16 raw bytes. See also
../proposal-record/caller.asm, ../proposal-end/end.asm and ../proposal-votes/ring.asm.

0x241d410 reaches the formatted date string call at 0x227e668 before
the optional votes key at 0x241d5a9. For a 17-slot ring starting at 15,
0x22963a4 and 0x241cd2f alternate across the wrap. After the last weight
the named mode calls 0x241d5e7. Both modes reach proposer at 0x24a5899
and quorum at 0x2459bfd. Category adds bytes without another observed
string call. The fixture combines year -10000, a leap second plus one
nanosecond, 32 title bytes, counts 0/3/15/16 and quorum 4294967296.

## Implementation and comparison

Previously the caller supplied independent end and votes callbacks.
Proposal::try_append_values in src/node115-governance-codec/src/proposal.rs
threads one writer through all seven fields. Each profile compared eight
complete wires and 184/184 first failures, including exact helper arguments
and offsets, existing abc prefix, opaque error propagation, consumed vote
count and absence of subsequent calls. Changes at 0x2235a18, 0x241d60a
and 0x227e632 each changed the observed output. Earlier proposal-tail
checks also run against the current source in both profiles.

## Results and limitations

No allocation failure, native error ABI, compiled match, normalization,
registration or gate request. Static helper failures are synthetic.
Next check the corresponding proposal handoff in the governance action
writer, keeping the record and action layouts distinct.
