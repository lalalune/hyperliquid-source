# RE-005 #3912 Proposal tail writer failures

Action-wire Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base af12ba9919c120110ecd42451c03d0837f191476. Static observations and Rust projection.

## Reproduce

Run `bash research/work-items/RE-005-node115-action-named-wire/proposal-tail/test.sh` from root.
tests.log records both source hashes, tool versions and locked offline Cargo tests
with the workspace prefix removed. No lockfile change or target execution.

## Evidence

target.log gives exclusive ELF VA FDE ranges and digests followed by calls
with 20 raw bytes each. The proposer at 0x24a5899 checks RAX against two
after the address string writer. Quorum at 0x2459bfd checks the stack
result against two. See ../proposal-quorum/field.asm and
../proposal-record/caller.asm. The branch at 0x241d61a skips category
and forwards the error via 0x241d657. The probe follows both callees and
the enclosing proposal. End and votes retain the prior c0 and 90 stubs.
The first trace omitted the directly intercepted call from the outer log.
Inner calls are recorded before interception and checked separately.

## Implementation and comparison

src/node115-governance-codec/src/{lib,proposal}.rs now lets the writer
fail after the inline quorum key. Previously failing the whole helper
lost those seven named bytes. ProposalField::try_append also passes
the formatted address to the string writer. Category has no such call.
Wire rows give mode, category, quorum, payload. Stop rows give one-based
inner call, writer VA, retained length and opaque result hex. Both
capacities (zero and 2000 spare bytes) agree. Rust checks 20 complete
wires and 100 failures per profile including an existing abc prefix,
error forwarding and skipped category. Three changes to the integer
success comparison, caller branch and quorum offset were detected.
The offset change needs the success case since a failed integer writes
no bytes.

## Results and limitations

No native error layout implementation, allocation failure, compiled
comparison, normalization, registration or gate request. Next combine
real date and vote paths with these writers under one fallible sink.
