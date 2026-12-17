# RE-005 #3912 signed proposal years

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision b534700aba4368d0d6e10747dd4f95cc3666e9f7.

## Reproduce

From root run `bash research/work-items/RE-005-node115-action-named-wire/proposal-years/test.sh`.
tests.log records offline commands' results with checkout path removed.
target.log records Capstone version, FDE limits (exclusive ELF VA),
body digests and synthetic static probe outputs. Cargo.lock unchanged.

## Evidence

See ../proposal-end/end.asm. SAR at 0x1628bd3 extracts signed bits
13..31. Unsigned JAE at 0x1628c03 routes negative and extended years
to 0x1628cc7. The pair passed in RCX contains the stack i32 address and
slot 0x64e02e0's value. RDX points to c320002069050000 at 0x459860.
The call via 0x64df6f0 at 0x1628cf6 rejoins the hyphen write on success.
descriptor.rs independently produces identical eight bytes including
the terminator and references the i32 Display symbol already registered
at 0x1688c00 (node115-std-1688c00). This supports modeling signed decimal
with explicit sign and minimum width five. The prior probe models the
other helpers including character writes. No captured execution.

## Implementation and comparison

Previously ProposalEnd rejected all these out-of-band years. The Rust
codec in src/node115-governance-codec/src/proposal.rs now accepts the
signed field. In each profile 78/78 added full parent wires and 78/78
injected third string failure prefixes matched. At one nanosecond the
absolute year change 99999 to 100000 yields bf to d920 via 0x25e8bf0
for both signs. Three altered immediates (shift, dash, T) changed output.

## Results and limitations

No new compiled window, masks or gate requested. Static fixtures exercise
formatting only. Calendar flag consistency, constructor limits, native
panic and allocation paths remain unresolved. Next trace nested vote
write errors through the proposal parent.
