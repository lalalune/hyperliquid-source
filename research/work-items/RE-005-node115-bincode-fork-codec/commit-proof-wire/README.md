# RE-005 | Block and optional proof wire decoding

Serialization fork, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 3f8c823353835ecfc2821f800d4ee02e51ecc9d9.

## Evidence

Change types: non-ui
Proof of change: Previously the fork stopped at individual signatures and
headers. BlockWire in src/bincode-fork/src/de.rs now reads the block
and returns the independent CommitProofWire when present.
Test results: 41 tests passed in each profile including proof_wire.rs.
Runtime logs: static.log and check.log. Run from the repository root

    d=research/work-items/RE-005-node115-bincode-fork-codec/commit-proof-wire
    bash "$d/static.sh"
    bash "$d/check.sh"

The scripts record compiler, locked build, digest, GNU disassembly and
the exact synthetic fixtures. Only independent Rust ran.

## Observations and interpretation

Following the RE-001 client-block-success grammar, static.log rechecks
the caller at ELF VA 0x4fbadad and both complete FDE bodies.
0x4fb778c and 0x4fb77ff call signature and header readers.
0x4fb7928..0x4fb7995 checks overflow, stores the increment before
rejecting an exhausted budget, then reads one raw octet if available.
Zero skips the proof. One calls 0x4fbb010 at 0x4fb79b3.
Other tags reach 0x4fb7ace with the 64-byte name at 0x917411
and range descriptor at 0x451270. Proof calls at 0x4fbb03c,
0x4fbb0af and 0x4fbb1de read another signature, header and QC.
This gives a 72-byte minimal absent block charged 190 and a 181-byte
minimal present block charged 459. Tests cover every invalid option
octet and both sides of the terminal vote-count charge.

The independent client parser and fork agree on 841491 prefix/limit
cases including timeout with optional QC inside the proof. The replay
supplies the client count charge and consumes the empty attachment
count separately. It compares status, suffix, charge and selected
successful fields. Reducing only the fork budget by one leaves an
extra zero in the suffix. The calendar is shared. Native layout,
allocation, cleanup, full error payloads, compiler identity and the
client vector caller remain open. No masks, registration or gate.
