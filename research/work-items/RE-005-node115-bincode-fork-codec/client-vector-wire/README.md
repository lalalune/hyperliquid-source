# RE-005 | ClientBlocks success vector through raw attachments

Serialization fork, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 5e071a829268ffb6f20a1f56989350f52f0ae250.

## Evidence

Change types: non-ui
Proof of change: The fork previously decoded blocks and attachments
separately. ClientWire::decode_payload_with_calendar in
src/bincode-fork/src/de.rs joins them under the target client count
and pending-row budget. It starts after the two success tags.
Test results: 43 tests per profile, including client_wire.rs. With
two clients the first short blob requires a total charge of 265
while the second row is pending. At 264 the budget fails first.
At 265 the raw blob is short and both bytes remain unread. Supplying
the third octet and a minimal second client costs 447. A count of
2^60 fails before storing a wrapped product.
Runtime logs: check.log, proof-replay.log and static.log.

## Observed call chain and accounting

Based on the RE-001 client-block-success grammar, static.sh rechecks
the ELF VA caller slice and six full FDE bodies. 0x5aac96c supplies
0x5ab7f10 to 0x5824f20. The count uses 0x5821250. 0x5824f5d
rejects high four bits before shifting by four, checks addition carry,
then stores before comparing the limit. 0x5825036 refunds 16 before
the indirect row call at 0x5825046. 0x5ab7f1b calls 0x4fbad90.
The block call at 0x4fbadad precedes the 0x4e04e90 callback passed
to 0x5824840 at 0x4fbaed0. This inner vector multiplies by 40 at
0x5824880. The raw payload reader charges length at 0x5824b96
before the remaining-length subtraction at 0x5824bd8.
These widths are logical charges. Local allocation remains capped
by the projected Rust row size for initial preallocation.

## Reproduce from repository root

    p=research/work-items/RE-005-node115-bincode-fork-codec
    bash "$p/client-vector-wire/static.sh"
    bash "$p/client-vector-wire/check.sh"
    bash "$p/commit-proof-wire/compare.sh"

Toolchain and locked build options are recorded in the scripts and
static.log. The independent client parser agrees on status, suffix,
charge and selected success fields across 1003800 cases. Every prefix
of zero through three rows, with and without proofs, uses initial
charge 13 and 420 limits. Counts and blob lengths use widened varints.
Reducing only the fork limit by one exposes a suffix mismatch.
The earlier proof replay still agrees on 841491 cases. Only Rust
reconstructions ran. Shared calendar and primitive dependencies limit
independence. No claim on all errors, allocation failure, native Arc
layout, cleanup or machine identity. No masks, registration or gate.
Next trace the outer result routing and error branch into this reader.
