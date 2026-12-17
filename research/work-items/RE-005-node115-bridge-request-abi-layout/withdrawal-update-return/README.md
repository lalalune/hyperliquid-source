# RE-005 #3917 bridge withdrawal update return

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 7cdd85f70c18782983e282ad42ab8c334636888d.

## Reproduce

Run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-update-return/run.sh`
from root. Only synthetic Rust and offline tests execute. The log records
tool versions, source and lock hashes, FDE hashes and raw ELF VA instructions.
Checkout prefix and trailing whitespace removed.

## Evidence

Change types: non-ui
Test results: 17 tests per debug/release profile, 1048 cases per opt level (0 and 3).
Proof of change: src/node115-bridge-request-abi/src/slots.rs now writes native results from RingUpdate, previously only logical outcomes. tests/slots.rs checks untouched spans.
Runtime logs: [offline.log](offline.log)

Both direct calls at 0x368b478 and 0x368b537 supply RSP+16 in RDI.
The callee saves it at frame+8. After ring insertion 0x3cde013 jumps
to 0x3cde27a where index >= length branches to the failure call.
Otherwise ECX clears and 0x3cde288 stores RCX through the saved pointer.
On replacement 0x3cde194 moves the displaced tail then four vector lanes
to result+8..80 before overwriting the slot from RDX and setting ECX=1.
Neither immediate caller continuation tests this result.

## Limits

The static byte-origin model checks each displaced byte and two fill
patterns. Both builds matched 84888 bytes including a local completion
flag. Altering either of two store offsets or the tag failed comparison.
A pending conversion leaves output alone by local convention. No native
layout claim for the Rust enum, no masks, compiled identity, registration,
panic or gate claim. Next follow conversion at 0x3884ae0.
