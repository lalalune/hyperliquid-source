# RE-010 #3914 — Inline record equality in the raw-signature tracker

Component l1-shared, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 798b48c8a2472b3b2fdb26b7f52db04590c772ab. The sibling tag56-pairs
packet bound the outer table to a pair of slices. This extends the
same caller to two dispatch levels and 66 other raw tags.

## Reproduce

From repository root run
`bash research/work-items/RE-001-node115-slice20-equal/inline-fields/check.sh`.
See offline.log for versions, Rust source digest and results. The script
uses the existing src/node115-slice20-equal/Cargo.lock. Only new Rust and
offline tests execute. The temporary differential harness builds under work/.
Use `python3 research/work-items/RE-001-node115-slice20-equal/inline-fields/replay.py --dump`
to reproduce target.txt.

## Evidence

Change types: non-ui

Proof of change: [target.txt](target.txt) records both tables and the
selected instructions in readelf FDE [0x5378220,0x537aa59). Original
ELF VAs equal file offsets for the tables and file offsets plus 4096
for code. Both tables use signed dwords relative to their own base.
At 0x5378767, equal raw tags below 20 select slot 77 of 0x922128,
leading to 0x537903d. There, subtraction of two maps 0 and 1 to
slot 1 by unsigned borrow and 2 through 19 to slots 0 through 17
of 0x9222ec. Raw 97 also selects outer slot 77. Its inner index lies
outside these 18 entries, so no interpretation of 97 is offered.

Test results: [offline.log](offline.log) lists each fixed destination,
payload offsets and tags. The harness derives both sides' byte sets
from Capstone memory operands along equal edges, relative to R13+8
and RSP+16. The scalar paths use equal comparisons. At 0x53793fa
the last four byte lanes must match along with the first sixteen
because MOVD zeroes the upper lanes and the AND mask must yield
0xffff. Slot targets 0x53786c0 skip the payload entirely. The oracle
assumes every loaded field participates based on these instructions.
It checks equal data plus one flipped bit in each of 21 bytes against
optimized Rust for 61 tags (10,309 comparisons). It also checks None
for every unmodeled tag through 134. No node execution or emulation.

Runtime logs: offline.log includes debug and release (8 tests each),
Clippy and six in-memory corruptions after authentication. First
development run stopped when the slot-77 mutation failed the dispatch
invariant. Replay now counts that exception as rejection in the
negative loop only. Other controls cover the inner table, SIMD offset
and mask, extension selector and second word.

## Conditional cases and limits

Five additional tags use hand-reviewed branch expectations in
src/node115-slice20-equal/inline_fields.rs. At 0x5378f68 tags 61/127
compare zero versus nonzero and only compare the word at payload +8
when both are nonzero. Tags 124/126 at 0x5378f1a require equal qwords,
then EAX equal to 3 selects a second qword at 0x5379731. Tag 130 at
0x5379704 accepts two zeros via AL, rejects a single zero, and compares
both words otherwise. These cases are separate from the fixed oracle.

The model assumes identical tags and initialized offline byte arrays.
It reports the local branch only, without modeling access order, invalid
memory, or the later search. No new compiled window, normalization,
helper/relocation closure, whole-caller or gate claim. Next check the
0x5379127 variable-length arm and its indirect comparison binding.
