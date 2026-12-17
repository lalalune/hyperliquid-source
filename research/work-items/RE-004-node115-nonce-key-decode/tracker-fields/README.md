# RE-010 #3914 · AgentTracker named dispatch

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base a9bdc85eb9720aa08f06843f587e5ce247677a39.
Run from repository root
`bash research/work-items/RE-004-node115-nonce-key-decode/tracker-fields/replay.sh`.
Offline only, running rebuilt Rust. The positional-parent replay checks the
scanner and positional call pairs. offline.log records versions, lock and
source hashes, readelf FDEs, selected bytes and results. ELF .text VAs
subtract 4096 for offsets, .rodata offsets equal VAs.

## Evidence

In 0x1ed1180..0x1ed3f0e the scanner return feeds length minus 13 into
0x5d0e1c. The surviving lengths are 13 (overlapping qwords), 18, 20
(two alternatives) and 30. check.py reconstructs the names from the
immediates and PCMPEQB operands including zero tails and overlap, and
checks their concatenation at 0x5d2e07. The initial analysis used a start
two bytes late and failed this check. The 30-byte branch compares offsets
0 and 14, tests rsp+48 for presence before colon handling and reaches
0x1ed1877. This pairs user_to_pending_agent_removals with slot 4 at
0x1ed2e87. Both reach 0x1e33cd0, calling 0x2b4e850 then 0x1dd1000.
No matching pending reader located in src. Unknown names go to 0x1d75560.

## Comparison and limits

Previously only the nonce name was recognized. Independent Rust
src/node115-nonce-key-decode/sequence/tracker.rs returns field identity
and post-colon offset given caller presence bits. 17 debug and release
tests passed. 13,610 static comparisons agree across escaped ASCII
substitutions, prefixes, presence masks and delimiters. Suppressing
duplicates differs 240 times and suppressing successful fifth dispatch
differs 47 times. The presence model assumes successful prior values.
No payload, whole object, allocation failure, native ABI, byte comparison,
normalization, registration or gate claimed. Next trace required fields
and close errors in the named parent.
