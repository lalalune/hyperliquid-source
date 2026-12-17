# RE-010 #3914 · AgentTracker object reader and required fields

Component l1-shared. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 67476d3df5303d2d00ac6fc703c65855af2dffbd.
Run from repository root
`bash research/work-items/RE-004-node115-nonce-key-decode/tracker-object/replay.sh`.
Only reconstructed Rust runs. The tracker-fields replay rechecks name
dispatch and nonce decoding. offline.log gives versions (Capstone 5.0.7),
source and lock hashes, readelf FDEs, selected parent instructions and
both object helpers. Addresses are ELF VAs (.text offset VA minus 4096,
.rodata offset VA).

## Evidence

The object branch at 0x1ed1227 checks mode and depth before advancing
and setting the first flag. At 0x1ed12db the helper 0x1db9350..0x1db94b3
leaves the opening quote or closing brace to its caller. It distinguishes
EOF before and after comma (3 and 5), missing comma (8), bad key (17)
and trailing comma (21). The first flag changes even for ignored keys.
Errors jump through 0x1ed1dd9. At end 0x1ed1d88 checks the main agent
slot before extra agents default via 0x1ed2251. The reverse map is
required at 0x1ed24cf. The two missing-name references yield 18 and
13 bytes at 0x5d2e07 and 0x5d2e2d. Nonces and pending removals take
default paths through 0x1ed2580 and 0x1ed2818. Guarded depth is restored
before 0x1d77b70..0x1d77c23 consumes the brace. The body error sentinel
at 0x1ed20b5 preserves the prior error if close fails.

## Comparison and limits

Previously only individual member headers and the positional parent were
connected. read_object in src/node115-nonce-key-decode/sequence/tracker.rs
now drives named dispatch and the actual nonce reader. 18 debug and
release tests pass, including nonempty ordered values and a suffix.
The release probe supplies single slot digits for sibling success and
5 for an ignored value. All two-byte endings initially and after an
ignored member, all mode/depth pairs with an empty nonce array and all
326 ordered subsets agree with the static projections (196,934 cases).
Tags 30, 40+k, 50 and 60 group header failures, missing slot k, depth
underflow and nonce failure. Swapping first and later changes 65,010
each, ignoring nested depth changes one and reversing required checks
changes 16. Normal allocation and exact callback consumption assumed.
No native error cursor, cleanup, sibling contents, two-build machine
comparison, masks, window registration or gate claimed. Next identify
the pending removal element shape at 0x1dd1000 and its nested readers.
