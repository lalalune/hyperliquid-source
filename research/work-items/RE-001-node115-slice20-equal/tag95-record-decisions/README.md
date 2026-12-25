# RE-010 #3914 — Tag 95 record decisions through loop reentry

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 502325d92fbd1bccc42075218c634e19b4c2d443. MIT.

## Evidence

Change types: non-ui

Proof of change: tag95-successors stopped at the first key load
or memcmp call. Compare the downstream optimized Rust instructions
to the target through each mismatch return and continuation edge.
From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-record-decisions/check.sh`.
Runtime logs: offline.log records tool versions, duplicate object
builds, hashes, FDEs, call sites, imports, raw pairs and controls.
Static only. ELF text offsets are VA minus 4096. Branch operands
and the following half-open ranges use hex function offsets.

|Caller VA and target FDE|Target ranges|Rust ranges|
|---|---|---|
|4e07b61 to 4e55ff0..4e56693|4e2..521, 5b1..5c0|4b2..4ee, 561..570|
|4e02e2d to 4e5c5a0..4e5cc94|530..562, 60..81, 60b..61a|500..532, 60..81, 5b9..5c8|

## Implementation and comparison

Follow the native Entries probe from tag95-successors. In equality,
MOVD clears upper lanes so the second PCMPEQB gives twelve FF bytes
above its four comparisons. PAND joins predicates. Mask bits 0..3
require both i and i+16 equal, bits 4..15 require just i equal.
The decoded lane sets cover all twenty positions. EAX is zeroed
before testing the mask. Only 0xffff reaches the unsigned word
equality test at +513. Equal words loop at +50, both failures return
false. The mask lives in EDX vs ESI (ModRM XOR 20 and 04 hex).
The first aligned comparison failed at +51c where E9 rel32 and
EB rel8 both reach the corresponding epilogue.

Order calls through 64dfb50 (GLOB_DAT memcmp@GLIBC_2.2.5) vs
GOTPCREL memcmp at Rust +502. Length 20 comes from the prior packet.
Nonzero EAX is sign extended. SETG minus SETS yields 1 or -1.
Zero enters +60 where SETA followed by SBB AL,0 subtracts the
unsigned borrow from the greater flag. Both paths reload iterator
tags and test AL. Zero continues at +81. The nonzero-key path's
zero branch is structurally present but unreachable for a conforming
memcmp. Loop tag compares agree byte for byte outside the counts.

Test results: Two identical optimized builds. Among 22 equality
instructions, 69/73 bytes of equal-length pairs agree raw, with
the separate 5 vs 2 byte jump above. Order has 90/98 raw bytes
equal across 29 instructions. Require exact bytes except the two
specified register fields, individually validated branch encodings
and destinations, and the verified call displacement. Flipping bit
zero of every byte in turn on either side rejects all 349 variants
by decode length or comparison. No whole-symbol mask or registration.
Function extents remain 1699 vs 1619 and 1780 vs 1699. No gate.
Assumes corresponding record inputs, readable memory and standard
memcmp semantics. Import implementation and global layout remain
open. Next pair queue rollover and dispatch to these same decisions,
checking which scratch registers are live at reentry.
