# RE-010 #3914 — Single sentinel range versus range with qword tail

Linux x86-64 #115 l1-shared SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4bc6dabc5d65cdedc6cb415478909a543800842a implemented tag 116 only
in src/node115-slice20-equal/sentinel_pair.rs. Added single and tag84
there and shared the predicate with tag116.

## Evidence

Change types: non-ui

Proof of change: Run
`bash research/work-items/RE-001-node115-slice20-equal/sentinel-single/check.sh`
from repository root. [offline.log](offline.log) includes tool versions,
hashes, raw instructions, synthetic decisions and object comparison.
Uses sentinel-pair/oracle.py with sibling inline-fields dispatch,
byte-slices relocation and FDE checks. ELF code VA minus 4096 gives
file offset in 0x5378220..0x537aa59. For matching tags, entries
0x922200 (74), 0x9222bc (121) and nested 0x9222f4 (4) converge at
0x53790f2. The two SETE results combine for absence at 0x5379d53.
Two present records use length +24 and pointer +16 via 0x537913f.
0x922228 (84) selects 0x5379809. When both +8 markers equal 2^63
or present bytes compare equal via 0x5379a85, 0x537982b checks
both +32 and +40 qwords relative to R13 and RSP+8. Pass 0x53786c0,
fail 0x5379d60. No field names or protocol meaning inferred.

Test results: Both entries visited 24/24 decoded instructions each.
8424 synthetic cases per tag, 33696/33696 Rust comparisons agreed
(16848 distinct entry evaluations). Six markers including invalid
neighbors, lengths 0..8, isolated pointer-buffer, count and tail changes.
Eight one-bit operand or control changes detected. Locked debug and
release passed 16 each, fmt and Clippy passed. Replayed sibling
sentinel-pair/check.sh after reuse, 43776/43776 still passed.

Runtime logs: offline.log retains duplicate identical optimized builds.
calls.py checks both GOTPCREL relocations against target bcmp via
0x64df9f8. Raw calls 0/2 identical, both ff15 prefixes agree, both
displacements differ. No masks. Tag84 compiles to combined tail
differences instead of sequential branches. No linked placement,
ABI, libc body, whole tracker identity, runtime or gate claimed.
No registration requested. Next investigate the derived selector
and secondary table 0x922334 from tag 95 at 0x537933a.
