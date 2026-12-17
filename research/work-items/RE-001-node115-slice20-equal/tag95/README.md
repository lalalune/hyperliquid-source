# RE-010 #3914 — Matching tag 95 and its secondary dispatch

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base aaa7b2db78d1ba01e9f0fcfe062772a7229f915f had no tag 95
predicate. Added src/node115-slice20-equal/tag95.rs and exported it.

## Evidence

Change types: non-ui

Proof of change: From the root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95/check.sh`.
[offline.log](offline.log) records tools, FDEs, hashes, decoded bytes,
two object builds and tests. Static analysis only. Reuses optional-tail
and inline-fields for pinned table extraction. Original code VA minus
4096 is file offset. Read-only table VA equals file offset.

The signed entry at 0x922254 selects 0x537933a. For each header
at record +8, unsigned values through 2^63 map to 2. Higher values
map to word minus (2^63 + 1). Distinct selectors fail at 0x5379d60.
Equal values above five pass at 0x53786c0. At 0x922334 slots 3 and 4
also pass. Slots 1 and 5 compare record byte +16. Slot 0 checks
+16..+36 using the shared SIMD reduction at 0x53793fa. Slot 2
passes both original headers to 0x4e079e0 and tests AL for nonzero.
This includes the alias 2^63 + 3. No validity claim for synthetic words.

Test results: A static Capstone operand evaluator visited 42/42
instructions in the selected blocks. 14700/14700 Rust decisions and
callback observations agreed across 14 squared header pairs, 25
payload variants and three AL values. Six one-bit table, operand
and edge changes detected. Locked debug and release passed 18 each,
fmt and Clippy passed. Initial evaluator mistakes in synthetic bases
and EAX lookup stopped replay before comparison and were fixed.

Runtime logs: offline.log. Optimized objects identical across builds.
Probe uses an unresolved GOTPCREL tail jump at +0x84 versus direct
call at 0x5379d4e. No masks, linked match, registration, full tracker
ABI, runtime or gate claimed. Next recover the nested header and
iterator construction in 0x4e079e0..0x4e07b6f.
