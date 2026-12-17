# RE-010 #3914 — Compare tree and split-range records

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At 79564ed037f15b42d469a421766f1414a18849f7 the nested header model
stopped at two nine-word arguments. The independent Rust implementation
in src/node115-slice20-equal/tag95_records.rs now consumes them.

## Evidence

Change types: non-ui

Proof of change: Run from root with Python 3, Capstone and Rust 1.95
using `bash research/work-items/RE-001-node115-slice20-equal/tag95-records/check.sh`.
Runtime logs: [offline.log](offline.log) includes tool versions, hashes,
both disassemblies, relocation records and mutation sites. Only the
Rust model ran. Target text uses ELF VA minus 4096 as file offset.
The direct call at 0x4e07b61 enters FDE [0x4e55ff0,0x4e56693).
Static operand replay stops at return or the first indirect error call.

Observed loads use words 0–4 and 8. Words 5–7 have no loads. Kind 2
ignores the loaded last word including empty left R11. It exhausts
two spans at stride 32, ignoring +20..23. Other kinds check word 8
first. Nonempty kind 1 descends via +320, ascends via +0 and uses the
child's +316 u16 as index against the parent's +318 u16 count. An
internal entry advances through edge index+1 then leftmost edges.
The final right probe at 0x4e5655c can stop before this advance.
Key and value are inferred names for the 20 bytes at node+96+20*i
and qword at node+8+8*i. At 0x4e564d2 the SIMD predicate covers
16+4 bytes, then 0x4e56503 checks the word. The left word was
already fetched before right traversal.

## Implementation and comparison

Test results: 2387/2387 Rust results agree including all four call
sites, 383/398 decoded target instructions visited, seven single-bit
changes detected. Cases cover mixed representation, independent
padding, every key and value byte, malformed counts and sparse
synthetic paths through depth 16. These exercise loop structure
without asserting every synthetic tree is constructible. Debug and
release each passed 23 tests, Clippy and formatting passed. Initial
trial missed the right advance error, now covered with a longer left
span. Fixed test cleanup working directory before final replay.

Two optimized probe objects agree. Full .text.compare at offset zero
is 1951 bytes versus 1699, one unmatched pair, no masks or proposed
registration. JSON and compiler hex are in the log. The probe adds
image bounds, traversal budget and error encoding, including a panic
relocation for invalid offline offsets. Requires valid nonzero image
offsets, bounded well-formed trees and ranges. The target's indirect
callee at slot 0x64df830, ABI, malformed pointer effects, data identity
and whole tracker remain open. No gate requested. Next join tag 95
dispatch and header construction through this decision.
