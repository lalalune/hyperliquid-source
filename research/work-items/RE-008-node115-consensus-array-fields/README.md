# RE-008 · What does the node write for arrays and pairs?

Component consensus, Linux x86-64 node #115. The only target is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local RE-008
work through the [tagged field comparison](../RE-008-node115-consensus-tagged-fields/README.md).

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) records the compiler, tests,
two cache environments, control results and repository checks. The four
[tests](cases.rs) link the same rlib from which the object code is read.
Only local test code ran. The node was read statically.

Proof of change: [records.json](records.json) records 16 original calls,
100 nested calls, the target and source digests, complete comparisons and
all 377 resolved operands. [bodies.bin](bodies.bin) stores the five
distinct sections for 14 new functions. The separately rechecked display
writer has its own raw source in the report. Run
`python3 -B research/work-items/RE-008-node115-consensus-array-fields/replay_arrays.py`
from the repository root with the locked dependencies cached.

Runtime logs: [validation.txt](validation.txt) includes the actual measured
results, failed trials, reproducible commands and scope of the reruns.

## Field and callee reconstruction

| Whole FDE starts | Observations | Incoming calls |
| --- | --- | ---: |
| 0x25b01e0, 0x5080690 | Compact array, first byte followed by 31 comma-separated bytes | 4 |
| 0x2598b40, 0x46572f0, 0x509e600 | Pretty array, byte loads at offsets 0 through 31 | 6 |
| 0x2609180, 0x4718590, 0x5113ca0 | Pretty element writers accepting an unsigned byte | 96 |
| 0x258e910, 0x25b2340, 0x4653600, 0x4657ab0 | Pretty sequence of pairs at stride 104 | 4 |
| 0x25fba40, 0x46ef580 | Unsigned 64-bit decimal conversion for the first member | 4 |
| 0x5076270 | Compact field passing two stack references to collect_str | 2 |

The pretty array has 32 separate calls. Each of its three copies uses one
element writer. The four pair writers read the sequence pointer at +8
and count at +16. Each entry passes a u64 to the decimal converter and
forwards +8 to 0x275e3b0 or 0x4213e50. Both remaining inner callees are
723 bytes. The second member's type and encoding are unresolved. The
96-byte space after the u64 includes any padding. The [Rust comparison](arrays.rs)
uses an array as a test payload. The decimal converter has the same whole
322-byte object section as the [earlier integer comparison](../RE-008-node115-consensus-referenced-helpers/README.md).

The display writer calls 0x4fcd860. Its registered 316-byte collect_str
body is verified separately against the Wave 18 source. The local display
adapter has a different 306-byte collect_str specialization. Its formatting
of a test integer cannot identify the original displayed type. The outer
405-byte writer at 0x5076270 has the same target hash, source hash and
comparison as [the existing publication record](../RE-012-node115-visor-state-publication/records.json).
That packet retains ownership. No duplicate interval was added.

## Reproduction details and limits

The comparison builds serde 1.0.229, serde_json 1.0.154 and itoa 1.0.11
offline from the [number field lock](../RE-008-node115-consensus-number-fields/Cargo.lock).
It remaps both crate directories to the observed source paths. The first
unremapped itoa comparison failed the Location check. The 24-byte record
stores both a pointer and the byte length of the path. No correction to
the compiled bytes was applied. The comparison crate uses rustc 1.95.0,
16 codegen units, opt-level 3, PIE, overflow checks and LLVM inlinehint
threshold 300. The additional callers in arrays.rs retain shared helper
specializations. These flags and extra callers are experimental inputs.

All comparisons use whole STT_FUNC sections and complete .eh_frame FDEs.
14,043 of 15,416 raw bytes agree, as do all 13,908 bytes outside four-byte
PC32, PLT32 and GOTPCREL operands. Each has addend -4. The [verifier](replay_arrays.py)
checks the instruction and the destination, applies the displacement at
the observed layout and compares all 15,416 bytes including those fields.
It rejects modified instructions, individual displacement changes and
wrong RELATIVE addends at all 19 distinct Location addresses. The three
200-byte tables at 0x5f1383, 0x7d9d8e and 0x91b2fc equal the digit pairs
00 through 99. The itoa path is at 0x43eb44 and the serde_json path at
0x449ad3. Each record includes the object pointer relocation and the
target line and column. Import and panic slots are checked against the
ELF relocation tables.

The 14 new dependency intervals total 15,011 bytes. Within the frozen
300-direct-helper sample, nine new field functions plus one rechecked
function bring coverage to 270 and 99,957 of 121,063 bytes. The five
nested callees are excluded from that numerator and denominator. Thirty
addresses remain in the report, including the four B-tree length
mismatches. The comparison gives no new first-party credit and makes
no whole-module, executable or live-network claim.
