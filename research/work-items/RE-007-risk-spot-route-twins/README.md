# RE-007 #3916 · Which 112 bytes do the two spot routing wrappers return?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison against artifacts/node/115/hl-node. Source baseline
2911f2cf6a. All addresses below are ELF VAs, ends exclusive.

| Complete FDE | Direct call sites | Ordinary operation | Reply offset | Node bytes | Rust bytes |
|---|---|---|---:|---:|---:|
| 0x22e7620..0x22e7ace | 0x2702fa3, 0x276ec22 | 0x2c3a5e0 | 0 | 1198 | 1123 |
| 0x22e7ad0..0x22e7f7e | 0x2c280ce, 0x2c6b675 | 0x2c3b470 | 16 | 1198 | 1235 |

Both comparisons are new **extent mismatches**. No aligned byte count,
truncation, padding or mask for either wrapper. Both remain open.
The two different callees and projections distinguish the two extents
even though their sizes and branch destinations relative to entry agree.

## Evidence

[compare.py](compare.py) decodes the callers from their FDE starts and
checks both complete 235-instruction targets. The ordinary call at +0x193
takes a result pointer at RSP+0x1b0 before the two pushes. The seven
aligned vector stores through RBX cover exactly [0,112). Tracing each
register back to its load shows source [0,112) for the first function
and [16,128) for the second. Their stack allocations are 0x298 and 0x2a8.
The second agrees with the [exchange routing analysis](../RE-010-node115-exchange-spot-routing/).
The [exchange inventory](../RE-010-i3919-exchange-owned-inventory/) also
identifies these wrappers as risk. The references at +0x169 and +0x396
resolve via 0x642d258 and 0x642d240 to
l1/src/spot_clearinghouse/cl_trait.rs at 637:28 and 626:41 respectively.
The bounds path references l1/src/spot_meta.rs at 590:25.

Both call 0x2bb33a0 before the signed check of the first extra word.
A negative value skips 0x2bb2ec0. That path and plan tag 3 clear AL.
For tag 2 the node takes AL from the word at plan +8. Ordinary dispatch
requires the unsigned market at order +40 below state +160. Equality
takes the bounds path. State +152 supplies a pointer to 32-byte rows,
with qword selected by the byte at order +48 XOR 1. The other plan
tags in the modeled domain (0 and 1) bypass that index operation.
The replacement path calls 0x2c31c70 and then 0x2c74c60. Only a
0x1a3 tag from the latter maps to tag 0xf1 and cause 12. The ordinary
projection has no such test.

[records.json](records.json) lists all eleven references per function,
the caller FDE starts and call sites, unwind records and path checks.
For each body the checker compares the calls along 14 acyclic paths.
Three ways to reach ordinary dispatch each have in-range and bounds
exits. The adjusted path splits on action 2, client tag 1 and final tag
0x1a3. This checks predicate forms and control flow. It does not
establish that every combination arises from a real provider.

The LSDA sends only shortfall, planning and bounds calls to the shared
cleanup within each body. The node landing pad at +0x49b passes the
saved extra pointer in R12 to 0x22fd980 before resuming unwinding.
The object pads at +0x450 and +0x4c0 reach the same compiled Extra
destructor. Its 67-byte FDE agrees with the node in 59 raw bytes and
all 59 outside two four-byte GOTPCREL operands at offsets 30 and 61.
Both resolve through 0x64df4a0 to 0x635de30. Parsed unwind records agree.
This helper is [already registered by foundation](../RE-001-node115-foundation-drop-layouts/).
No second registration or credit.

## Implementation and limitations

[route.rs](route.rs) models the argument types with independent Rust
and shares one generic implementation between two return layouts.
Names, inactive variant payloads and ownership types are inferences.
The three-variant extra representation gives a signed test on the first
word and cleanup of 72-byte and 32-byte vector rows in sequence.
The last 48 bytes are opaque. Only valid enum, Boolean and vector
representations are in scope. In particular the compiler masks the
tag-2 flag to one bit. The node copies a byte. Invalid flag values
are outside the claim. Five forwarding boundaries per wrapper stand
in for unresolved Rust operations. No linking or runtime tests.

The compiler passes the output directly to the first ordinary operation
and retains the seven loads at +16 in the second. Stack allocation,
order of moves, branch placement, CFA programs and LSDA offsets differ.
The object Locations refer to this probe. The original types, all
callee semantics, constants outside the observed accesses, actual
relocation placement, allocator implementation and whole-component
identity remain unresolved. No vtable edge was identified. Next trace
the writes to the leading 16 bytes of the 0x2c3b470 result at its other
callers. No gate changes.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7. From the repository root, use a fresh directory.
The allocator comes from the existing locked spot keyed refresh graph.
[build.sh](build.sh) uses a no-op linker and two object builds. The checker
requires both bodies, references and unwind records to repeat. The initial
export used --write and make catalogue after registration.

```sh
p=research/work-items/RE-007-risk-spot-route-twins
taskset -c 0-3 bash "$p/build.sh" work/spot-twins
python3 -B "$p/compare.py" work/spot-twins >work/spot-twins.log
cmp "$p/offline.log" work/spot-twins.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B -m pytest -q tests/test_byte_window_overlaps.py tests/test_byte_windows_io.py tests/test_risk_function_inventory_115.py
make verify catalogue-check
```

[offline.log](offline.log) contains full zero-based disassemblies, hashes
and rejected controls. These swap the expected reply projection, change
the signed or bounds branch, flip the side selector, change the remapped
tag or cause, remove the cleanup route and alter the destructor sign test.
All mutations occur in memory.
