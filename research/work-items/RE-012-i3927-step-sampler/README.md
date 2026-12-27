# RE-012 #3927 · Step sampler at 0x5b2a130

The target is Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `1a3a1ed9bf7`. All inputs were read statically. Neither the
node nor the harness was executed.

The complete FDE spans [0x5b2a130, 0x5b2aa61). The five direct calls are
at 0x54864a0+0xa4 and 0x5a06600+{0x1ec, 0x529, 0x811, 0x124c}.
The observer receives a Location at 0x64bca88 naming
`node/src/group_and_seq_sampler.rs` line 169 column 10. Its path pointer
resolves to 0x431e32. This puts the function in node-runtime, as in the
[owner inventory](../RE-012-node115-node-runtime-binary-inventory/).
The [numeric sampler](../RE-012-i3927-node-runtime-dec25-wave2/)
at 0x5b298d0 has its own evidence. This packet covers the outstanding
step specialization only.

## What the minimum loop does

The poll of the clock updates the supplied instant. The observer records
the elapsed seconds with count one. The gate at state +0x20 decides
whether to group the observers by day. See the
[state](../RE-008-block-step-sampler-state-115/) and
[report](../RE-008-block-step-sampler-report-115/) studies for the gate
and the two collections of day keys.

The groups are consumed by value. In the loop at +0x6d0 each row occupies
16 bytes. The unsigned 64-bit count comes first and the step discriminant
is at +8. Six denotes the empty minimum. The first row supplies the initial
candidate. For each row a count comparison takes precedence over the
unsigned step comparison. The two conditional moves update the count and
key together. The main loop handles two rows at a time and +0x741 handles
an odd final row. An empty group skips the walk. The final minimum has
no observed consumer. The names of the six variants are unknown.

## Rebuild and controls

Run `python3 -B research/work-items/RE-012-i3927-step-sampler/verify.py`
from the repository root with rustc 1.95.0, llvm-dis and llc 23.1.5.
[offline.log](offline.log) records two builds with separate empty Cargo
homes and the focused tests. The existing MIT harness and locked local
dependencies are copied into an ignored temporary directory. Its module
weights, stand-in types, five codegen units and ThinLTO flags are build
choices. The generated source positions the observer call at the observed
line and column to test the compiler's Location, without inferring the
missing source lines.

The earlier harness compiled the right size with branches in place of
conditional moves. [minimum.rs.in](minimum.rs.in) uses an unpredictable
selection between the two unsigned comparisons. The ordinary build of
this version still differs at 250 fixed bytes, starting at +0x68d.
[plain.bin](plain.bin) and [records.json](records.json) retain that control.

One explicit scheduling choice is required. In the optimized Rust LLVM
IR, [verify.py](verify.py) moves the independent calculation of the next
pair pointer below the second row's two loads and field address calculation.
It renumbers the four SSA values consistently. This operation moves no
load relative to another load and changes no branch, constant, operation
or dependency. The same llc invocation compiles both versions. No target
bytes are used as compiler input. This reproduces the register assignment
and conditional moves. Why the original compiler chose that schedule is
unknown.

| Measure | Result |
| --- | --- |
| Unplaced [compiler body](body.bin) | 2,249 of 2,353 bytes equal |
| Outside 30 four-byte relocation fields | 2,233 of 2,233 equal |
| [Placed body](placed.bin) | 2,353 of 2,353 equal, zero masks |
| Unwind | CIE, CFA program, personality, LSDA and seven call-site rows equal |

The 23 [symbol bindings](bindings.json) use observed addresses. The
verifier checks the four floating-point constants, the complete Location
and path, GOT referents, direct function starts and the resume PLT import.
The tests reject a swapped Location and filename, shifted unwind site,
mutated opcodes, nonzero relocation fields and a truncated body.
The result is conditional on these placements and on the scheduling
choice. It does not establish independent linkage, the bodies of callees,
a runtime trace or component identity.
