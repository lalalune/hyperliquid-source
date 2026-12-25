# RE-012 #3927 · Last restart worker reference

Node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0.

## Reproduce

From repository root run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-task-destruction/replay.sh`
with Python assertions enabled. [Offline log](offline.log) includes versions,
input hashes, FDEs, raw source and target hex, every relocation and both
builds. Only object emission, no link or native task execution. Also run
`cargo test --offline --locked --manifest-path src/node115-restart-delay/Cargo.toml --release`
for the enclosing crate (22 passed, comparison file excluded).

## Evidence

[Completion](../restart-completion/README.md) stopped at the final reference.
ELF VA 0x2b346c6 calls 0x2aaf700 before deallocation. The first shared
field at +32 releases before stage +56. A failure there still drops stage,
then runs trailer +96. Ordinary teardown inlines trailer, calling waker
method +24 on data +120 if +112 is populated, then releasing +128.
Both release paths use slot 0x64dfdc0. The interrupted one-word model
was insufficient even though the caller tests only the first word.
The resolved helper 0x5ce8580 reads a second word at 0x5ce8588 and
uses it for payload destruction and layout. The new comparison uses
two-word shared fields. No concrete payload or scheduler type inferred.

## Implementation and comparison

Independent src/node115-restart-delay/comparison/task.rs reuses child::Request.
Default optimized ThinLTO with checked overflow emits a 177-byte Stage,
outlining boxed cleanup. LLVM cold callsite threshold 80 reproduces
the inline cleanup. This is a measured build choice, original flags unknown.
Two builds agree for all code, relocations and LSDA sections. FDE offsets
are relative to .eh_frame at 0xca6ed8. Text file offsets equal VA minus
0x1000. PC-relative FDE augmentation resolves the exception tables directly.

| Drop | Half-open VA | Raw equal | Four-byte relocation fields | LSDA bytes incl padding |
| --- | --- | --- | --- | --- |
| Task | 0x2aaf700..0x2aaf7c2 | 156/194 | 10 | 52 |
| Stage | 0x2aae1b0..0x2aae280 | 192/208 | 4 | 16 |
| Trailer | 0x2ab8fe0..0x2ab904f | 95/111 | 4 | 28 |

All 443/513 raw equal bytes retained in the comparison report. Only the
18 object PLT32/GOTPCREL displacement fields are excluded for normalized
comparison. All destinations checked separately including relative GOT
bindings. Zero differences outside those fields, all 96 exception bytes
equal. Opcode and first relocation corruption rejected in each body.

## Limits

These three extents already belong to foundation in the catalogue.
No additional coverage, registration or gate requested. Dynamic waker,
error payload and handle targets, helper implementations, concurrency,
full CFI and linked ELF remain open. Next resolve the weak cleanup called
by 0x5ce860b on payload unwind.
