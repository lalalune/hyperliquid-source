# RE-012 #3927: native peer-queue cancellation dispatcher

Component: node-runtime. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `c631c4a869529abfea2c8e8e3e4a02f509b33455` (assigned coordinator snapshot).
New MIT Rust and packet-local checks; no shared crate, registry or gate changes.

## New question and overlap

The preceding `RE-012-i3927-node-runtime-rebuild-cancel-dispatch` supplies an
abstract Result/effect projection for 0x2ca4090 and explicitly leaves native
ownership, real unwind handling and machine comparison open. This increment
closes that bounded native experiment, using an independently authored complete
Rust function and actual compiler exception tables. The earlier static dispatch
observations are premises, not claimed as new discoveries. The previously
submitted connect-native packet is excluded even though absent from this snapshot.

Inspected assigned HEAD, component/seed records, preceding cancellation,
writer, ownership and send-native packets and every byte-window shard. No
registered window begins at 0x2ca4090; matching references in the exact-copy
shard are callers, not this function. The component record assigns peer queue
to node-runtime; the seed record is explicitly empty. Focused records and exact
analysis-source digests are retained in inputs.json. Existing Rust source files
are not edited or depended upon, avoiding their prior manifest pins.

**Result: 40,592 compiler/target static trace agreements, including exceptional
stores; 40,367 real native cases at each of opt-level 0 and 3 plus seven native
double-unwind abort traces per level. Complete compiler body 507 bytes versus
493 target bytes: extent mismatch, zero identity credit, no masks or gates.**

## Original evidence and contract

ELF linked VAs, exclusive end: actual FDE `[0x2ca4090,0x2ca427d)`; text file
offset equals VA minus 0x1000. Full instruction/CFG and LSDA checks supplement
the FDE boundary. The outer peer-queue caller at 0x2c870bb calls this entry.
The four-entry relative jump table is at 0x60b9c0. raw.txt retains complete
bounded original and compiler disassemblies; results.json retains original bytes,
FDE/LSDA, table destinations, caller bytes and direct/GOT call bindings. Replay
authenticates the complete artifact before reading these inputs.

The raw storage contract preserves outer byte +0x17e, send +0x4d8, receive
+0x401/+0x200 and timeout +0x218/+0x210 predicates. Active send/body cleanup
re-reads capacity before releasing its buffer. Stream ownership +0x17c and body
ownership +0x201 clear at their observed normal/unwind points. Timeout atomically
decrements its reference and invokes the driver helper only for previous count
one, then cleans the timer. Reference zero wraps; high-bit capacities remain
opaque arithmetic controls, never fabricated Vecs or real allocator inputs.

Names/types are inferred from the existing queue caller/helper context. Raw
initialized storage and pointer offsets express the observed ABI without
inventing the original Rust enum. The active counter must point to aligned valid
AtomicU64 storage. Externals use C-unwind, except non-unwinding release. These
are explicit helper contracts; there is no socket, allocator or timer runtime.

## Compiler comparison and new proof

native.rs uses ordinary Rust Drop guards, real unwinding and AtomicU64. The
ordinary Stream::finish path clears ownership on its own stream failure. The
unwind Drop path clears only after stream returns, so a second failure terminates
before clearing. This distinction is observable in static compiler traces.

The first 536-byte candidate incorrectly put a Clear guard inside Stream::drop.
Normal/single-panic traces and process-abort tests alone did not detect its
post-second-panic store. rejected-clear.txt preserves that failure and first
receipt. Replay also compiles a deliberate double-clear regression and rejects
it against the target's double-unwind flag state, retaining a concrete witness.

Build: rustc 1.95.0, edition 2021, crate-type lib, emit obj, opt-level 3,
panic=unwind, relocation-model=pic; no Cargo or external source dependencies.
Two fresh source-copy builds produce identical symbol bytes, relocations and
exception-table bytes. Full compiler/tool identity is in results.json.

All actual text and jump-table relocations are recorded and applied only for
static interpretation: compiler text at target VA, compiler rodata at 0x7000000,
and analysis-only GOT slots from 0x7100000 bound to observed helper destinations.
Those synthetic slot addresses are interpreter placements, not target bytes,
node linkage or byte-matching evidence. The raw unrelocated body is also retained.
Direct target calls become compiler GOT calls; the resume PLT32 and compiler
panic-in-cleanup symbol bind to the observed original roles. All helper names
must occur in the real object relocations. No operand normalization is used.
CFI/personality identity, callee internals and integrated linkage remain open.

oracle.py is attributed MIT reuse of the preceding cancellation packet's small
instruction interpreter, strengthened here with strict initialized-memory reads,
all helper pointer checks and caller-saved-register clobbering. It interprets
both complete bodies and their actual LSDA tables, never executes captured or
relocated machine code. Stack prologue/epilogue register restoration is abstracted.
Coverage: target 110/110 instructions and 28 conditional edges; candidate 113/113
and 26 edges. Explicit helper contracts remain outside that denominator.

Controls: nine target instruction mutations, seven compiler LSDA landing removals,
six compiled source mutations and the compiled double-unwind store regression
must have distinguishing witnesses. Cases include all outer byte tags, inactive
arms, nested tag boundaries, driver variants, zero/one/two/max references,
zero/small/high-bit/max capacities, normal and single/double failures. The native
probe asserts exact helper pointer offsets and buffer release arguments. Native
abort tests disable core dumps and require SIGABRT. Only independently built
Rust executables run; external helpers are event-recording/panicking doubles.

## Replay and verification

From repository root, no required arguments:

```sh
python3 research/work-items/RE-012-i3927-node-runtime-rebuild-dispatch-native/replay.py
(cd research/work-items/RE-012-i3927-node-runtime-rebuild-dispatch-native && sha256sum -c MANIFEST.sha256)
rustfmt --edition 2021 --check research/work-items/RE-012-i3927-node-runtime-rebuild-dispatch-native/native.rs research/work-items/RE-012-i3927-node-runtime-rebuild-dispatch-native/probe.rs
git diff --check
```

Requires installed rustc 1.95, Python, Capstone and pyelftools, authenticated
artifact and the three exact analysis files listed in inputs.json. No historical
git objects, mutable registry hash or machine-specific Cargo path is required.
Replay writes only ignored work/ products; --record is explicit receipt creation.
It builds serially. verification.txt retains checks including two isolated copies
at distinct absolute paths containing only this packet and necessary inputs.
make doctor verify logs remain under work/re012-next. Full suite/catalogue are
assigned to the coordinator; no unsharded full suite was run. No inventory or
literal interpretation changes, so make reproduce is not applicable.

## Limitations and next question

This is a complete bounded native cleanup candidate, not an integrated queue or
whole-node recovery. Finite trace agreement is not a universal proof; original
type validity, helper behavior/mutations beyond the stated contracts, concurrent
interleavings, full ABI/CFI/personality and source/compiler provenance remain open.
No byte identity, aligned-byte coverage or full-scope milestone is claimed.
Next: resolve the remaining direct/GOT call forms and register/control-flow
layout without altering target semantics or transplanting instructions.
