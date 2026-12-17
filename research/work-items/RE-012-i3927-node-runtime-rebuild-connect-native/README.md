# RE-012 #3927: native connect-cancellation guards

Component: node-runtime. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base is recorded in target.json. Independently authored MIT Rust;
no crate, shared registry, prior packet or gate changes.

## New question and overlap

The prior connect-cancel packet recovered logical effects at 0x2caaf60 but
explicitly left native memory layout, Rust unwinding and compiled comparison
open. This packet supplies a complete native-layout candidate with actual Rust
drop guards and native unwinding. It does not claim the old branch observations
as new findings. The previously reported send-native target 0x2ca5820 is not
repeated. The focused registry contains no comparison overlapping this function;
target.json pins that selection, the applicable component-path attribution and
empty-seed status without pinning a changing whole catalogue.

## Evidence and contracts

All original addresses are linked ELF VAs. The complete FDE is
[0x2caaf60,0x2cab071), **273 bytes**, text file offsets VA minus 4096.
The caller at 0x2ca40cb tail-calls it after the parent adjustment +0x188 at
0x2ca40ba. target.hex preserves only this bounded body, target.json the actual
FDE, 48-byte LSDA and decoded call sites, helper FDE identities and parent
instruction bytes. Full-target replay authenticates the entire artifact before
checking these records. Packet-only replay verifies the frozen extraction and
runs the same compiler and interpretation checks without requiring the target.

The new native candidate uses aligned initialized storage and reads exact
observed field widths. Each cleanup scope owns a flag guard; stage 4 also owns
saved-error, release and descriptor guards in reverse declaration order. The
descriptor guard reads +0xa8 after deregistration returns or unwinds, preserving
its helper-side mutation. Stage 3's saved-error predicate reads only 16 bits;
stage 4 reads 64 bits. Only inert callbacks run: close_effect never calls close.
All target binaries remain static inputs.

Helper contracts remain explicit: error, deregister and release may unwind;
close must not unwind. Deregister may update the descriptor at its argument+24.
Other callbacks leave the modeled storage unchanged. Raw noncanonical tags and
upper bits exercise predicates, not claims that those bit patterns represent
valid original Rust values. The target's original types and allocation lifetime
are not recovered. The candidate is isolated evidence, not production integration.

## Comparison and controls

oracle.py adapts the existing MIT static instruction interpreter from the
connect-cancel packet. It interprets the pinned complete body and LSDA, supplies
opaque helper effects, and never executes target instructions. replay.py compiles
native.rs to a separate rlib and object, then links probe.rs against that rlib.
The probe checks callback argument offsets, traces, live descriptor mutation,
flag values, original panic payload and every untouched byte in 240 bytes of
fixture storage. Debug and optimized builds use native catch_unwind. Reached
double-unwind traces run in separate processes and must terminate with SIGABRT;
core dumps are disabled. Only independently authored executables run.

The matrix includes all 256 values independently in each discriminant field,
raw descriptor boundaries, 16-bit versus 64-bit saved-error values, replacement
and unchanged descriptors, normal return, single unwind and double unwind.
Native source mutations test tag width, stale descriptor reads and wrong flag
ownership. Target instruction/LSDA mutations remain controls on the reused
oracle, not additional reconstruction credit. Digest and truncation controls
reject corrupt bounded inputs.

The 104,704 modeled cases cover all 73 instructions and 22 conditional edges.
103,384 non-aborting cases agree per optimization level; the remaining 1,320
modeled abort cases collapse to 12 distinct effect traces, each tested with a
separate native process per profile. results.json retains trace hashes, compiler version and emitted
relocations. candidate.hex and candidate.txt preserve the complete optimized
compiler section, including exceptional paths. There are **no normalization
masks, no truncation/padding, no target-byte transplantation and no identity
credit**. The complete candidate is 259 bytes versus 273 target bytes. The compiler
combines adjacent flag clears into a word store, uses different saved registers
and shares an unwind cleanup sequence. The 12 emitted relocation records map
error/deregister/release wrapper roles to 0x2c96c90/0x26ead80/0x2c9f690; close
uses target GOT 0x64dfe78, termination GOT 0x64df4c0, and unwind resume PLT
0x63f0a50. These are observed role bindings, not independently linked-placement
proof. No relocations are applied to an unequal-extent candidate. Local helper wrappers
are explicit boundaries, not implementations of target callees. Unwind ABI
compatibility is exercised on the authored fixture, not by linking the target.

## Replay

From repository root, using installed offline Python, Capstone, pyelftools and
rustc 1.95.0; compilation is serial and uses no Cargo dependencies:

```sh
python3 research/work-items/RE-012-i3927-node-runtime-rebuild-connect-native/replay.py
```

No arguments are required. `--record` is an explicit authoring mode; normal
replay compares generated records and compiler bytes to retained results.
Temporary builds stay under the current directory's ignored work/. Copying just
this packet to another absolute path is sufficient for the isolated replay.
MANIFEST.sha256 paths are packet-relative. verification.txt records exact final
checks, including two isolated paths, formatting, manifest and diff checks.

make doctor verify passed before changes (10,684 existing packet manifests;
39 imported files). Baseline/full-suite/catalogue work remains with the
coordinator. No inventory or literal interpretation changed; make reproduce is
not applicable. Doctor's exact rebuild readiness remains false.

## Limits and next question

This adds native-layout and unwinding evidence for one complete local function,
not full node-runtime identity. Helper implementations, original type validity,
real descriptor ownership, whole-ELF relocation placement and integration remain
open. Next resolve the compiler's register/flag-store differences and compare
callee semantics before composing this candidate with a real Connecting owner.
No gate changes or whole-component completion claim.
