# RE-001 #3906 foundation — which error reaches the UTC failure formatter?

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at a2dd446fe87ca2187c1fefa6a05f60a9a4f74dcb.

## Evidence

Change types: non-ui

Proof of change: At this revision the registered example at 0x1629420
is http 0.2.12 InvalidUriParts. The target literal is the equally long
SystemTimeError. The error type can be distinguished by following the
UTC failure vtable and checking the literal and nested calls. Request a
replacement dependency comparison and label for this interval, no duplicate
credit. The separate nine-byte callback is a new dependency candidate.

Runtime logs: From repository root with work/ present run
`python3 -B research/work-items/RE-001-node115-foundation-utc-time/collector-clock-error/check.py`.
Compare stdout with offline.log and regenerated records.json and compiler.hex
with Git. Reuses sibling collector-clock build.sh, probe.rs and ET_REL
comparison. Only format.rs tests execute, using constant time values.
Compiler hex contains unplaced bodies concatenated in record order.
Offsets count decoded bytes. Target addresses are ELF VAs. Every rel32
is computed as destination plus signed addend minus field VA. No masks.

The sibling packet shows 0x162976c loading 0x6405540. Its RELATIVE
entry at +24 leads to 0x1629420. In the 16-unit build the corresponding
UTC object data relocation names std::time::SystemTimeError Debug.
The literal at 0x46c5e9 and four punctuation strings agree bytewise.
Both calls at 0x162948d and 0x16294fe bind the same Rust symbol.
At 0x1629a20 one dereference precedes a tail jump via 0x64e1598 to
0x16892a0, the registered Duration Debug implementation. The PadAdapter
storage at 0x64078f8 agrees before relocation. Three method slots and
compiler symbols are recorded, their implementations remain unchecked.

Test results: Two locked offline ThinLTO builds with 16 Cargo codegen
units agree. SystemTimeError Debug 0x1629420..0x1629545 has 265/293
raw and 293/293 placed. Borrowed Duration Debug 0x1629a20..0x1629a29
has 5/9 raw and 9/9 placed. Eleven opcode/operand corruptions rejected.
The Rust test checks both forms for three pre-epoch durations. This is a
host behavior check, with target attribution based on static comparisons.

The two-unit profile matching UTC instead emits 279 formatter bytes.
The 16-unit profile emits 264 UTC bytes versus 261. Neither build
reproduces the complete chain. No full gate requested. Next resolve the
PadAdapter write methods and test a single profile across both bodies.
