# RE-010 #3920 dex-registry metadata dispatch

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2cf2080ba744ff67215e650b34be837da79db7bc. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: Previously the independent Rust input started at the state
itself. src/node115-hip3-disabled-record/metadata.rs now projects the parent,
selects the state and emits the seven-byte MessagePack header in either mode.
This extends the prior native-prefix work and credits the sibling writer
analysis in dex-registry-main-hip3-state-codec-115.

ELF VAs in offline.log show the first qword compared against 2^63 at
0x2bc1e65. Equality takes Main with four fields. Hip3 uses setne on
+0x90 against 2^63+1, subtracts carry for +0x30 below one, then adds
one minus carry for +0x78 below one and adds four. The resulting three
to six fields agree with the skips after the state call. The success path
passes +0xd0 directly at 0x2bc2170 to the writer at 0x2bc06a0 via
0x2bc217f. The schema at +0x128 uses a pointer load.

## Reproduce and comparison

Test results: Run from root with Rust 1.95.0, Python 3.12 and Capstone 5.0.7
using `bash research/work-items/RE-007-node115-hip3-record-source/metadata-dispatch/replay.sh`.
Two locked offline release libraries agree. Six tests, Clippy and formatting
pass. The probe checks 72 projections against the checked flag arithmetic.
Tests include every single-bit deviation from Main, short input and a bad state.
Four decoded instruction substitutions fail the semantic checks.

Runtime logs: [Offline replay](offline.log) retains both full FDEs and
all 61 operand bindings. The independent existing batch-4 harness bodies
in RE-007-node115-dex-registry-identity-batch-4/bodies.bin give 964/1111
and 505/601 raw. Applying only its recorded PC-relative 32-bit relocations
at the recorded destinations reproduces both bodies. These are existing
comparisons with known placements. The new projection has no compiled
identity claim. No new window registration or gate requested.

## Limitations

Only the header and checked state projection are supported. No native
error or pointer validation, full helper equivalence, vtable or whole-ELF
claim. Repository verification stopped at an unrelated packet digest for
src/node115-agent-erase-state/nonce.rs. Next follow limits at 0x2bc20f7.
