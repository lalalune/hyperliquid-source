# RE-012 #3927 · Restart worker completion and reference release

Node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 344e73530edce36725d274483fee7a562d73f369.

## Reproduce

Run `bash research/work-items/RE-015-node115-restart-threshold-source/restart-completion/replay.sh`
from the project root with assertions enabled. [Offline log](offline.log)
records tool versions, input and trace hashes, FDEs, ELF VA disassembly,
relocations, decoded LSDA and test output. Only reconstructed Rust runs.

## Evidence

Previously the [reader](../restart-readiness/README.md) needed synthetic
completion. After [publication](../restart-output/README.md), the table
0x6449b00 worker calls 0x2b34500 at 0x2b1d7a8. The 916-byte completion
FDE starts with an atomic XOR by 3. It checks the *old* running and
complete flags after the change. Without interest it replaces the stage
at +56 with tag 2, calling 0x2aae1b0 first. Otherwise bit 0x10 selects
the callback via [task+112]+16 on task+120, inferred wake_by_ref.
Only after return does a CAS clear registration. If interest disappeared
during wake, the old slot is dropped and cleared.

FDE 0x4db038 in .eh_frame points to LSDA 0x264f30. The callback
lands at 0x2b347f4 on unwind, skipping registration removal. Stage
drop lands at 0x2b347bf, installing tag 2 before cleanup. Slot drop
lands at 0x2b34794 and clears the slot. All converge on 0x2b347f7,
then payload disposal and the ordinary reference decrement. At
0x2b346b2 lock xadd subtracts 64. Old count shifted by six selects
underflow, last reference or return. Last invokes 0x2aaf700 before
the deallocation tail with size 256 and argument 7. That destructor's
unwind lands at 0x2b347a1 and still calls through 0x64df4a0.

## Implementation and limits

src/node115-restart-delay/src/completion.rs connects Stage::run to
readable and poll_join in tests. Release::Last hands teardown back to
the owner. Exclusive stage and slot, conservative SeqCst and Rust
catch_unwind model the observed transitions. No shared payload races,
scheduler, TLS, allocator, double panic or task destruction implemented.

19 tests passed per profile. Both traces agree with a static model
using decoded immediates across all 64 flag patterns, five reference
counts and four slot modes. Columns are initial header, mode (absent,
normal, withdraw interest, panic), release (retained, last, panic),
final header, header seen by callback or zero, slot present and stage
consumed. Invalid flags and underflow are corruption controls. Of 1280
rows, clearing registration early changes 60 and escaping on callback
panic changes 20. No masks, new compiled comparison or gate proposed.
Foundation already registers this window. Next resolve 0x2aaf700
task teardown and the remaining slot lifetime on the last reference.
