# RE-009 #3910 storage | Cleanup of failed recursive creation

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 87cf644a4908cbe80c892bd17f79bcda068cc456. ELF VAs throughout.

## Reproduce

At repository root with the locked registry packages cached, run

    q=research/work-items/RE-009-second-checkpoint-copy-115/home-error-cleanup
    bash "$q/replay.sh" >work/cleanup-replay.log
    diff "$q/results.log" work/cleanup-replay.log

The comparison-only Cargo package includes the preceding wrapper unchanged.
It uses the same tikv-jemallocator 0.6.0 as the earlier RE-009 storage
ABCI ThinLTO probe. The package and its sys dependency retain upstream
licenses. This dependency tests the size and flags passed in the four
deallocation calls. No change to node dependencies. No captured ELF or
compiled probe is executed. The build reuses dependency artifacts and
rebuilds the probe twice. Toolchain details are in results.log.

## Evidence

Change types: non-ui

Proof of change: The prior wrapper reached 0x150c590 twice but its
destructor measured 175 bytes versus 209. With the allocator and ThinLTO
the control measures 173 bytes. In an exploratory build the exceptional
path still called a separate Box destructor. Raising the LLVM cold
callsite threshold to 120 in the probe gives the same inlined cleanup
shape as #115. This is a reproducing configuration, with no claim about
the original compiler flags.

Runtime logs: results.log includes the control and the entire wrapper
comparison. Its preliminary unmatched-helper list is superseded only
for drop by the additional comparison below it. Both calls (0x1500bda,
0x1500bf0) reach the same 0x150c590..0x150c661 FDE in the #115 image,
and the same std::io::Error drop symbol in the source build. The non-custom
cases skip heap teardown. For the custom case the optional vtable
destructor precedes the nonzero-size check. Both paths compute flags
from alignment and size, then free the outer 24 bytes with zero flags.
The unwind path resumes through the PLT.

Four GOTPCREL fields at offsets 107,134,181,197 reference _rjem_sdallocx
in the build and slot 0x64df4a0 relocated to 0x635de30 in #115. PLT32
at 205 resolves to _Unwind_Resume in both. All masks cover four bytes
each. Every displacement is independently validated against its edge.

## Results and limitations

Test results: Two links agreed. The additional body matched 189/209
directly and all 189 unmasked bytes. All 209 single-byte perturbations
were rejected in addition to the earlier 134 controls. Candidate for
controller overlap review as shared Rust drop glue, with no additional
first-party storage credit. The allocator internals, custom dynamic
destructor, exception table and actual unwind behavior remain open.
No gate requested. Next compare the error display callback reached from
the same wrapper, including its error-kind strings.
