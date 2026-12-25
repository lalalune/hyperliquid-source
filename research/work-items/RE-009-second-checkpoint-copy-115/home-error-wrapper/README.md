# RE-009 #3910 storage | Directory creation failure and path display

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
against 67f85553f90c589aef2f3a83c5a842080721a66c. Static ELF VAs throughout.

## Reproduce

From repository root with the versions in results.log and the repository Python
ELF reader, run

    q=research/work-items/RE-009-second-checkpoint-copy-115/home-error-wrapper
    bash "$q/replay.sh" > work/home-replay.log
    diff "$q/results.log" work/home-replay.log

Two independent optimized rustc links with emitted relocations must agree.
No Cargo dependencies or execution of the probe or capture. The comparator
extends the adjacent restore-unwrapping reader for PLT32 and the unwind PLT.

## Evidence

Change types: non-ui

Proof of change: The [prior trace](../restore-fatal-sites/target.log)
stopped at the call after recursive creation failed. The nonzero branch
0x44682d8 reaches 0x446897c and calls 0x1500b90 at 0x4468984 with the
saved home pair by reference and the error in RSI. The independent Rust
probe reproduces the argument array, template at 0x431532 (19 exact bytes),
normal and unwinding cleanup, and the path display callback. The exported
drop pointer keeps the reference ABI observable to the optimizer. Without
it the trial build loaded the error value at both cleanup calls instead
of computing its address. Home models a string view with Formatter::pad.
Original type names and the boxed result representation remain inferences.

Runtime logs: results.log includes both full bodies, hashes, symbol sizes,
resolved edges and actual linker records. FDE endpoints are exclusive.
Controller candidates, subject to overlap review, are 0x1500b90..0x1500c03
(storage wrapper, 83/115 direct) and 0x15ebba0..0x15ebbb3 (shared display,
15/19 direct). Count that shared body only once. Each listed relocation
masks four bytes at the recorded decimal offset. All decoded destinations
are checked separately, including the common drop destination and the
two PLT labels for _Unwind_Resume.

Test results: Both builds agreed, 0/2 raw bodies and 2/2 normalized,
98/134 direct bytes. Each of 134 one-bit edits across the two target
bodies failed comparison including edits inside displacements.

## Limits

Three helpers remain unequal in extent (source/target bytes) including
drop 175/209, IO display 519/631 and the comparison-only formatter
233/58. No credit for these, callee internals, unwind metadata, runtime
behavior or whole storage identity. No gate requested. Next separate
the home error from copy preflight in the offline replay.
