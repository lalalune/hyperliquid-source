# RE-010 #3914 — Queue rollover and mixed iterator dispatch

Linux x86-64 l1-shared node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ab5ab1cd752a69267468105365b65860bedcd530. MIT.

## Evidence

Change types: non-ui

Proof of change: tag95-record-decisions checked loop destinations.
Here follow both entry prologues and the next iteration through tag
dispatch, both slices, tree handoffs and queue record preparation.
Run from root with
`bash research/work-items/RE-001-node115-slice20-equal/tag95-rollover/check.sh`.
Runtime logs: offline.log includes versions, optimized Rust probe inputs,
duplicate builds, target FDEs and callers, ELF VAs (file offset VA minus
4096), Rust symbol offsets, raw pairs, target live registers and totals.
Static only. Hex offsets below relative to each function.

## Implementation and comparison

At 4e55ff0+50 equality needs r10 r11 r12 r14 r15 r9 rbx rcx rdi
and rsp. Rust carries the right cursor in rdx. At 4e5c5a0+81 order
needs r12 r13 r14 r15 r8 rbp rbx rcx and rsp. Rust exchanges r12
and r15. Neither mask scratch nor memcmp result survives as input.
Solve register use before definition backwards to convergence over
normal CFGs. Treat panic entries as terminal, memcmp with SysV volatile
clobbers and three arguments, AL as the return, narrow registers as
their parent for these live sets. No stack alias analysis. Compare
stack accesses directly. Require injective matching of live sets and
continuity across paired edges. Applying the cursor rename before
the right load failed at entry because RDI still holds the left input.

Tag 2 compares current with end before checking the second pair.
Rollover promotes the second pair and sets its new end slot to the
old first end, equal to the new second start. Null candidates also
take exhaustion. Success advances 32 and addresses the value at +24.
Equality left uses RDX vs R13 for the end until +e6. On the right
RSI vs RDX carries the saved second end until the +3b6 store.
Nonqueue arms test count before requiring tag 1. Tree entries are
+93/+109 and +c6/+306. Include right dispatch from the left tree
paths +372 and +2b4. Queue paths reach +4e2 and +530 respectively.

Test results: 52/81 equality and 66/87 order instruction pairs identical
raw. Compare decoded operand widths, registers, memory and immediate
values and both branch destinations by CFG pairing. Require identical
padding on visited paths. No byte mask. Reject all 150 and 162 single
low-bit changes to one selected field per eligible instruction per
image (branch, displacement, immediate or ModRM). The two object
builds agree. Full extents remain 1699 vs 1619 and 1780 vs 1699.
No registration or gate. Assumes valid entries and stable memory.
Panic data, external implementations and global layout remain open.
Next compare exhaustion returns including the final right tree probe.
