# RE-010 #3919 exchange funding completion with a parked owner

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b3dbf96bc987cba4bb83f5b9d987e9504cabdb8b. MIT offline projections.

## Reproduce

From repository root with versions in offline.log and the parent interpreter

    d=research/work-items/RE-010-node115-exchange-funding/right-wake
    bash "$d/run.sh" >work/wake.log
    diff -u "$d/offline.log" work/wake.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: right-handoff left the old-state-two branch open.
Use its exchange caller, reversed physical users and signed sizes
3,-3,1,-1. Attach a four-entry synthetic waiting table after the
recursive work at ELF VA 0x371da44. Worker+0x100 travels via job+0x68
to RSI. Only prior state two takes 0x371da7e after publishing three.
At 0x5bc0de0 the index must be below the length at registry+0x1e8.
For invalid indices stop at 0x5bc0f3a with index, length and descriptor
0x64bda98. Slot 0x64df620 resolves to 0x1680cbf. No panic execution.

For valid indices the stride is 128. Observe uncontended lock acquisition,
zero poison byte and zero global at 0x6500090. If byte five is set,
the routine clears it and increments the 32-bit sequence at offset eight
before the syscall import. Assert arguments 202, sequence address, 129,
1 in that order. The interpreter supplies zero or one without issuing
a syscall. Both outcomes decrement the 64-bit word at registry+0x1f0.
Unlock returns the old waiting byte. Other entries retain their sentinels.

## Implementation and comparison

Test results: model.rs independently projects the observed transitions
using only the five input columns. Both rustc builds match 50/50 rows.
All 48 valid ledger results equal the baseline through owner consumption.
Two invalid indices test equality and unsigned maximum. Wrong stride
and wake command fail operand checks. Shifting the sequence write or
counter decrement leaves the intended field unchanged in the raw trace.

Runtime logs: [offline.log](offline.log) preserves FDEs, relocations,
selected bytes and rows. Input columns are prior state, worker, waiting,
sequence and simulated syscall result. Output gives helper entries,
syscall count, optional sequence at call, return (2 for absent), final
waiting, sequence and packed count, or bounds operands. No normalization.
The inherited mutation diagnostic prints the ledger sum and first ID
even when only the wake fields diverge.

No scheduler execution, contention, unwinding, real TLS or memory-order
proof. The old state and waiting table are fixtures. No compiled identity,
registration or gate claimed. Next trace the owner's wait entry through
slot 0x64e6cb0 to establish when that state can be installed.
