# RE-010 #3919 exchange auxiliary duration admission

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 429d9d6e3d2e3607b6197bc35daf386fabe9b391. From root

    p=research/work-items/RE-010-node115-exchange-funding/elapsed-sampling
    bash "$p/run.sh" >work/elapsed.log
    cmp "$p/offline.log" work/elapsed.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/../paired-sampling/run.sh" >work/paired.log
    diff -U0 "$p/../paired-sampling/offline.log" work/paired.log

## Evidence

Change types: non-ui

Proof of change: sampling.rs previously stopped at stored endpoints.
Sampling::auxiliary_gate now converts the packed difference and selects
the strict ordered reporting edge for nonempty output. compare.rs links
the existing node115-packed-date-difference crate as a callback, leaving
consumer dependency graphs unchanged. No production wiring claimed.

At ELF VAs 0x54b7815 and 0x2be0a45 a nonempty header leads to the
endpoint stores. Calls 0x54b786e and 0x2be0a9e use RELATIVE 0x64e0fc0,
latest via stack +0x4b0 or +0x4c8, first via owner +0x4208. Interpret
the date FDE [0x162a290,0x162a42b) including its day table accesses,
stopping at 0x162a41e before panic. Negative fractional differences
are rebalanced toward zero, divided by 1e9 and added, then clamped
to +0. Integer and normalized nanos bounds preclude +infinity.
JBE at 0x54b78d0 and 0x2be0b00 skips on equality or unordered as well
as below owner +0x4200. This permits zero against a negative threshold.

Runtime logs: offline.log includes versions, input hashes, FDEs, raw
bytes and two-caller checked rows. Each row holds first and stamp triples,
threshold bits, stored triples, status (0 skip, 1 admit, 2 panic edge)
and elapsed bits (zero placeholder on fault). The static interpreter
handles signed wide multiplication and signed ESI conversion locally
after checking instruction bytes. No captured execution or masks.

Test results: 160/160 per caller match debug and release, 80 skips,
62 admissions and 18 faults. Four detected mutations cover both
branches, divisor address and day scale. Prior paired replay differs
only in sampling.rs digest. Base catalogue-check reported stale
README.md outside scope. No compiled placement or full gate requested.
Next trace admitted auxiliary entries through the iterator filter.
