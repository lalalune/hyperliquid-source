# RE-012 #3911 | Can cancelling one frame deadline unlink another?

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 2fd28318718303420de6dd3a8cf8fca342ea1533. Only this packet changes.

## Evidence

The sibling wheel-insert replay stopped at singleton insertion. Wheel-unlink
supplied synthetic neighbors. Here each trace carries a single interpreted
memory image through four installs and four cancellations without supplying
any links or bitmap bits. The interpreter and fixture setup come from
../wheel-insert/insert.py at the base revision. The independent standalone
Rust model uses two ordered lists and regenerates their links at each step.

[run.log](run.log) records tool versions, GNU objdump bytes and exact FDE
hashes for four ELF VA ranges. The installation call at 0x5cea8d0 targets
0x5cf6880. At 0x5cf6921..0x5cf6942 the old head becomes the next pointer,
the new entry becomes its predecessor, and only a null tail is initialized.
The cancellation path at 0x5ceafd0 calls 0x5ce29a0 at 0x5ceb06e for
these finite keys. The unlink writes at 0x5ce29e2 and 0x5ce2a32 distinguish
neighbor repair from toggling the now-empty slot's bit.

Rows give handle tag, tick, removal permutation and eight snapshots.
ABC share a tick and D flips its lowest slot index bit. Insert ABCD,
remove the permutation then D. Each snapshot contains first and last
for the two slots, predecessor and successor for A through D (dash for
null), then the decimal level mask. For tick 20005 and order BAC,
C and A become neighbors, mask 48 survives until C leaves, then 32
survives until D leaves. These observations support independent cancellation
of colliding frame deadlines under a stationary clock.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/shared-slot
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

Both optimized Rust builds produced identical rows. All 96 traces
(two driver tags, eight ticks including frame ticks 20005 and 40002,
six permutations) matched at all eight steps. The final control lines
show divergent traces for reversed tail branching, OR instead of XOR
and a displaced neighbor write. Changes exist only in interpreter memory.

Only transitions on the two selected slots, four links and level mask
are compared. Time starts at zero, hint 1 suppresses signals, locks are
uncontended and wakers null. No captured execution, compiled identity,
normalization, registration, full helper closure or gate claim. Next check
whether an actual pending RPC poll and its drop preserve a sibling timer.
