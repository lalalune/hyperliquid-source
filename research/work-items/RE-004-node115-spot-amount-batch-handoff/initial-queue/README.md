# RE-004 #3908 — initial side-two quantities, entry and queue

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bc805d9bda3749798a9c7c445dcf4709c182616f. MIT Rust under
src/node115-spot-scalar-conversions/src/{indexed,lib}.rs.

## Reproduce

At root run bash research/work-items/RE-004-node115-spot-amount-batch-handoff/initial-queue/replay.sh
with the default linker. Versions, raw ranges, FDEs, input, lock and
output digests in offline.log. Only static ELF analysis and independently
compiled Rust at opt 0 and 3.

## Evidence

Change types: non-ui
Proof of change: batch_side_two previously returned scalars alone.
SideTwoStart::apply now stages the value, converts with indexed asset
selection, appends an InitialEntry and calls enqueue_side_two.
Runtime logs: offline.log
Test results: 8312 transitions per build, 4149 appends.

ELF VAs, text offset VA minus 4096. See entry-append for the counter
and side-two-scalars for the tag and 40 input bytes. The caller at
0x2d37132 supplies the previous sequence at +56, clock +64, resolved
deadline +76 and account +88. In 0x2d2e170..0x2d2e979 the clock
conversion handles nonpositive years by shifting whole 400-year
cycles. The milliseconds clamp to zero. At rsp+112 the payload is
40 input bytes, milliseconds, two zero quantities, count one,
deadline and account. 0x2d2e2d4 passes it to 0x2a81550. See
terminal-index for the key and scalar stop order.

The converter writes into rsp+344. The entry starts at rsp+336 with
tag 4. R13 supplies the high bit alone at +128. Sequence, clock
and account occupy +152, +160 and +172. 0x2d2e34d copies 712 bytes
before length increases. Reusing stack space, 0x2d2e35a..0x2d2e39d
assembles sequence, deadline and account and calls 0x24b96e0.
See quantity-schedule for heap ordering. After account resolution,
0x2d2e3c2..0x2d2e42f copies the 104 bytes to rsp+224.

## Implementation and comparison

Replayed the sibling static scalar oracle, then routed all its cases
through batch selection with randomized flag words and a singleton
second-side hit. Independent reciprocal and cycle arithmetic for
timestamps, sentinel gaps for excluded fields. Compare key, 104 bytes,
two heap rows and 712 projected bytes on success. The zero parent
stays first 2559 times and moves 1590 times. Check unchanged lengths
on 832 skips and 3331 conversion stops. Changing the signal, using
deadline for the journal clock or clearing count each breaks 4149
results. Terminal and indexed regressions replayed with shared writer.

## Results and limitations

No compiled identity, masks, registration or gate. Assumes successful
allocation, resolved deadline and prior sequence, stable metadata and
normal account resolution. Excludes native string ownership, inactive
fields and account insertion. Next trace insertion at 0x2d2e434,
including the transition at 32 rows and duplicate sequence handling.
