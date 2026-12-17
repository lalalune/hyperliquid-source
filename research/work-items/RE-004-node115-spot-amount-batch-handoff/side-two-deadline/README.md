# RE-004 #3908 — side-two deadline and saturated batch submission

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3f5cc311238d87ab2c95fbf09fc4918adc2e02ea. MIT changes in
src/node115-spot-scalar-conversions/src/indexed.rs.

## Reproduce

Run bash research/work-items/RE-004-node115-spot-amount-batch-handoff/side-two-deadline/replay.sh
from root. See offline.log for input hashes, versions, FDEs and
instructions. Default linker, Capstone static analysis and independent
Rust only. No captured process execution.

## Evidence

Change types: non-ui
Proof of change: SideTwoStart required an external deadline and sequence
and returned a staged value. SideTwoBatch::submit now computes both and
commits the value through account-upsert after journal and queue writes.
Runtime logs: offline.log
Test results: 3072 submissions per build at opt 0 and 3, including 2793
successes, 167 pair stops and 112 other tags.

ELF VAs, text offsets subtract 4096. Within 0x2d36860..0x2d3764c
the old counter survives in RBP. INC and CMOVNE saturate before
the side comparison at 0x2d36b25. The load at 0x2d36b4b selects
binary64 1.0 at 0x4592b0. Slot 0x64e0f70 resolves to 0x15ed960.
Exponent 1023 enters 0x15edaef. The restored leading bit shifts
right 52, fractional bits vanish and the return is one second, zero
nanoseconds. The caller's wide nanosecond product fits signed 64 bits
and the reciprocal division restores (1,0) for 0x162a9a0 via 0x64e0f78.

For valid input, positive seconds subtract one billion from leap-second
fractions at 0x162aa0c. The helper advances seconds, writes time and
a whole-day displacement in seconds at +8. Both 0 and 86400 pass the
two caller guards. Via 0x64e0aa0, 0x16290d0 adds zero or one day.
Bit 3 shortens the ordinal limit from 366 to 365. Crossing the year
uses the cycle offsets at 0x46bcaa and flags at 0x46be3b. Rejection
above year 262142 returns zero and selects the maximum at 0x4679d0.
R15 otherwise points at rsp+48. The selected 12 bytes go to rsp+604,
old sequence to +584 and original clock to +592 before 0x2d37132.
See initial-queue and account-upsert for the receiving paths.

## Implementation and comparison

Seed 3908, 32 batches of 96 records. Use ELF tables for expected dates
and independent Gregorian arithmetic in Rust. Every cycle residue reached
on rollover. Reuse the side-two scalar oracle and reciprocal timestamp
projection. Compare counter, status, key text on success, each projected
712-byte entry, all queue rows after every step and all final account
rows and variants. Across 1195 leap-second submissions and other cases
there were 195 maximum fallbacks, 887 replacements and 17 final trees.
Wrapping diverges on 952 counter writes. Reusing the original clock
diverges on 2751 of 2793 queue writes, with 42 coincident maxima.
Regression runs include initial-queue, account-upsert and tree-demotion.

## Results and limitations

Applies to side two with valid packed clocks, stable metadata, successful
allocation and one resolved account. Other sides remain with the scalar
dispatcher. Stops expose prior writes without modeling unwinding or
continued native execution. Excludes outer account lookup, native string
ownership, padding and inactive fields as in initial-queue. No compiled
identity, masks, registration or gate. Next resolve account selection
and vacant-account initialization at 0x2dba200 and 0x2423d30.
