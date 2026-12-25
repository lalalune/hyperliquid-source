# RE-004 #3913 — compact group settlement

Fees, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 588713db303d1d647222bc41cb9954bd548119ba. Offline static analysis.

## Reproduce

From the root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0

```sh
d=research/work-items/RE-004-node115-fee-tier-selection-115/group-settlement
python3 -B "$d/replay.py" | diff - "$d/cases.txt"
CARGO_TARGET_DIR=work/fee/build cargo test --locked --offline --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Runtime logs: cases.txt (ELF VA bounds, raw slices, projected user rows
and mutations), offline.log (digest and test results).

Proof of change: owner-reduction stopped after the call at 0x4dbfd9c.
RE-004-i3913-daily-ledger-settlement supplied one vector and an initial
carry. The new replay interprets continuously from 0x54c7e71 to 0x54c85e8,
including reduction, the compact deque at 0x54c7f4b, record loop, releases
and final credit. The owner is skipped when loading +24/+32/+40 from each
48-byte group. The user probe receives record +128 at 0x54c80e0. Tag 3
ends only that group. R15 survives the outer loop and funds one final credit.

Fixture syntax is owner digit, tag digit, colon and record user digits,
with groups separated by slash. Then come three starting T balances,
initial collected, final collected, report count and rows in insertion
order (user, day, U, T, 15 fee words). Owner and record keys use the
existing settlement packet's user_key. The first vector credits 31
across two groups. Starting at 17 gives 48, starting at u64::MAX reports
once. The later tag-2 write to user 1 changes its state but leaves day 41.

## Implementation and comparison

src/node115-fees/src/selection/driver.rs joins DailyRecord to apply_batch
and credit_collected after reduce_small. Layout follows the parent packet
and RE-004-i3913-selection-trial-records. Inactive trial words and date
padding are zero in this logical projection and in the synthetic inputs.
The trial payloads are bit patterns for observing copies. No claim about
which tags and payloads the selector can emit together.

Test results: 185 tests passed. tests/group_settlement.rs checks 24 driver
cases (six group configurations by four balance sets), empty input and
side-effect-free refusal at 21. Replacing the immediate at 0x54c8286 or
0x54c8049 with zero changes state or settlement on the two-group control.

## Results and limitations

The replay uses the settlement packet's hash, insert, allocation, libc,
report and panic hooks and owner-reduction's byte-checked PAND semantics.
No native execution, allocator identity, stale bytes, compiled comparison,
masks, registration or gate claimed. Next resolve the 21+ sort dispatch
at 0x4dbfe50 and test duplicate retention across that boundary.
