# RE-009 #3923 ABCI packed date displacement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 90bf4f13c131d38e2c7dcbde7b778b90d74c5caf.

## Evidence

Change types: non-ui
Test results: From the repository root run
`bash research/work-items/RE-017-node115-digest-reference-handoff/calendar-shift/check.sh`.
18 tests per Cargo mode, Clippy, 114300 prior decision comparisons and
880962 new date comparisons passed. Flipping either endpoint of the flag
table or leap counts 100 and 400 independently breaks the differential.
Runtime logs: offline.log records versions, static FDE disassembly with
bytes, ELF VAs, dynamic bindings, input and result hashes and test output.
Only independent Rust and offline scripts execute.
Proof of change: the previous timer required preconstructed date words.
Clock::shift_days in src/node115-digest-reference-handoff/timer.rs now
computes the native date or signals fallback for an out-of-range result.

## Interpretation

Both 0x5152289 and 0x5152414 call through slot 0x64e0aa0 to the complete
0x16290d0..0x16292fc FDE. The fast path extracts ordinal bits 4 through
12, uses bit 3 to select 365 or 366, and preserves all but the ordinal.
Across years the arithmetic shift by 13 gives a signed year. The cycle
is 400 years and 146097 days. The 401 bytes at 0x46bcaa include the
terminal cumulative leap count used when the division by 365 initially
suggests year 400. The corrected year indexes 400 flag bytes at 0x46be3b.
The wrapping comparison at 0x1629259 accepts -262143 through 262142.
Zero returns branch to the fallback in both callers.

The independent Rust uses Gregorian year starts and binary search.
The oracle uses the extracted tables, quotient correction and native
same-year shortcut. Six shifts per ordinal cover years -200 through 199
and both terminal years, including the last day of cycle zero.
Malformed dates are rejected by policy, outside the native comparison.
Only valid dates and normal returns are modeled. No compiled match,
registration or gate requested. Next connect time overflow and delay
conversion to this date result.
