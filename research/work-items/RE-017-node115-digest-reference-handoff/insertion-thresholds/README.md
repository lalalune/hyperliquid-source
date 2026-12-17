# RE-009 #3923 ABCI digest deadlines from packed insertion clocks

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 653510b78f120cfaf9b0e1801bc498b02add9d3b.

## Evidence

Change types: non-ui
Test results: From the repository root run
`bash research/work-items/RE-017-node115-digest-reference-handoff/insertion-thresholds/check.sh`.
20 tests passed per Cargo mode, Clippy passed, 35616 threshold pairs
matched. Reran the calendar and packed decision differentials.
Runtime logs: offline.log contains static VA bytes, FDEs, bindings,
tool versions, raw offline test results and output hashes. Local checkout
prefix and trailing spaces removed. No execution of captured code.
Proof of change: src/node115-digest-reference-handoff/timer.rs now
constructs both Thresholds from one Clock and a binary64 delay. Previously
callers supplied the thresholds themselves. tests/insertion.rs exercises
the existing pending-tree extraction across a year rollover, including
the queue filter, and checks both fallback and invalid input handling.

## Static derivation

Credit RE-017-node115-replay-delay-rounding and replay-timer-60s for the
fractional and fixed duration paths. Here both call chains are bound
through to the date and time helpers. ELF 0x5152173..0x5152268 and
0x515231b..0x51523f3 load the same twelve bytes at base + 96 + 12*index.
The delay comes from the captured pointer or 0x459718. Calls through
0x64e0f70 bind to 0x15ed960..0x15edb81. For finite nonnegative seconds
below 2^64 the integer fraction paths round to nearest even nanoseconds.
The caller uses both halves of the widened product and carry, saturates
to 2^63-1 and splits again into seconds and nanoseconds.

Slot 0x64e0f78 resolves to 0x162a9a0..0x162ab02. For an extended fraction
at least 1e9, a zero whole-second increment and sum strictly below 2e9
preserve the extended representation. Otherwise remove 1e9 before the
ordinary carry. The helper stores seconds, fraction and excess whole-day
seconds at offsets 0, 4 and 8. With this cap, excess is between zero
and 106752 * 86400 inclusive. Both unsigned offset checks pass throughout
that interval. Calendar-shift binds the subsequent division and date
calls and packed-timer covers the zero-result fallback and comparison.

Rust uses core Duration and a single elapsed-nanosecond sum. The offline
oracle instead rounds the exact rational, applies the two target reciprocal
multiplications and carry branches, and uses the authenticated calendar
tables. It distinguishes truncation, changing the cap by one ns, deleting
extended handling, accepting equality at 2e9 and changing 60 to 59.
An initial uncapped negative control left the valid spill domain and
tripped the oracle range assertion. The one-ns mutation keeps it in range.

## Limits

Outer None is a model rejection of invalid clocks or delays outside the
normal conversion domain. Native exceptional conversions remain open.
The two inner options independently signal calendar overflow. Secondary
construction is eager for valid inputs even though native evaluation
short circuits on a primary hit. No runtime scheduling, external ABCI
integration, compiled byte registration or full gate claimed. Next bind
the exceptional conversion branch through 0x64e1890.
