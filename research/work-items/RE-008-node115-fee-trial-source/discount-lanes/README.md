# RE-004 #3913 · Trial benefit and stored rate boundaries

Fees, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1248918d85655d77d832895544859dd72c909e66. Existing locked
src/node115-fee-trial implementation, new tests/discount.rs and
tests/discount.tsv. No production source or dependency change.

## Reproduce

Run from repository root on x86-64 using offline.log versions and
Capstone 5.0.7. The script builds the independent SSE2 calculation,
checks its output and runs Rust tests, including isolated mutations
under work/. All target access is static.

~~~sh
d=research/work-items/RE-008-node115-fee-trial-source/discount-lanes
bash "$d/replay.sh"
sha256sum -c "$d/MANIFEST.sha256"
~~~

## Evidence

Change types: non-ui

Runtime logs: static.log includes full ELF VA FDE bytes, 24 decoded
checks and their rejected single-byte corruptions. Call 2385647 via
RELATIVE 64e50b8 selects 3c18390..3c18a7e. The parent verify.py
rechecks 24 windows including both trial write paths. At 3c18716 JA
stops on an ordered greater threshold. At 3c18748 JBE continues through
equality and unordered rows. For volume zero, NaN, negative zero, NaN,
least positive subnormal, zero therefore selects the third row.

The load at 3c18769 resolves to binary64 one at 4592b0. A one-byte
shift fails. SUBSD then MULPD scales positive requests. MAXPD with
zero second discards unordered differences. SHUFPS 88 and MOVMSKPS
combine the four nonzero predicates. The zero mask reaches status
14b. MINPD favors adjusted on equality, including opposite zeros.
CMPUNORDPD and the following masks restore original bits for unordered
adjusted values. Caller stores at 3c189ef and 3c189fb precede 1a2.

Proof of change: the existing gate packet documents interpreted cases.
This adds a direct check of the owned action against independently
compiled SSE2 operations. TSV fields are original bits, integer text,
selected discount bits, isolated benefit bit and active bits. Each row
runs alone in each lane and again with a separate negative request
forcing acceptance to expose otherwise hidden minima. The test checks
both keys and preserves original and requested bits. At rate one,
discount 2^-54 rounds the factor to one. The next larger discount
produces 3fefffffffffffff and changes rejection to admission. The
least positive subnormal original against zero alone suffices. A NaN
discount with a positive request retains even a negative quiet NaN
payload in the original when another lane qualifies.

Test results: offline.log records MXCSR 1f80 for the C reference,
22 rows, 176 action cases (56 refused without writes, 120 accepted),
18 prior plus one new test passing in debug and release. Six Rust
mutations fail, with the first conflicting words or statuses retained.
No discrepancy required changing production semantics.

This compares values with default masked exceptions and gradual
underflow. No claim about live MXCSR, exception flags, signaling NaNs,
external admission of synthetic states, native execution or compiled
body identity. No masks, window registrations or gates requested.
Next compare the packed adjustment and benefit instructions generated
inside the optimized trial action with the two target lane pairs.
