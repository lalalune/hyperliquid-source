# RE-006 #3915 · Orderbook activation rejection

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f195aa7fc9bb24fea49ab9b171796b4711273b12.
Prior leaf evidence in RE-001-node115-lexicographic-window and
RE-001-mixed-tuple-threshold-115. Independent Rust in
src/node115-order-group-admission/src/conversion.rs.

## Evidence

Change types: non-ui

Proof of change: Previously validate_prices stopped at ELF VA 0x517bea6.
check_activation now resolves continuation versus a three-byte failure
in the destination. Row offsets 0 and 9 enter stack bytes 0x16 and 0x14
at 0x517b85b..0x517b875. In the 0x517b760 FDE the direct call at
0x517beb5 tests the state pointer saved at stack +0x48. Its full callee
0x55ff970..0x55ff9d4 compares signed then unsigned dwords at +96
and +0x4e04, then qwords +40 and +0x4d98. Both greater-or-equal
comparisons give AL=2. Otherwise the borrow and carry paths implement
a saturated +5000 on state +16, compared inclusively against +40
to give AL=0 or 1. At 0x517beba..0x517bed7 the OR after XOR bypasses
rejection only for variant 2 with selector zero, or AL=2 independently.
Failure writes 0x78 as a word then AL at +2 and jumps to 0x517b83c.
Activation is an inferred name. Units remain unknown.

Test results: From root run
`bash research/work-items/RE-010-node115-order-group-admission/activation-result/check.sh`.
18 tests per profile, Clippy, 11232 cases per profile with 1257984 bytes
equal including sentinel preservation. Six mutants detected. The static
oracle uses sign-bit bias and subtraction borrow, including the first
overflow and unreachable selector probes. Success uses unchanged
destination as a harness sentinel.

Runtime logs: [offline.log](offline.log) records tools, hashes, FDEs,
raw bytes (text offset VA minus 4096), comparisons and controls.
Only owned Rust executed. No normalized or compiled match, registration,
dependency change or gate. Assumes readable initialized state and prior
price success. Next connect 0x517bf0e and the two terminal images.
