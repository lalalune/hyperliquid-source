# RE-012 #3921 Info API position caller through candidate price

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base b592066733cf6fa1183d044f34bea53d1ac48b68. Independent src/info-api/src/position/caller.rs exported by position.rs shares the descriptor.rs collector with scan_selected_tiers. The latter still admits arbitrary ScanInputs. New project_position_scan binds both signed inputs, mode, mark lookup, tier key and margin adjustment to the caller records.

## Evidence

Change types: non-ui
Runtime logs: [static disassembly and comparison](offline.log), [focused tests](tests.log).
Test results: 23 focused tests passed. Both rustc builds matched 9816/9816 synthetic observations, including 894 exact price bit patterns, 210 scans without price and 552 skipped calls. Using quantity for tier arithmetic changed 1008 results. Always supplying the mode-zero R8 changed 726. Omitting the adjustment changed 642. Sibling position-selected-tiers/replay.py also passed 1536/1536 at both levels.
Proof of change: FDE 0x2c7fd80..0x2c80666 returns tag 2 at 0x2c7fdbd on zero position +16. Otherwise R13 preserves the position and R9 the asset. Context selection supplies either a zero flag at stack +0x70 or one and an auxiliary word at +0x110. For nonzero mode EBP clears at 0x2c7fe75. Mode zero loads the result word at 0x2c8002b. The common store at 0x2c7fee7 and reload at 0x2c7ff2b supply R8 on enabled calls.

The group quotient uses MUL high and SHR 11, then 0x2c7fed8 subtracts group times 10000. Context +0x150/+0x158 gives 96-byte mark rows, field +32. Signed IMUL at 0x2c7ff1a sets RBP. Entry +48 only reaches the first asset check when division is active. At 0x2c800df both DIV widths precede the mode test. The local balance denotes stack +0x30, normally absolute product divided by position dword +4. Mode 1 replaces it with the positive part of signed product plus word +8 after overflow checks. This name implies no public units.

The zero flag clears stack +0x20 at 0x2c801cc. Otherwise 0x2c80132 copies RBP into R9 and slot 0x64e7f28 calls 0x2f063f0 with the original position. Its +16 field supplies signed quantity, +56 selects tiers. R9 supplies both the magnitude for 0x38b54b0 and the later signed subtraction. See sibling position-margin-adjustment for the inclusive key and borrow, position-selected-tiers for ring/tree storage and position-scan-assets for deferred exponent lookup. Return RAX/XMM0 feed output +16/+24 at 0x2c80402 and 0x2c8040d. Only active payload bits are compared.

The replay uses fixed wrapped ring and leaf fixtures, poisoned unused fields, missing descriptor, bad group/index, entry/sign and product boundaries, 32/64-bit division, zero divisor, high exponents and balance overflow. It reads constants from the pinned ELF and models unsigned magnitude, exact integer checks and binary64 operations independently in Python. Local stops indicate excluded exceptional paths. Assume stable valid unique keys, resolved context, normally returning diagnostics and successful later display steps when interpreting the output stores. Context selection, mode-zero auxiliary provider, tier lookup itself, 0x3beb700 result, trailing response construction and serialization remain outside scope. Next resolve the ready static tier selector for keys below 50.

## Reproduce

From repository root at this commit with work/ present, use Linux x86-64. Tool versions, exact VA bytes (file offset VA minus 4096 for text), FDEs, RELATIVE slots, source hashes, mutation checks and comparison digests are in offline.log. The replay imports the sibling position-scan-base target checks. Only independent Rust executes. No new dependency or lockfile change.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/position-caller-scan/replay.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
make verify catalogue-check
```

Static semantic comparison only. No masks, compiled identity, runtime, allocation or diagnostic equivalence, registry or full gate requested.
