# RE-012 #3921 Info API margin adjustment from incoming R9

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 14446d48a93ed3952ba47dfa780469a9e1fc1ef2. Previously scan_position required an adjustment. New independent src/info-api/src/position/margin.rs exported by position.rs computes it on valid collector rows and exposes selected index and borrow.

## Evidence

Change types: non-ui
Runtime logs: [static target and offline comparison](offline.log), [focused Rust tests](tests.log).
Test results: 22 focused tests passed. Both rustc opt levels 0 and 3 matched 9216/9216 synthetic cases. Counts per build were 4402 without borrow, 3814 with borrow, 616 zero divisors and 384 empty selections. Exclusive comparison changed 1392. All successful arithmetic results and diagnostic counts also agreed with the independent RE-007 margin-leaf-a Rust crate built for replay only.
Proof of change: 0x2f06401 spills R9 at +0x38 separately from the field at input +16. NEG and CMOVS at 0x2f065de preserve 2^63 as unsigned magnitude for MIN. RDI points to the selector output at stack +0x168. Slot 0x64e8ba8 reaches 0x38b54b0, which queries word two with lower tag 2 and upper tag 0. At 0x3cd81e8 the ring uses 0x4550ee0, whose unsigned CMP/SBB counts equality in either physical span. Tag 1 takes the final nonempty end. Tag 2 uses the end edge or climbs parents at 0x38b5570. See RE-007-node115-margin-tree-range for 0x35c14a0 and sibling position-tree-rows for in-order projection. This join assumes unique sorted live rows. Invalid order is a local rejection.

End minus eight is the unsigned scale byte and end minus sixteen the unsigned deduction in either representation. At 0x38b5592 the doubled scale divides the magnitude via DIV ESI or DIV RSI depending on its high half. A borrow calls slot 0x64e4ea8 then clears EAX on normal return. The positive divisor bounds any successful adjustment by 2^62. Empty selection and zero division stop locally. The Python oracle uses reverse selection, modular negation and unsigned subtraction wrap to check borrow, including high-bit deductions and 32-bit transitions. Next join the caller product and descriptor to scanning. Helper 0x3beb700 remains external.

## Reproduce

From repository root at this commit with work/ present, use Linux x86-64. Tool versions, exact VA bytes (file offset VA minus 4096 for text), FDEs, RELATIVE slots, source hashes, mutation checks and comparison digests are in offline.log. The replay imports the sibling position-scan-base target checks. Only independent Rust executes. No new dependency or lockfile change.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/position-margin-adjustment/replay.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
make verify catalogue-check
```

Static semantic comparison only. No masks, compiled identity, runtime, allocation or diagnostic equivalence, registry or full gate requested.
