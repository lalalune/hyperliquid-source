# RE-010 · Reduction flags inside MultiSig

This checks the Linux x86-64 node #115 at `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The baseline is `043140db1f03cf49f10d462436a5f385ad28abb3`. The
[earlier comparison](../RE-010-node115-dispatch-admission/records.json)
reported 61 bytes for the 91-byte batch predicate and 138 for the 133-byte
classifier. Those results remain intact.

## What the target does

The MultiSig wrapper calls the classifier via 0x64e7a78 at 0x2c127af.
The selector at 0x2c12954 precedes the freeze and class checks at 0x2c12998
and 0x2c129d9. The classifier at 0x36c30f0 maps raw tags 0 through 133 to
index 20. For the remaining valid tags, subtract 134 and follow one of the
92 signed offsets relative to 0x79afb0. Every destination agrees with the
earlier Rust table. Index 52 re-enters the switch on the pointer at +0x20.
Indices 3, 4, 18 and 35 return one. Modify and TwapOrder read distinct
single-byte flags at +0x56 and +0x55. Both vector predicates use the pointer
at +0x10 and count at +0x18 relative to the action.

| Index | Row size | Flag offset | Behavior at 10,001 rows |
| --- | ---: | ---: | --- |
| 2, BatchModify | 80 | 78 | Dispose of 0x158 and return one before reading a flag |
| 14, Order | 56 | 54 | Test flags up to the first zero or the end |

On shorter vectors both return one for an empty vector or all true flags.
The jump through 0x64e8e28 at 0x36c3144 passes the embedded vector header
to 0x41d5cb0. At 0x41d5cc9 the error branch calls 0x42320d0. The evaluator
enters that function and follows the length tag to its return at 0x423228f.
The predicate result does not authorize an oversized action. See the
[selector limit](../RE-010-node115-selector-limits/) for the separate rejection.

## Comparison and limits

`main.rs` uses the crate's rows and an independent Rust error layout probe.
Only the length variant is constructed. Other variants give the error storage
and drop glue representative size and ownership. Their types and values are
assumptions. The complete batch FDE and rustc function section have 88/91
raw equal bytes and 87/87 equal outside one PLT32 field at +26. The verifier
checks the drop symbol, operand and linked destination. No data, padding,
branch, stack offset or other byte is normalized. `rebuilt.hex` contains the
unlinked section. This is a first-party comparison of the probe. It gives
no identity credit for the classifier, the destructor, the production crate
binary or the ELF as a whole.

The offline evaluator reads the ELF as data. The 358 rows in `records.json`
record raw discriminant, additional nesting depth, count or scalar flag,
first false row (−1 means none), result, flag reads and length errors. They
include the full vote niche, direct and nested dispatch, empty and mixed
rows, and both sides of the size limit. All 23 batch instructions and 36
of 37 classifier instructions ran in the evaluator. Only the classifier
alignment NOP was skipped. Just 15 of 235 destructor instructions were
needed. These cases assume valid decoded tags, booleans and vector layouts.

## Reproduce from the repository root

Use rustc 1.95.0, the locked offline Cargo cache, Python 3.14 and Capstone 5.
The verifier uses 16 codegen units, ThinLTO, optimization level 3, overflow
checks and edition 2021. Only the independently compiled tests execute.

```sh
p=research/work-items/RE-010-node115-reduction-classifier
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_reduction_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test reduction
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Four offline checks and two crate tests passed. Negative controls
change the table order, call destination, relocation details, count, error
tag, return value, row offset, loop and body extent.

Proof of change: `records.json` binds the traces, exact FDEs, source hashes,
call, table and comparison to the pinned target. The new tests in
`src/action-dispatch/tests/reduction.rs` check the public typed classifier.

Runtime logs: `validation.txt` contains the offline results. The captured
program was never launched.
