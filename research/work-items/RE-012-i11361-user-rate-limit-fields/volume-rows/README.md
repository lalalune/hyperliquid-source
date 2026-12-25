# RE-012 #11361 · Volume map rows consumed by userRateLimit

Linux x86-64 node #115, info-api and fees, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `d9642c54f4420637b1f9709e4edc74fed2b06ff0`.
Static observation on constructed exchange memory.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/volume-rows
python3 -B "$p/rows.py" | diff -u "$p/rows.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: 49/49 register pairs and 44-byte budgets agree. Seven
in-memory changes fail at the intended pair or budget comparison.

Proof of change: [budget-row-readback](../budget-row-readback) injected
the fold result and each extra volume. Here the interpreter follows
0x2b919dd into 0x2a8b0a0. The first pass reads each +0x510-stride venue's
map at +96 through 0x4716be0. The subsequent spot lookup at 0x2a8b204
passes exchange+0x3f0 to 0x4716cc0. Both test length +16 and on singleton
compare all 20 bytes against keys at entry +128 and +88 respectively.
Each key byte was separately changed in each map. The second venue pass
reads +96 from the same matched entries. Its sum combines with saved RAX.
For example (79,43,3) with spot (19,73) yields (98,116), total 101 and
cap 10001. Two raw carries with scaled 117 and extra 10 yield total 127.

Runtime logs: [rows.log](rows.log) gives input tuples (spot first, then
venues, selector defined in rows.py), outputs, diagnostics, all five
ELF VA FDE bounds, visited bytes, disassembly and controls.

## Implementation and comparison

[rows.py](rows.py) compiles the unchanged src/node115-fees/src/volume_fold.rs
with a standard-library driver (-O, checked overflow). The pair comes from
fold_extended. The probe independently sums the extra field and checks
the budget with fixed usage 142/100 and timestamp (1,2,3). Six Rust fold
diagnostics plus four caller carries explain the ten target callbacks.
No masks. The prior [compiled fold comparison](../../RE-004-node115-volume-folds)
already covers this body. No new registration or gate requested.

## Results and limitations

Initialized zero defaults, returning diagnostic stub, no optional stamp,
empty or singleton maps only. The interpreter never launches the ELF.
No hash-table probe, persisted state, relocation closure or whole-node
equivalence claimed. Next carry these map reads through the ready projection
and JSON selector.
