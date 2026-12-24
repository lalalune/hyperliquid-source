# RE-004 #3913: the spot fill quote matches

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`Tracker::spot_quote` in `harness/fees/src/quote.rs` is equal to `0x3c16680..0x3c17390` (3,344 bytes) outside its 66
relocation fields, with an equal unwind program and equal call sites. This replaces the extent mismatch of
[RE-004-fees-spot-quote](../RE-004-fees-spot-quote/) (3,346 bytes), whose observations and fixtures are reused. The
payment step is that of the [perpetual quote](../RE-004-node115-fees-perp-quote-exact/).

## Observations

- The quote has no GOT slot. Its two callers, 0x3c00900 and 0x3c11de0, call it directly, and its epilogue does not
  return the result pointer in RAX. It is therefore private to the codegen unit of its callers.
- Both exits share the code that stores the debit, rebate, trial charge and split, from 0x3c17208 on.
- All 66 fields bind to one destination each. The 12 numeric constants are equal.

## Source form

These choices were needed for equal bytes. They are likely close to the original, but the names are inferred.

1. The leg pair is returned with the second leg first.
2. The rates that apply to a user are built field by field in a type of their own, not copied from the stored rates.
3. The rebate is computed with the debit, before the exits part. The builder charge is declared before the early return.
4. The trial charge is an `Option::map_or` over the earlier legs. A `match` loses 10 bytes.
5. The pricing byte is read before the rate is selected.

## Commands

```
bash research/work-items/RE-004-node115-fees-spot-quote-exact/build.sh
bash research/work-items/RE-004-node115-fees-spot-quote-exact/test.sh
python3 -B research/work-items/RE-004-node115-fees-spot-quote-exact/census.py
python3 -m unittest tests.test_fees_spot_quote_exact_115
```

rustc 1.95.0, ThinLTO, 16 codegen units, overflow checks, vendored dependencies only, empty `CARGO_HOME`. The two builds
are identical. `offline.log` is the output of `census.py`, `tests.log` that of `test.sh`. The node is never run.

Controls: each of the 24,640 single-bit changes outside the fields and both one-byte shifts are rejected. A source that
gives a zero reward to the builder compiles to different bytes. Four source changes fail the behaviour checks, which
replay the 1,536 archived static fixtures with both ledger forms.

## Limits

- Callees are bound by address and get no credit here. 0x3c154d0 (97 bytes) and 0x3c15810 (extent) still differ in this
  build. The map lookup 0x4716f00, the overflow reporter 0x4524e40 and 0x37c6220 are other bodies.
- The source locations differ. The node names `l1/src/qtys/mod.rs` and `l1/src/qtys/impl_ntl.rs`.
- `preview` and `settle` stand in for the two callers and are not reconstructions of them.
- Perpetual and spot quotes match from separate sources. One shared body for both was not found.
