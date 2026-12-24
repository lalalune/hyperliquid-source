# RE-004 #3913: the perpetual fill quote matches

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`Tracker::perp_quote` in `harness/fees/src/quote.rs` is equal to `0x3c15ba0..0x3c16675` (2,773 bytes) outside its 62
relocation fields, with an equal unwind program and equal call sites. This replaces the extent mismatch of
[RE-004-fees-perp-quote](../RE-004-fees-perp-quote/) (2,757 bytes), whose layouts and behaviour checks are reused.

## Observations

- The call-site table at 0x2f7ad0 puts the calls to 0x3c154d0, 0x4716f00 and 0x3c15810 under one cleanup pad and the
  last overflow report under a second one. A model whose callees cannot unwind loses a stack slot.
- All 62 fields bind to one destination each: 0x3c17390, 0x3c154d0 and 0x3c15810 through their GOT slots, 0x4716f00 by
  direct call, the allocator, `memcpy`, the unwrap failure and 0x4524e40. The 13 numeric constants are equal. `census.py`
  reads them by section entry size, because their labels have size zero.

## Source form

These choices were needed for equal bytes. They are likely close to the original, but the names are inferred.

1. The payment is a value of its own: nothing, a builder reward, or a referral credit. An ordinary inlined method makes
   it. A second step takes it out of the fee and returns the rest with the referral.
2. The amount is taken out through the checked `u64` to `i64` conversion, once for both kinds of payment.
3. The builder charge is a separate function, and the finite limit lives in a crate below.
4. The discount methods take addresses by value, except 0x3c17390.

## Commands

```
bash research/work-items/RE-004-node115-fees-perp-quote-exact/build.sh
bash research/work-items/RE-004-node115-fees-perp-quote-exact/test.sh
python3 -B research/work-items/RE-004-node115-fees-perp-quote-exact/census.py
python3 -m unittest tests.test_fees_perp_quote_exact_115
```

rustc 1.95.0, ThinLTO, 16 codegen units, overflow checks, vendored dependencies only, empty `CARGO_HOME`. The two builds
are identical. `offline.log` is the output of `census.py`, `tests.log` that of `test.sh`. The node is never run.

Controls: each of the 20,200 single-bit changes outside the fields and both one-byte shifts are rejected. A source that
gives a zero reward to the builder compiles to different bytes. Three source changes fail the behaviour checks, which
replay the 1,536 archived static fixtures of RE-010-node115-netting-fees with both ledger forms.

## Limits

- Callees are bound by address and get no credit here. 0x3c154d0 (97 bytes) and 0x3c15810 (extent) still differ in this
  build. The map lookup 0x4716f00 and the overflow reporter 0x4524e40 are other bodies.
- The three source locations differ. The node names `l1/src/qtys/mod.rs` and `l1/src/qtys/impl_ntl.rs`.
- Unused words in the layouts are projections. `spot_quote` (0x3c16680) is not part of this result.
