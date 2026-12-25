# RE-004 #3913: when does the node accept a complete fee schedule?

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`0x36a1c20..0x36a31ff` (5,599 B) returns whether a `FeeSchedule` may be used. The rebuilt `is_valid` in
`harness/l1/src/fees/fees.rs` is equal outside its 76 relocation fields: 5,309 bytes before placement and all
5,599 after it. The unwind program and call sites are equal, no other function has this shape and both one-byte
shifts fail.

## What it checks

The schedule is laid out as columns. Each starts with a base value (the four plain rates, 0 for the cutoffs, 1.0
for the scale) and has one entry per VIP or market-maker tier after it.

First step, one combined condition. If it fails, the build mode at 0x64f01c0 is read and the result is false:

- every rate, scale, maker cutoff, destination share and the two schedule scalars is finite;
- no rate column rises from one tier to the next, and the maker rebate columns do not rise either;
- VIP cutoffs are strictly increasing, and so are the maker fraction cutoffs, from 0;
- scales never rise, from 1.0;
- staking tiers rise strictly in both supply share and discount, from 0. The last one is at most 5.0 and 0.5.

Then, each with a plain false:

- both schedule scalars and the last staking discount are within 0..=1, and destination shares sum to at most 1.0;
- `net_fee_solvency` (0x36a58d0) holds for the perp rates and again for the spot rates;
- cross rates are within 0..=0.001 and add rates within -0.001..=0.001. A positive rate is at least 0.0001.

The call to 0x36a58d0 also settles its four last inputs: +0x28 is the first schedule scalar, +0x30 is the discount
of the last staking tier, and +0x38 and +0x40 both get the second scalar. RE-004-node115-solvency-byte-match names
+0x28 and +0x30 the other way round. That is a name only, its body is not affected.

## Order of the test

#115 keeps the false result in two registers. That happens when every part of the first condition is a "holds" test
that is negated once, `!(a && b && ...)`. With one part written as `!any(..)`, all else equal, the function has
5,589 bytes. That is the control (`any_cutoff`).

## Commands

```
bash research/work-items/RE-004-fees-schedule-acceptance/build.sh
python3 -B research/work-items/RE-004-fees-schedule-acceptance/census.py
```

rustc 1.95.0, ThinLTO, 16 codegen units, overflow checks, jemalloc. The two builds are identical. `census.py` uses
the comparator of RE-004-fees-tracker-readers and `offline.log` is its output. Nothing here runs the node.

## Limits

- Every data field of the body is equal. The bounds-check location at 0x6468b98 is reached only through a callee. It is `l1/src/fees/fees.rs` 259:57 in #115 and another line of the same file here.
- Callees are bound by address and get no credit. 0x36a58d0 and, behind it, the
  build-mode initialiser 0x1568de0 are short stand-ins here. 0x3d3b6c0 and its callee 0x37c7260 have another
  length. All four have their own rows.
- Field and type names are inferences from the FeeTracker readers. Which scalar is the referral discount is one too.
