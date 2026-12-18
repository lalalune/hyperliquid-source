# RE-010 · Child fill quote and fee splits

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Independent MIT Rust
in src/action-dispatch/src/{fees,fees/quote_tests,vault/netting,
vault/netting/settlement}.rs and tests/handler_admission/vault/netting.rs.
The question is what 0x4485d69 and a direct call to 0x3c15ba0 produce
for each non-special child, with and without a builder. This removes the fee
callback used in RE-010-node115-netting-settlement.
Only the two downstream event methods remain on that interface.

## Observations and interpretation

* 0x447bbb5 and 0x447bd6b retain the signed minimum for the stores
  at 0x447beb0 and 0x447bef8. Relative to +0x770 these are both
  side +0xb8. After the copy to +0x4f0, 0x4485b7e selects a null
  builder pointer. This excludes 0x3c15f1e and the builder stake call
  through 0x64e9638. 0x4485b6d sets the cross flag when the side index
  equals fill +0x274. The later child takes this lane on **either**
  side. The byte at +0x3d of the quote input is exchange mode +0xb9a.
* 0x4485bab treats the signed minimum at DEX +0x378 as no multiplier.
  For a named DEX, +0x408 unequal to the signed minimum plus one
  selects multiplier five and the reduced factor. Otherwise +0x3c0
  is an indexed map of 48-byte rows keyed by the asset at +0x28.
  A miss gives one and mode one. Mode three suppresses the multiplier.
  Mode zero applies the reduced factor. The Rust map projects these
  valid logical rows.
* 0x3c15bf1 selects zero rates for all-ff or all-fe, separate from
  the eight earlier settlement bypasses. Otherwise 0x4716f00 at
  tracker +0xb0 selects the user. Active records supply +8 or +0x10,
  defaults come from tracker +0x68 and +0x70. When +0x70 of the user
  is nonzero the old rates come from +0x50 or +0x58. These are the
  fields written by arm 55 in RE-010-node115-fee-trial-dispatch.
* At 0x3c15d0d and 0x3c161a8, let m be the selected multiplier or
  zero when absent. For nonnegative rates the two factors are m
  and max(m, 1). For a rebate use p = min(m / (1 + m), 0.5) and
  1 - p. Multiply each factor by the rate, then by 0.1 if reduced.
  Only if neither leg is negative does 0x3c17390 apply. Each leg is
  discounted **before** the sum. It requires user +0xc4 set and a
  saturating raw volume sum shifted right by eight at most 0x9502f8.
  The returned discount is at tracker +0x88.
* 0x3c15df1 sums the two adjusted legs. Multiply by the notional
  and truncate the finite, clamped signed result. Nonfinite products
  give zero. For an active trial, 0x3c15e9a subtracts the rate sum
  from the separately computed old sum before multiplying its positive
  part by notional. This extra amount appears both at +0x70 and in the
  +0x60 debit. +0x68 holds the magnitude of a negative base fee.
* Only a strictly positive base fee and a referrer at +0xc5 reach
  0x3c16362. 0x3c15810 uses the other raw-volume cutoff, shifted by
  eleven at most 0x2e90edc. 0x3c15a23 tests the **mode byte**. Nonzero
  uses tracker +0x90. Zero requires a positive referrer discount, then
  applies the user's +0x78 factor to the difference of discounts, with
  a zero floor. The +0x38 tier scan stops at the first greater threshold.
  This path consumes the same referral choice as arm 26 and the raw
  volume rows consulted at registration. A referrer with amount zero
  still has a present tag. 0x3c16409 divides the first rate by the sum,
  or uses zero for an exactly zero sum. It applies the fraction to the
  signed fee left after referral. The truncated share and saturating
  remainder become the two distribution words at +0x78 and +0x80.
* Direct input +0x20 is the optional builder pointer. Builder +0x18 holds
  unsigned fee units, converted to double, divided by 100,000 and multiplied
  by the actual signed-nonnegative notional at 0x3c15f4e. The finite,
  nonnegative truncated explicit charge increases debit and builder +0x40,
  independently of the base fee. The fixtures use an empty share list;
  nonempty share cloning is not inferred here.
* For a positive integer base fee, 0x3c160c5 calls 0x3c154d0 with the
  builder and user keys. Nonzero mode returns no builder stake reward.
  Mode zero selects the builder and user discount tiers without a volume
  cutoff, floors their difference at zero, and then multiplies by user
  +0x78. A positive truncated reward at 0x3c16293 suppresses ordinary
  referral, subtracts from the distributable base fee and adds to builder
  +0x40. It does not change debit. Zero reward falls through to referral.

## Evidence and checks

```sh
e=research/work-items/RE-010-node115-netting-fees
python3 -B "$e/verify.py"
python3 -B "$e/quotes.py"
python3 -B "$e/builder_quotes.py"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --lib --test handler_admission netting
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

Python 3.14.10, Capstone 5.0.7, Rust 1.95.0. The static verifier binds
27 complete FDEs, rejects 1,895 instruction mutations and checks the
central cell, 12 RELATIVE slots and 10 constant corruptions. No masks.
The Python fixture generator uses the existing risk_position_update115
instruction interpreter over original authenticated bytes. It follows
the no-builder branch with valid synthetic records. Only the keyed
lookup at 0x4716f00 and returning report at 0x4524e40 use hooks. Both
the referral-discount and referrer-reward calls are interpreted. The
generator checks the requested key and table on every lookup. It sees
388/593 instructions of 0x3c15ba0, 112/133 of 0x3c17390, and 207/231
of 0x3c15810 over 559,077 interpreted instructions. Thirteen isolated
operand or arithmetic mutations each change the projected output.
The captured program was never run.

The separate builder generator authenticates the exact FDE extents and raw
SHA-256 for 0x3c15ba0, 0x3c154d0, 0x3c17390, 0x3c15810 and the volume
iterator 0x4561f70. It checks both indirect call edges, four slots and the
100,000, infinity and signed-conversion constants. Its 768 direct-call
vectors include absent and present builders, zero and positive explicit
charges, zero, positive and negative base fees, zero and positive rewards,
both modes, absent and present referral, tier boundaries, zero and extreme
notionals, truncation and nonfinite products. It visits 508/593 quote,
182/205 builder-helper, 112/133 discount, 207/231 referral-helper and 31/34
volume-iterator instructions in 324,039 interpreted steps. Paired cases
prove that 593 units move from referral to builder while debit remains
2,375 and distribution remains [0, 1782]; explicit units add 1,000 to both
debit and builder payout. Ten instruction/constant mutations and one call
slot mutation each change a projected output. The fixture SHA-256 is
02db2e091e893a5fb581dc99284db504ed1546d5c4d60b1b1cebdec72b34de02.
Python 3.12.3 and Rust 1.95.0 produced the builder evidence.

The Rust checks agree on all 1,536 recorded debit, rebate, trial,
referral presence, address, amount and distribution tuples. Synthetic
magnitudes include out-of-policy values to check saturation and
nonfinite handling. A regression first applied a high cross rate to both
users. When the special key sorts first the ordinary user takes that
lane, correctly stopping on its oversized fee. The corrected test places
the rate only on the special user. Other cases start a real arm 55
trial before a pair, exercise both side orders and the DEX-scale modes,
and check the resulting fee and account writes. Sixteen focused tests,
strict Clippy and 209 dispatch tests per profile passed. Other offline
suites passed 12 vault, nine quantity source, 11 clearinghouse, 11
quantity notification, six fee trial, eight shared, 66 wire, 88 exchange
and ten local reconstructed-node integration tests. Local paths in
Cargo logs are abbreviated. The new focused replay separately passes both
quote tests, including all 768 builder tuples and builder amounts.

Nonempty builder-share cloning and caller storage, physical storage, the record's inactive bytes,
report payloads, caller-side event emission and crediting in other
exchange phases remain outside this packet. The caller supplies the
DEX view and coherent fee settings. No additional matched bytes or
milestone claimed.

