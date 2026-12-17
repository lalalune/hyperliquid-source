# RE-010 · Spot ask adjustment before account preparation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

When does 0x22e7ad0 select a replacement ask? After
[shortfall cancellation](../RE-010-node115-exchange-spot-preprocess/)
a nonnegative extra word reaches 0x2bb2ec0. 0x547d910 and
0x547d430 implement the same decision in the timed paths.

## Observations

- 0x2bb2ed1..0x2bb2f24 checks +0x7bc enabled, +0x7bd clear, a
  sized non-reduce ask and limit tag two. Both base and quote
  must occur in the reserve map at +0x6c8. 0x2bb3070 then requires
  account class four with +0x7b8 clear. These flags exclude the
  class-four route that cancels on shortfall.
- 0x2bbbb40 calls 0x2bbc750 with its last argument zero. On a
  successful calculation, exposure +8 above +0x28 or above +0x20
  gives class zero or one. Both other classes proceed. The +0x18
  comparison distinguishes those two classes without affecting
  this decision.
- 0x2bb3140 passes operation three, the base token and settings
  (+0x6f0 byte, 0x51dac207a000, 0x300) to 0x2bba100. In
  0x2bb3191..0x2bb31de the available amount is total minus hold
  clamped to zero plus this calculation, saturating on carry.
  Continue only if the base conversion succeeds and available
  is strictly below floor(converted lots / 2). For 101 wei,
  49 continues and 50 stops.
- 0x2bb3202 calls 0x3693bd0. Tag two stops. Tag three propagates
  an internal failure byte like the earlier health and amount
  failures. On tags zero and one the last word must exceed the
  calculated amount alone. Price times lots must fit below signed
  maximum and the quote conversion at 0x3c49220 must yield at
  least 1,000,000,000. This uses the same price and fallback
  rule as [resting priority](../RE-010-node115-exchange-resting-priority/).
- 0x2bb32af tests the TIF against mask 0x15. For 0, 2 or 4,
  or if max(limit, floor) exceeds the ceiling, the function
  returns ordinary tag two with its flag set. Other ordinary
  exits leave it clear. On the replacement path the larger price
  wins. For tag one with a bound strictly below requested lots,
  0x2bb32fd..0x2bb3300 adds **one** to the bound. Tag zero and
  larger or equal bounds keep the request. 0x2bb3324..0x2bb335f
  writes a sized ask with the original client option and three
  extra words (base, quote, required).

## Rust and checks

`src/exchange/src/{spot_borrow,lib}.rs` uses the existing account
book's reserve keys, dispatcher settings and live spot balances.
`SpotBorrowRisk` supplies the three separate position results.
An internal failure is a plan variant. It is not a placement
rejection. A caller still has to choose the operation to execute.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-borrow/verify.py`.
The interpreter uses small reserve, account, balance and price
rings. It executes the account-class reads, 0x2bbbb40 (or
0x5493020), balance and token arithmetic and the quote conversion.
Hooks supply the position and user lookups, the three risk results
and arithmetic diagnostics. The local register-bit-test handler
requires the exact three bytes 0f a3 d6 at each site. No shared
decoder modification. The projection includes query order, the
balance-read stage following amount success, diagnostics, tag and
live output fields. The Rust driver labels the read stage on amount
success. Balance effects distinguish actual reads. Unused bytes
and inactive client payloads are excluded.

Each of three paths matched 2,863 cases. 523 produced replacements,
2,282 returned ordinary and 58 carried internal failures. All 96
one-byte changes affected the comparison. A subtraction mutation
was invisible below the half threshold, so the retained control
uses exact equality. Changing the quote destination was invisible
for quote zero in zeroed storage. Case 37 uses quote two. Raw
streams are in ignored `work/exchange115/spot-borrow/`.

Scope excludes the position calculations themselves, absent price
fallback, vault-specific behavior, operation execution and rollback.
The run used static interpretation and the independent Rust build.
No node execution or milestone credit.
