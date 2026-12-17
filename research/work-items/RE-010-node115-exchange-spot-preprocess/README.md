# RE-010 · Spot cancellation before account preparation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which orders does a spot collateral shortfall cancel and when does the
request counter change? This covers the first call in the
[placement account wrapper](../RE-010-node115-exchange-placement-accounts/).

## Observations

- 0x270403f initializes an empty vector in the extra input. 0x2c6b3b0
  passes this input to 0x22e7ad0. The wrapper calls 0x2bb33a0 at
  0x22e7b0d, then 0x2bb2ec0 at 0x22e7b43 before account preparation.
  0x547e210 and 0x547ddf0 have the same decision sequence. The latter
  shifts the upper exchange fields by 0xb70.
- 0x2bb33c3 checks exchange +0xa72, presence (the first word differs
  from signed minimum), limit tag two at +0x19, TIF one through three
  at +0x10 and a sized row. 0x2bb342a calls 0x3c479c0 through
  0x64e4ef8. A bid requires price times lots in quote units. An ask
  requires lots times ten to the difference of the base token's wei
  and size decimals. Overflow skips the search. 0x3bf4fa0 considers
  total equal to hold plus requirement sufficient. A carry in this
  addition is a shortfall.
- 0x2bb348d reads the account class via 0x2a8a770. Four needs +0x7b8.
  Other values above one need +0x7b9. 0x3c4a8c0 looks up the token
  in the +0x378 map. A present clear flag selects 0x234c8e0, which
  scans the +0x3ad8 book vector in order for pairs containing the
  token (stride 0x120, pair at +0x110). The other route through
  0x2360700 follows token +0x58/+0x60 in stored order including repeats.
- 0x2359710 materializes the calls before issuing any. 0x23e0c90
  follows the user slot tree at row +0x40. 0x22bb2f0 excludes vacant
  and reduce-only slots and collects +0xf0 order IDs. 0x243c310
  builds the ordered set. 0x2315e80 requires an occupied order for
  that owner consuming the specified token. IDs sort unsigned within
  each book. A slot number is not an order ID.
- At 0x2bb3616 the +0x968 user entry receives a saturating increment
  by the entire list length at +8 and the current time at +0x30.
  This writes even for an empty search. 0x2bb36b2 calls 0x2c31ae0
  once per pair and ID with the owner and code 39. A returned error
  is discarded at 0x2bb3733. A successful release cannot shorten
  the already collected list.

## Implementation and evidence

`src/exchange/src/{spot_preprocess,spot_orders,lib}.rs` holds the
decision, conversion, counters and token routes.
`src/node115-orderbook/src/matching.rs` exposes the owner's ordered IDs.
`src/exchange/tests/spot_orders.rs` checks a first cancellation that
makes the balance sufficient, a rejected middle call, a final call,
a fresh pass and saturated counts.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-preprocess/verify.py`.
The static interpreter compares the counter, time, writes and each
call including the count visible to the callee. The three entry
points each matched 1,115 inputs, with 489 counter updates including
33 empty lists and 1,467 calls per path. All 53 one-byte controls
changed results. Inputs, target projections and Rust output stay in
ignored `work/exchange115/spot-preprocess/`. See records.json for
exact FDE digests, call sites, output hashes and controls.

Hooks implement allocation, growth, memory operations, indexed balance
and counter access, drops and the cancellation result including a
selected 0xc9 failure. Fixtures use coherent single-owner indices with
up to seven slots per book and five pairs. Stale indices, large or
mixed-owner trees, the cancellation body and the following account
operation are outside this comparison. No captured execution or
milestone change.
