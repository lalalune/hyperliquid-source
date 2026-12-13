# RE-010 · Indexed outcome order checks and prices

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does an order indexed by an outcome side get admitted and priced?
The [ordinary spot packet](../RE-010-node115-exchange-spot-orders/) covers
the enclosing batches. `src/exchange/src/outcome_orders.rs` resolves
the index and computes prices and minimums. `spot_orders.rs` applies
them in the row checks. `lib.rs` exports the module, `trading.rs`
preserves the two additional error payloads and `tests/spot_orders.rs`
covers the boundary and fallback cases. Both spot drivers now supply
the shared clearinghouse supply limit.

| Row | Reference call | Best bid and ask call | Minimum call | Band call |
| --- | --- | --- | --- | --- |
| 0x2894fa0 | 0x28951d8 | 0x2895546 | 0x28955a0 | 0x28956bd |
| 0x517af50 | 0x517b188 | 0x517b4f6 | 0x517b550 | 0x517b66d |
| 0x517c040 | 0x517c278 | 0x517c5e6 | 0x517c640 | 0x517c75d |

## Observations

* 0x3bf0630 rejects positive bids on these assets with 0xb9 after
  checking TIF. The dispatcher has this check in `order_seconds`.
  0x46aa570 looks up (external − 100,000,000) / 10. Remainder zero
  uses outcome +0x18, one uses +0x38. Exactly one pair is required at
  token +0x58/+0x60. 0x46aac00 checks the reverse lookup by pair base
  and side through 0x3c087b0. Any disagreement gives 0x195.
* The clearinghouse starts at exchange +0x80. The diagnostic at
  0x3bfd0d7 pairs its +0x370 with "user_states", and 0x3bfd161 pairs
  +0x510 with "token_to_max_supply". The ordinary and indexed checks
  read these through the dispatcher's spot clearinghouse. After
  the vault check the fixed set (+0x290) gives 0x195. A pause
  (+0x2a8) gives 0x193 with byte 7. Next 0x3c09af0 follows token,
  outcome, associated question and question +0x30. A match with the
  outcome gives 0x192, before testing the supply limit.
* 0x3c4a9b0 calls 0x469f430 for both sides. 0x3c06980 rechecks the
  opposite book's token mapping and converts nonzero prices strictly
  below 100,000,000 by subtracting them from that value. An opposite
  ask becomes a bid and vice versa. Take the highest nonempty bid
  and lowest nonempty ask. On failure 0x3c11b90 uses the selected
  book directly.
* 0x3c11570 can use the combined quote and both last trades. 0x46deb90
  preserves outcome side order and complements the other trade, including
  zero. Conversion failure or zero in the first returned word selects
  the ordinary reference, independently of the best bid and ask. In
  0x3dd6950 each nonzero quote contributes two copies, followed by one
  of each trade. 0x452aec0 takes a median with floor rounding. Zero
  also selects the ordinary reference.
* 0x22f0470 and 0x5b01050 run after both upper notional checks and
  before limit tick validation. 0x3c0f570 permits an ask of at least
  floor(total wei / wei per lot) to skip the minimum. The balance read
  at 0x46de76a includes held wei. Otherwise a bid uses the lesser of
  limit and nonzero ask, an ask the greater of limit and bid. The product
  with lots must be at least 100,000,000, except for the all-ff and
  all-ee keys. A rejection carries 0xc8, the external ID, the quote
  token name and 1.0 in binary64. Rust preserves the token index to
  retrieve the name. 0x3d1a200 fixes the tick at 1,000. After activation,
  0x3c0faaa checks price against 99,999,000 inclusive (else 0x100).

## Evidence

Non-UI. With cached dependencies and Rust 1.95.0 run

```sh
python3 -B research/work-items/RE-010-node115-exchange-outcome-orders/verify.py
(cd research/work-items/RE-010-node115-exchange-outcome-orders && sha256sum -c MANIFEST.sha256)
```

[Replay](verify.py) interprets selected instructions in 71 FDEs.
The hash table for both tokens uses 0x47172c0 and control bytes
with a mirrored tail. The order and book paths execute the lookup,
complement, median, balance and classification instructions. Allocation,
in-place vector growth, release, memory primitives and scalar drops
are modeled. The [Rust driver](compare.rs) supplies synthetic state and
creates last trades and resting prices with book inserts. Comparisons
use the ordinary row mask and the minimum error's live name and amount.
The first three columns in the target streams are reference, bid and ask.
A −1 means the target returned before that observation and excludes only
that intermediate value. [Records](records.json) pin the FDE hashes,
field labels, call sites, slot bindings and stream digests under
`work/exchange115/outcome-orders`.

[Offline results](validation.txt) cover 1,407 cases per layout including
1,225 reference and 1,209 quote comparisons. All 4,221 replies matched,
with 602 successes per layout and 36 one-byte controls detected. The
initial 1,395 cases had two bid and ask differences per layout despite
identical final statuses. The opposite reverse entry referenced a missing
outcome. Checking that entry independently and adding 12 missing or stale
mapping cases resolved the differences.

The two snapshots of the same pause byte (dispatcher and exchange)
must be kept consistent by callers. Either flagged snapshot prevents
order admission. Only a single question, two outcome sides, one price
level per side, valid token decimals and one quote name are exercised.
This does not cover inconsistent indices that would panic, allocator
failure, native execution, orders after preparation or byte identity.
No change to full-scope gates.
