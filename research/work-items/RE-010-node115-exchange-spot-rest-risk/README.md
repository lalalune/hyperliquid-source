# RE-010 · Spot maker price and resting reservation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What does an ordinary spot limit do after [allocation](../RE-010-node115-exchange-spot-book-entry/)
and before the first maker or resting append?

| Insert | Crossing price call | Cap | Rest price call | Reservation |
| --- | --- | --- | --- | --- |
| 0x23f0a80 | 0x23f174b | 0x23f2f0d | 0x23f300f | 0x23f308e |
| 0x5905cf0 | 0x5906a79 | 0x5907e6a | 0x5907f6c | 0x5907fed |
| 0x590da50 | 0x590e7d9 | 0x590fbca | 0x590fccc | 0x590fd4d |

## Observations

* 0x23f1605 constructs the opposing iterator and 0x23f16cc
  fetches the next key. 0x23f16e5 takes its magnitude. Equality
  with the limit crosses. With a cross the gate receives the
  opposing price and skips the cap. Failure with no fills gives
  reason 19. The successful stop is 0x23f1759, 0x5906a87 or
  0x590e7e7, before the maker slot read.
* On an empty or noncrossing level, a resting order with no
  cancellations reaches descriptor kind one at 0x23f2f0d. This
  uses the same [open order limit](../RE-010-node115-exchange-perp-match-entry/)
  as perpetual orders. Rejection gives 24. A survivor passes the
  original limit to the same price gate as a crossing order.
* 0x3c0fe80 accepts a nonzero quote ID. For quote zero it checks
  whether the base itself is a key at exchange +0x378. A missing
  key passes. The key's stored halt value is immaterial here.
  0x3c49360 raises ten to token zero's wei decimals minus the
  base size decimals. Divide price by this scale in binary64,
  subtract one, negate for asks and compare at most 0.2.
* 0x3c0de20 calls [0x3c479c0](../RE-010-node115-exchange-spot-preprocess/)
  with the inverted side and remaining quantity. A bid reserves
  lots times limit in the quote. An ask reserves lots times wei
  per lot in the base. An absent product gives 18.
* At 0x3bf4b00 the token must exist and a nonzero reservation
  requires the user. A missing token balance under a live user
  is inserted with zeroes by 0x3ccabb0 and 0x3f16820. At 0x3bf4bcd
  the new hold must fit u64 and be at most total. Failure yields
  18 with the old hold and any new zero row retained. The write
  at 0x3bf4be1 leaves total untouched. Success stops at 0x23f30b3,
  0x5908004 or 0x590fd64. The allocated ID is consumed in all
  these cases, including rejections at the insert return.

## Rust and verification

`src/exchange/src/spot_rest_risk.rs` implements
`Exchange::enter_spot_limit`, reusing the open-order cap,
price scaling, spot reservation and account state. It distinguishes
a crossing candidate from a live hold awaiting append. The tests in
`src/exchange/tests/spot_orders.rs` include gate order, an empty
balance insertion, exact equality and cancellation of a manually
appended reservation.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-rest-risk/verify.py`.
This extends the prepared-limit fixture, interpreting the iterator,
count and volume reads, both price gates, product, user hash,
account lookup and hold paths. The initial count probe lacked the
diagnostic pointer at 0x64e71a8. It now uses the pinned relocation.
The initially empty token ring can insert at index one. The replay
reads back the ring head to verify the new key and all three words.
Off-tick price perturbations in the first boundary sweep reached
the earlier tick rejection. The final sweep uses aligned increments
and requires actual allocation for every row.

All 2,151 cases agree per path, with 460 first makers, 620 live
reservations, 483 cap rejections, 229 price rejections and 359
reservation failures. All 42 single-byte negative controls diverge.
The output records crossing stop 1, reserved stop 2 or the signed
high-bit rejection word. The trace letters c, p and r indicate
count, price and reservation. They are observed in the target and
inferred from the result and input on the Rust side. The checked
price, ID, counter, token balance, hold and presence follow. Pointers,
unused fields and internal ring indices are excluded. Raw target
and Rust projections remain under ignored
`work/exchange115/spot-rest-risk/`. See `records.json` and
`validation.txt` for pinned hashes, control deltas and local logs.

Only the initial level and empty fill and cancellation vectors are
covered. Later makers, remainder errors, append, counts after
append, events, outer ID effects and paired outcomes remain separate.
No byte-equivalence or full-scope progress claim follows.
