# RE-010 · Single spot book replies through deferred processing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How do the typed errors and successful placements from
[one spot book](../RE-010-node115-exchange-spot-placement-events/)
reach [the outer caller](../RE-010-node115-exchange-spot-pretrade/)?

## Findings

- 0x22e9a72 first invokes 0x2c267b0 even for an ordinary pair.
  0x22e9c23 calls 0x23e88a0. The event consumer at 0x22e9c53
  runs before 0x22e9c58 loads the reply and before the external
  number lookup at 0x22e9c9e or 0x22e9fbe.
- 0x22e9c63 tests the signed minimum. For other first words,
  0x22e9f6a..0x22e9fae preserve the placement, including the
  ID, optional client ID and rest byte, and return 0x1a2.
- For the sentinel, the ordinary flag selects 0xc8 or 0x188.
  0x22e9fde writes the external number at +4. 0x22e9fe2,
  0x22e9fe6 and 0x22e9ff2 forward the next four words.
  A simple market error has a high-bit reason at +8 and can
  leave old user or stack data in subsequent words. Reason six
  with the high bit set includes bid and ask binary64 bits.
  Minimum notional instead has a string at +8 with capacity,
  pointer and length, followed by the binary64 limit at +32.
  The fixture uses USDC. The Rust model retains the quote token
  for looking up its name, independent of string allocation.
- Under a controlled reverse-index change at the consumer, cases
  zero and one return 100000410 and 100000411. Their initial
  pair numbers were three and two. The change tests ordering and
  is not a claim about the real consumer changing that index.

## Implementation and validation

`src/exchange/src/spot_book_replies.rs` joins the single-book branch
of `spot_pretrade.rs` to actual execution, builder tracking and
[deferred records](../RE-010-node115-exchange-spot-fill-events/).
`trading.rs` retains the active fields in a typed reply. The
integration test in `tests/spot_orders.rs` crosses the user's own
order, releases the maker hold, removes its builder and checks the
second rejection ID and external number.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-book-replies/verify.py`.
All 1,417 projections match, with 72 successes, 686 ordinary and
659 flagged rejections. There are 163 post-only crosses, 49
minimum-notional cases and 129 rejections with the changed map.
All 18 mutations change the output. The first probe omitted
0x2c267b0 and stopped at 0x22e9a72. The recorded run includes it.

The interpreter enters at 0x22e8390. The fixtures use a fresh
level or a rejection, preallocated event space and the same
allocation, index and formatting contracts as the placement replay.
0x241a3c0 is supplied. The comparison covers its call count,
event order, order status and ID, final count and next ID, result
tag and active payloads. It omits pointers, inactive fields and
padding. Raw projections are in `work/exchange115/spot-book-replies/`.
Actual consumption, multi-book outcomes, builder settlement, timed
paths and whole-node equivalence are separate questions.
