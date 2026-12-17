# RE-010 · Margin table changes during order admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which state changes can precede placement, even on a rejected perpetual
batch? The implementation in `src/exchange/src/margin_acceptance.rs` uses
the existing funding ledger, margin arithmetic and leverage aggregate.
`orchestrator.rs` stores additional terms per clearinghouse, `lib.rs`
exports the module and the trading and margin acceptance tests exercise
the batch interface. The previous [row](../RE-010-node115-exchange-perp-orders/),
[builder](../RE-010-node115-exchange-builder-fees/) and
[priority](../RE-010-node115-exchange-priority/) packets cover preparation.

| Consumer | Prepare call | Margin call | Group table |
| --- | --- | --- | --- |
| 0x2c28f20 | 0x2c28ff0 | 0x2c2916b | 0x60a768 |
| 0x5561980 | 0x5561a51 | 0x5561bcf | 0x926b78 |
| 0x55650b0 | 0x5565181 | 0x55652ff | 0x926b98 |

## Observations

* After the prepared vector is returned, each 72-byte item supplies the
  global asset at +40. Division by 10,000 selects a 0x510-byte row
  through +0x7c8/+0x7d0 (last layout adds +0xb70). This bounds check
  precedes the skip. Members of the eight-address set at 0x421a520
  always enter 0x447df40. Other users enter only when +49 is zero.
  The original user is passed here, independent of builder ownership.
* 0x447df40 uses the account index at +0x60 and creates an account on
  a miss. For ordinary users a missing position or equal table ID
  succeeds without touching the set at +0x128. Otherwise 0x447e2b1
  checks the old position under initial margin mode 1. The isolated
  branch at 0x3beb901 uses only this position's balance and signed
  notional. The cross branch at 0x3beb7cf adds signed notionals to
  +0x48 in key order, skipping isolated positions. Both use the price
  at +32 of the 96-byte oracle row and subtract the sum of individual
  floored absolute notionals divided by leverage. Signed additions
  and the final subtraction can saturate.
* 0x447e2ba rejects a strictly negative result. The caller drops the
  prepared vector and returns one 112-byte error with status 0x52
  and a copy of the failing market name. Earlier table writes remain
  visible even if the failing asset is on a different DEX. Otherwise
  0x4204ad4 copies market +0x18 into position +0x38. Only the first
  of two consecutive identical orders needs the margin calculation.
* For the eight addresses, 0x447e07c supplies 20 to 0x42019b0.
  The touched set is updated even when an isolated position above
  leverage 20 stays unchanged. At or below 20, 0x4201c48 adds its
  raw balance to cross with signed saturation. The new mode is cross,
  leverage 20, table 50. Cross positions also take these terms. A
  missing position starts with size zero and leverage capped at 20
  in 0x420adb0. New or changed leverage calls 0x44831a0 on +0xa8.
  The existing aggregate helper updates a matching row and independently
  saturates removal and addition. Position sizes remain unchanged,
  including the nonzero count and valid sum of absolute sizes.

## Reproduction and controls

From the root, run `python3 -B research/work-items/RE-010-node115-exchange-order-consumption/verify.py`
with the locked offline dependencies and Rust 1.95.0. The verifier
checks the input hash, FDE extents, relative slots, direct calls and
jump destinations. It interprets x86 statically. Only independently
built Rust executes. Reproducible inputs, target projections, traces
and Rust replies are retained in `work/exchange115/tier-acceptance/`.
The manifest pins this packet and `validation.txt` includes local checks.

The preparation calls supply synthetic successful vectors, including
group tags chosen to probe dispatch independently of earlier admission
rules. The probe intercepts the empty placeholder drop, allocator,
byte operations and diagnostic sink. It stops on the first group
destination, encoding that handoff as 0x1a2 for comparison. It follows
the rejection exit to return. It interprets the target account hash,
ring operations, touched-set operations and both singleton and hashed
asset lookups on populated leverage rows. Fixtures cover both DEX
indices, all eight addresses, absent accounts and positions, wrapped
rings, duplicate orders, signed extremes, aggregate underflow and
overflow, and margin differences around zero.

Each path has 1,144 batches, 1,035 handoffs and 109 rejections.
All 3,432 projections match, including market bytes, account existence,
membership, balances, position keys, modes, sizes, divisors, table IDs
and the selected leverage index. The verifier also checks visit order,
preserved position words, nonzero count and size totals. The 33
in-memory mutations change skips, comparisons, error code, write
displacement, fixed terms, balance addition and aggregate arithmetic.
No artifact bytes are changed on disk.

An initial all-cross initializer comparison differed on 163 batches
(171 fields). Newly created cross rows can carry uninitialized stack
bytes in the inactive isolated word because 0x420af0f bypasses the
store. The final fixtures exercise both initial modes. The comparison
projects that word to zero only for an initially cross new row and
keeps its raw reading in the trace. A switch from isolated preserves
the old raw word. Rust sets an unused new word to zero.

## Remaining scope

The extra position terms must be populated consistently with the
funding ledger and the DEX universe. Missing state and excluded native
faults produce a typed local error. Fixtures use valid size totals,
short rings, a small touched leaf and valid table lookups. Deep tree
layouts, lookup faults, allocator failures, diagnostic side effects,
matching, charges and later ledger updates are outside this comparison.
No byte-window, whole-function or milestone credit is asserted.
