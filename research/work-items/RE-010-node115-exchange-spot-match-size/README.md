# RE-010 · Spot maker and taker sizing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which orders advance from the [first opposing level](../RE-010-node115-exchange-spot-rest-risk/)
to fill construction, and with what size?

| Insert | Start | Maker quote | Taker quote | Capacity | Fill | No fill |
| --- | --- | --- | --- | --- | --- | --- |
| 0x23f0a80 | 0x23f1759 | 0x23f1a0c | 0x23f1af2 | 0x23f1b3e | 0x23f1b79 | 0x23f1f1a |
| 0x5905cf0 | 0x5906a87 | 0x5906d30 | 0x5906e15 | 0x5906e61 | 0x5906e9c | 0x5907240 |
| 0x590da50 | 0x590e7e7 | 0x590ea90 | 0x590eb75 | 0x590ebc1 | 0x590ebfc | 0x590efa0 |

## Observations

* At 0x23f17bb the initial maker byte is 3, the taker word is
  2^63 + 27 and taker lots equal the entire remaining order. Zero
  remaining exits immediately. Equality of all 20 address bytes or
  two successful 0x421a520 calls gives maker byte 2. A reduce-only
  maker gives byte 1 after account and pair reads. The result of
  0x46de680 does not control this decision. These bytes correspond
  to self-trade and reduce-only cancellation in the later switch
  through 0x5ec7c0. A zero maker size exits with byte 3.
* 0x23f195e takes the unsigned minimum. The two calls to 0x3c11de0
  receive the optional builder, asset, amount 1,000,000,000, tracker,
  address, mode, taker flag and side. Both return values are dropped.
* 0x3c0dc30 selects the pair word indexed by side XOR one. A missing
  user or token has zero funds. Subtraction of the hold at 0x3c0dd61
  floors at zero. Bids divide this free quote balance by the selected
  maker price. Asks convert free base units via 0x434f580.
* A cap strictly below the minimum causes reason 18 and replaces
  both taker lots and fill size with the cap. Equality preserves the
  original taker lots even when the maker is smaller. Only a positive
  fill proceeds. The caller can see a fill and an error together.

## Verification

`src/exchange/src/spot_match_size.rs` implements `Exchange::size_spot_match`
using shared maker status, match result and builder inputs. The Rust
entry checks crossing, a positive price, opposing sides and remaining
quantity as preconditions. The tests exercise differing limit and
maker prices, both tokens, hold underflow and early exit precedence.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-match-size/verify.py`.
Each of the three interpreted windows agrees with Rust on 2,578
fixtures including 1,486 quote pairs, 675 positive fills, 1,040
capacity failures and 229 cases with both a fill and failure. All
51 code mutations changed a projected output. The first tree fixture
placed the first value at +0x48. In 331 discrepancies 0x3c0dd55
subtracted -24 before the +0x48 displacement. The corrected tree
places that value at +0x60. The initial trace and failed comparison
remain in `work/exchange115/bz-tree.log` and `bz-compare-wrong-offset.log`.

The raw lines under `work/exchange115/spot-match-size/` give maker
byte, taker word, taker quantity, fill and, per quote, user index,
asset, amount, builder presence, mode, role and side. Unused bytes,
pointers and diagnostic output are excluded. The tracker and house
addresses are checked in the interpreter. The quote callback records
inputs and returns an empty allocation. Fee calculations, maker
removal, fill writes and subsequent levels are outside these stops.
No node execution, byte match or completion gate is claimed.
