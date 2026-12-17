# RE-010 · Spot book selection and ordinary replies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does [account placement](../RE-010-node115-exchange-placement-accounts/)
or [adjusted settlement](../RE-010-node115-exchange-spot-adjusted/)
select a market, and how is the single-book reply converted?

| Entry | Ordinary operation | Deferred processing | Paired stop |
| --- | --- | --- | --- |
| 0x22e8390 | 0x23e88a0 | 0x241a3c0 | 0x22e85ba |
| 0x5af3990 | 0x58fe4d0 | 0x593cad0 | 0x5af3ba9 |
| 0x5af2180 | 0x58fabd0 | 0x593be40 | 0x5af2399 |

## Observations

- At 0x22e83ea, 0x3c0f670 reads the selected base token.
  Membership at +0x290 wins over both reverse indices. Outside
  this fixed set a missing base-to-outcome entry selects ordinary
  placement. An entry with no matching outcome row fails.
- On the ordinary path 0x22e8451 writes tag two and the original
  prepared row. 0x22e9c23 receives book +0x120 × index, order,
  user, original 96 extra bytes, exchange and an initially empty
  deferred vector. 0x22e9c53 consumes that vector before checking
  the reply, including on market rejection.
- A first word other than signed minimum yields success 0x1a2.
  The order ID, optional client ID and priority flag survive.
  Otherwise, 0x22e9c88 distinguishes 0xc8 from 0x188 using the
  [ordinary flag](../RE-010-node115-exchange-spot-routing/).
  0x46aae30 supplies the external ID at +4. All four words at
  +8 through +0x20 are copied, including the market reason.
- On a matching outcome row, 0x22e8466..0x22e8477 caps the local
  price at 99,999,000. Both 0x3c06980 calls look up the opposite
  token and require a unique pair. Equal side tokens, zero or
  multiple inverse indices and an absent lot option fail here.
  At 0x22e85ba a bid selects the original then the opposite book.
  An ask reverses the order. The timed versions have the same
  indices at stack +0xd0 and +0xd8.
- The failure conversion at 0x2c267b0 sets +0x2a8, reports four
  with the old restriction set, then inserts a nonzero user.
  The two timed paths inline this. The caller returns 0x155.
  See [conversion records](../RE-010-node115-exchange-outcome-carriers/).
  The all-zero exception differs from the adjusted borrow reset.

## Rust and offline checks

`src/exchange/src/spot_pretrade.rs` runs the classification,
single-book operation and effects boundary, or returns the paired
scan inputs. It shares the conversion, single-pair and external
number helpers in `outcome.rs`, `outcome_orders.rs` and
`spot_removal.rs`. `trading.rs` retains the four error words.
The exchange and admission views of the restriction set receive
placement writes, including the other two writers in
`spot_routing.rs` and `spot_adjusted.rs`. The tests in
`src/exchange/tests/spot_orders.rs` exercise the paired cap,
diagnostic ordering, subsequent pause and an ordinary market
rejection under adjusted settlement. Callers supplying both views
must start them consistently. Global removals outside placement
are separate.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-pretrade/verify.py`.
The interpreter follows classification, both inverse queries,
conversion and restriction insertion, the ordinary caller, empty
deferred handling and external ID conversion. The first empty vector
run stopped at 0x2824790. Both destruction paths now execute. Market
results, key comparison, tree allocation and diagnostics are supplied.
The projection records the path, local price, status and live
identifiers, priority flag, rejection words or paired indices plus
the pause and restriction state before insertion and at return.
On a failed preparation Rust discards the local row. The comparison
masks only that price with a dash and keeps it in the target output.
The synthetic zero status identifies an interrupted paired scan,
never a completed placement. Padding and inactive payloads are
excluded.

All three paths matched 1,724 cases each. 167 returned success,
153 returned 0xc8 and 141 returned 0x188. Another 849 reached
0x155 and 414 stopped at the paired scan. All 39 instruction
changes affected the projection. Raw streams are under ignored
`work/exchange115/spot-pretrade/`. Fixtures use singleton indices
and valid token metadata. The market operation, nonempty deferred
processing, multi-level trees and paired scan beyond the stated
stops remain outside this result. No captured execution or milestone
change.
