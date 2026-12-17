# Mark and oracle price of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.

`hl-node` used the oracle price where #115 uses the mark price, and the other way round. Margins,
trade sizes, withdrawals, price limits and funding were wrong as soon as the two prices of a market
differed. Nearly all tests gave both the same value.

## Observed in the target

A market has a row of 96 bytes with both prices. Earlier packets had the offsets of most reads, but
the names were guesses. Two precompiles of the EVM settle them. They have public addresses, and
their bodies differ only in the offset
([`RE-011-node115-evm-identity-batch-3`](../RE-011-node115-evm-identity-batch-3/README.md)):

| Precompile | Function | Offset | Price |
| --- | --- | --- | --- |
| `0x0806` | `0x38e76f0` | +0x20 | mark |
| `0x0807` | `0x38e8e40` | +0 | oracle |

| Use | Read at | Price |
| --- | --- | --- |
| Funding payments | `0x420565f` | oracle |
| Premium of a book | `0x24e5e40` | oracle |
| Gate of trade prices, main DEX | [perp-match-entry](../RE-010-node115-exchange-perp-match-entry/README.md) | oracle |
| Band of limit prices | `0x2894ae9` | mark |
| Margins | `0x3beb8e8`, `0x3bebb89` | mark |
| Size of a trade | `0x4480021` | mark |
| Fills | `0x4486856`, `0x447208b` | mark |
| Resting orders | `0x4487679` | mark |

## In `hl-node`

`perp_ledger.rs` now gives each field of `exchange` the right price, and `funding.rs` takes the oracle
price for payments and samples. The stored form is the same.

## Limits

- `exchange` keeps its names: `oracle_prices` holds what is at +0x20, so the mark price, and
  `reference_prices` the oracle price. Its `distribute_funding` pays on `oracle_prices`, which is not
  what #115 does. `hl-node` hands it the oracle prices for that call. Other callers have to do so too.
- Market orders with a trigger, markets with the flag at +0x1c and other DEXs are not in `hl-node`.
- Only tests set the prices. The action that brings them is not implemented.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the rows of the two precompiles and all reads above
that have an address, and that each rejects a changed byte.
`margins_follow_the_mark_price_and_the_price_gate_the_oracle_price` moves one price at a time, with
amounts worked out by hand and both sides of each limit. The withdrawal and funding tests now have
two different prices. The withdrawal test failed until its price was the mark price.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and four deliberate
faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-perp-prices/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test trades --test block_actions
```
