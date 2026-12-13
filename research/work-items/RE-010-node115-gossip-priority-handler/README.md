# RE-010 GossipPriorityBid

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

For arm 80 the direct and timed entries at 0x285d2e0 and 0x5344330
select the same slot price and payment results for 1,366 synthetic inputs.
The central entry at 0x2c16020 calls the direct handler at 0x2c16327.
The independently authored Rust path in
`src/action-dispatch/src/gossip_bid.rs` uses the implementation from
RE-014-price-core-115 after clock normalization and millisecond rounding.

At 0x3be5790 the occupied byte precedes the period check and pricing.
The product of the two slot words at +0x10 and +0x18 is the Unix opening
time in milliseconds. A calendar conversion failure is represented by
a local error. Columns in [cases.tsv](cases.tsv) contain the IP in hex,
index, cap tag and amount, storage size, paid flag, period length and
index, start, floor, token, current Unix seconds and nanoseconds, total,
hold, collected fees, result and extra word, then updated slot flags,
price, IP, balance and fee words. Status -1 represents the date diagnostic.
Status -2 distinguishes the tag-only 0x18f on invalid token from the
price and token returned on insufficient balance. The successful debit
preserves the prior hold and entry notional. Exchange +0x5b0 corresponds
to spot +0x530, the shared token fee map.

```sh
python3 -B research/work-items/RE-010-node115-gossip-priority-handler/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission gossip_bid
```

The [interpreter log](replay.log) covers 2,732 routes, 22 bound FDEs
and 34 changed operands. [The records](records.json) list visited
instructions. The Python harness models map lookup and insertion,
allocation, diagnostic paths, token names and release. It uses detached
memory and leaves rollover, true container mutation, event diagnostics,
full function identity and native execution open.
