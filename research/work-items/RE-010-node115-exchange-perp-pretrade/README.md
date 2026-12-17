# RE-010 · Perpetual limit orders entering risk admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which checks run inside [account placement](../RE-010-node115-exchange-placement-accounts/)
after batch admission and before the clearinghouse receives a risk request?
The replay starts at the operation, follows the real insertion call and
stops either at the return of that call on error or at the risk boundary.
The instruction after the risk call remains outside this comparison.

| Operation | Insert | TIF table | Risk call through 0x64e5aa0 |
| --- | --- | --- | --- |
| 0x23ea310 | 0x23ebea0 | 0x5ec788 | 0x23ecabc |
| 0x58fc770 | 0x5901dd0 | 0x936ecc | 0x5902a82 |
| 0x5900070 | 0x5909b30 | 0x936f14 | 0x590a7e2 |

## Observations

* The operation copies order data, converts the clock at +0x60 to
  nonnegative Unix milliseconds and passes the two priority dwords in
  ECX and R8D. The insert uses the book asset at +0x110. The DEX slot
  is that asset divided by 10,000. A hit in the +0x4c8 halt set returns
  reason 23. 0x4488820 repeats the account test at +0xb99 (reasons 22
  and 21). Reason numbers here have bit 63 set in the native word.
* 0x23ec590 compares the opposite best price with the limit, including
  equality on both sides. A crossing ALO gives 6 and the two converted
  book prices. Immediate tags 1, 3 and 4 need a crossing or return 8.
  For a present priority bid, tag 1 passes. Only when +0xa70 is set
  can tag 0 also pass, and then reduce-only gives 26. Other priority
  cases give 25. The flags at +0xa70 and +0xb98 shift by +0xb70 in
  the third layout. The latter is forwarded at risk descriptor +47.
* 0x44895f0 reads the signed position for reduce-only orders. A missing,
  flat or same-direction position gives 5. At 0x23ec7e0 a specified
  quantity is capped at the absolute size. An unspecified quantity
  selects the entire size. 0x2891f50 supplies the tick and the 10^15
  price cap and tick remainder lead to reason 0.
* For reduce-only or immediate orders, 0x44881b0 tests equality to the
  exact closing size with its sign determined by side. A match skips
  the two notional products. Otherwise the first product uses limit,
  the second the better of limit and the opposite book price for the
  taker. Both must fit in 0..=2^63−2. Only the second is compared with
  10,000,000. The all-FF and all-EE addresses at 0x5f7170 and 0x5f7184
  bypass that lower bound alone. Each product failure gives reason 1
  and the bits of 10.0. The risk record contains asset, effective lots,
  limit, original address, side, immediate, crossing, +0xb98 and
  reduce-only, in that order.

## Implementation and checks

`src/exchange/src/perp_pretrade.rs` reads the live reconstructed book,
halt set, metadata and funding position. The effective account gate,
time and configuration are supplied by the caller. `placement_accounts.rs`
retains the reply through restoration. `trading.rs` exposes the same
tick predicate to both paths and carries the live rejection payloads.
`tests/trading.rs` covers the exact close, partial close, a changing
book within a batch, the threshold and balanced operation depth.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-pretrade/verify.py`
from the root with Rust 1.95.0 and cached dependencies. An initial ring-only
corpus left 0x5138500 and 0x2389af0 unvisited. Local index one now uses
tree-backed sides, with the same counts. Singletons supply account rows
and optional resting levels. The interpreter follows real helper bodies
except for destruction of the temporary lookup placeholder and stops at
entry to 0x44868f0. Both error payloads are compared as raw binary64 bits.
The external asset and 0xc8 mapping are exercised in the Rust driver
separately from the native insertion comparison.

Each layout gives 335 risk requests and 1,333 rejections in 1,668
cases. All 5,004 comparisons match and 33 instruction changes affect
observations. `records.json` gives the bindings, FDE hashes, dispatch
tables, counts and controls. Raw inputs and outputs regenerate in
`work/exchange115/perp-pretrade/`. The ordinary group has no builder.
Tag 4 and some extreme inputs probe the inner boundary directly and
may fail earlier dispatch validation. Risk decisions, subsequent ID
allocation, matching, fill accounting, triggers, populated event lists,
native code identity and full-component gates remain open.
