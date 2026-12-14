# RE-010 · Resting priority charges

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What priority amount does the [placement collector](../RE-010-node115-exchange-placement-results/)
add for an order still on the book? The new
`src/exchange/src/resting_priority.rs` looks up live orders by ID and
owner, uses shared conversion functions in `priority.rs` and supplies
the result to `placement.rs`. The tests in `tests/placement.rs`
exercise a partially filled order and a missing-token error. The module
is exported in `lib.rs`.

| Collector | Lookup | Calculation |
| --- | --- | --- |
| 0x2703230 | 0x2c2e060 | 0x2bc0050 |
| 0x5862ea0 | 0x556c920 | 0x57ccb40 |
| 0x5864200 | 0x556c460 | 0x57ccf00 |
| 0x2703da0 | 0x2c2de60 | 0x2bbfd50 |
| 0x58655d0 | 0x556c5e0 | 0x57cc7e0 |
| 0x5864c60 | 0x556c780 | 0x57cd2c0 |

## Evidence

* The first three paths split the global asset into DEX and local
  indices. The last three index the spot books directly. Each book
  occupies 0x120 bytes. Single-order lookup compares the ID at row +8.
  The multi-order lookup multiplies by 0xf1357aea2e62a9c5 and rotates
  left 20 for a hash probe. The slot at row +16 indexes the 0x110-byte
  slab. Missing IDs, indices at or beyond length, tag 2 and mismatches
  anywhere in the 20-byte address at +0xf8 return zero.
* 0x2c2e172 and 0x2c2df8e take +0xb0 and +0xe0 from the live order.
  The [slab packet](../RE-006-book-slab-link-115/) and
  [size update](../RE-006-node115-priority-level-and-books/) identify
  +0xe0 as current size. The price interpretation for +0xb0 agrees
  with the price-key sign check in the [ring insert](../RE-006-node115-book-ring-append/)
  and its product with size here. These lookups use the order's own
  fields even when the book is one-sided.
* Missing HYPE returns 0x10a before multiplying. A product above
  0x7ffffffffffffffe gives 0x154. Perpetuals additionally fail with
  0x6d at or above 0x68db8bac710cc, and multiply by 100 below that
  limit. Spot passes the unscaled product. 0x3c49220 uses the
  clearinghouse or pair quote token. The amount is converted to HYPE
  wei with upward rounding, multiplied in binary64 by bid divided by
  100,000,000 and rounded up again. An unrepresentable integer
  conversion or fraction above 1.01 gives 0xb6. The earlier
  balance requirement includes a 1.001 adjustment and an extra million.
  Each outer lookup drops a failed calculation
  and returns zero without rejecting the placement.

## Verification

Run `python3 -B research/work-items/RE-010-node115-exchange-resting-priority/verify.py`
at the root with the offline lockfiles and Rust 1.95.0. The verifier
checks the artifact digest, FDE hashes, call sites, slots and numerical
constants. It statically interprets the book lookup, conversion and
arithmetic. Only scalar and placeholder destruction is intercepted.
The Rust side inserts orders into the existing books. An invalid native
slot is represented by an absent logical order. Both the internal
calculation status (dash for a miss) and returned amount must agree.
Inputs, raw target replies and Rust output are retained locally under
`work/exchange115/resting-priority/`.

Each of six paths matched 1,213 cases, including empty and hashed
books, both DEXs, nonmatching owners, token price misses, wrapped
rings, tree leaves, all supported decimal differences, checked-product
boundaries and bid equality. The 36 mutations change vacancy and
owner checks, token presence, overflow status, the bid cap and the
perp multiplier and bound. The separate collector replay covers the
placement-to-lookup call arguments and accumulation order. The Rust
integration test charges three remaining lots after matching two of
five and combines the result with the selected fill-side amount.

The status for missing or malformed metadata outside the normal
domain is a local error. This comparison excludes native traps,
destructor internals, the execution engine and the subsequent debit
of the accumulated amount. There is no full-function or milestone claim.
