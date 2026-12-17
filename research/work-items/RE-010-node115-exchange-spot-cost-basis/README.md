# RE-010 · Ordinary spot fill cost basis

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which balances change after settlement when the consumer visits each participant?

## Observations

* Tag eight in the table at 0x5ec9d0 reaches 0x241a8ea.
  0x241acaf calls 0x3c118e0 with the pair index and selected address.
  It returns (1, prior base entry notional), using zero on a missing
  user or token. At 0x241accf the side and 0x288-byte fill go to
  0x3c0dea0. Both addresses precede the call at 0x241ae83.
* The fill has two 0x128-byte blocks. With initial word one, +8 and
  +16 give the participant's pre-trade totals. The shared fields at
  +0x250..+0x26f give pair, price, lots and quote notional. The base
  delta comes from 0x3c4b1a0. The quote delta is used verbatim.
  Token zero is skipped on each leg independently.
* For a nonzero trade price, 0x3c4a040 looks up the quote rate,
  falling back to 0x3c49360 on absence. 0x3c201e0 divides the
  product by the quote scale. If multiplication overflows it first
  divides an exact operand, else truncates the larger operand
  before multiplying. Zero and overflow skip the base update.
  A literal zero trade price takes 0x3c0df84 instead and still
  allows a proportional debit. The quote has its own rate lookup.
* For debit (ask base or bid quote) the remainder saturates at zero.
  If entry is zero, 0x434f660 prices the remainder. Below
  0x028f5c28f5c28f5c a nonzero entry is multiplied by the binary64
  ratio of remainder to old total and truncated, using zero for a
  zero total. The guard is strict. For credit with no previous entry
  the amount includes the old total if their sum fits. Otherwise
  only the delta is used. Failed scaling and carry leave the credit
  unchanged. The writes affect +0x10 without changing total or hold.

## Reconstruction and validation

`src/exchange/src/spot_cost_basis.rs` exposes the participant step
on an existing SpotFill. Case zero returns 900,000 and changes the
two entry values to 4,650,000 and 100,000. Case one processes the
ask with the same starting amounts and leaves 540,014 and 3,950,000.
`src/exchange/tests/spot_orders.rs` checks both sides and the guard.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-cost-basis/verify.py`.
The offline interpreter and Rust match on all 2,333 projections.
31 in-memory instruction mutations change results. The comparison
covers entry presence, prior base value and all three live words
on both tokens. It includes tree and ring price lookups, absent
accounts, zero prices and widths up to 19 decimal places.
`records.json` pins the functions, edges, fixture and output hashes
and individual control results. Raw lines are retained under
`work/exchange115/spot-cost-basis/spot.{inputs,target,rust}`.

The replay uses the [settlement](../RE-010-node115-exchange-spot-settlement/)
map contracts for account and mutable entry resolution. Tables,
addresses and metadata are synthetic. Valid pairs with distinct
tokens are assumed. The two calls are replayed in order, with no
claim for the enclosing router, prior fee credit, outcomes, custom
participant variants, allocation or panic paths. No progress gate.
