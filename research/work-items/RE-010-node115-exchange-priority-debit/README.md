# RE-010 · Settlement of a priority bid

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which balances change after ordinary and priority order placement?
`src/exchange/src/priority_debit.rs` joins the [collector](../RE-010-node115-exchange-placement-results/)
and [resting charge](../RE-010-node115-exchange-resting-priority/) to the
staking and spot ledgers used by account dispatch. The patch adds the
address totals to `orchestrator.rs`, exposes the module in `lib.rs`,
shares the arithmetic of `token_scaling.rs` and identifies the market
in `resting_priority.rs`. See `tests/priority_debit.rs` for integration.

| Group | Spot call | Perp call | Debit | Core field shift |
| --- | --- | --- | --- | --- |
| 0x2c28f20 | 0x2c2963b | 0x2c29752 | 0x2c289b0 | 0 |
| 0x5561980 | 0x55620bb | 0x55621d5 | 0x5560d60 | 0 |
| 0x55650b0 | 0x55657eb | 0x5565905 | 0x5561370 | 0xb70 |

## Observations

* After collection the dword at stack +0x370 controls the call. For
  nonzero bids RDX receives the full aggregate even if zero. ECX is 1
  for spot and 0 for perps. The handler exits for a missing special
  token at +0x80. Otherwise +0x88 selects the price in +0x318 or
  0x3c49360. These fields and the spot ledger remain unshifted.
* The address lookup at core +0x3ca0 can replace the user with the
  target at row +28. The 0x3cd7640 and 0x3f166d0 calls operate on
  the owner's ring at core +0xfb0. At 0x2c28c0a the two conditional
  moves clamp remaining balance at zero and paid amount at the
  original balance. Pending withdrawals at core +0xff0 stay untouched.
* 0x434f790 divides paid times price by 100 times the decimal scale,
  rounding up even for token zero. At 0x2c28c3e the result is multiplied
  by 100. Failed conversion, overflow or a product above
  0x28f5c28f5c28f5b gives zero. The fee credit at +0x5b0 still uses
  paid. This offset agrees with spot +0x530 in
  `src/clearinghouse/src/spot_clearinghouse.rs`.
* The 64-byte rows at core +0x3898 carry a 20-byte key at +40. The
  user's first two words accumulate paid and converted amounts with
  unsigned saturation. Perps also add the converted amount to the
  signed fourth word. Distinct addresses add it to the user's signed
  third word and subtract it from the owner's. Each saturates
  independently. The Rust names describe the observed arithmetic.
  A present token with zero paid can create all three kinds of rows.

## Offline verification

Run `python3 -B research/work-items/RE-010-node115-exchange-priority-debit/verify.py`
from the root with the offline cache and Rust 1.95.0. The verifier checks
the digest, call sites, guards, slots and executed FDE hashes. It
interprets target instructions with `tools/x86_115.py` on synthetic
snapshots. The alias and totals probes use target hash functions.
Address comparison, scalar error destruction and overflow reporting
are modeled. No captured executable runs.

The Rust driver matches the balance, fee total, both address rows,
key presence and unchanged pending amount on 1,406 fixtures per entry,
4,218 comparisons. These cover wrapped rings, absent and zero values,
self aliases, a last-byte address difference, insufficient balances,
both conversion limits, saturating arithmetic and seeded random cases.
All 27 one-byte changes in the interpreter altered observed output.
Raw inputs, traces, target replies and Rust output regenerate under
`work/exchange115/priority-debit/`. See `records.json` for hashes and
the individual negative controls, and `validation.txt` for local logs.

The outer call conditions are checked statically. The integration test
supplies placement results and the target comparison begins at debit
entry. This leaves matching, allocation during container growth, other
ledger writes, diagnostics and full group equivalence open.
