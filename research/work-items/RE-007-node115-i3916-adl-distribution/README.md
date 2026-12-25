# RE-007 (`#3916`): auto-deleveraging `0x446c200` joined to its distributor `0x4479590` on node #115

- Component ID: risk
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: `RE-007-node115-i3916-adl-whole-call` recorded the calls of `0x4479590` and did not run them. What changes when
  the money that a closed account loses is paid out while the call is still running?
- Claim status: observations from interpreting the target's bytes, and two existing Rust models joined and compared on
  every case. Names are inferred.
- Included: `0x446c200`, `0x4479590` and the credit `0x4477930`, all interpreted. Excluded: callers, byte identity, any
  network or live state. No progress gate is requested and no byte window is registered.

The distributor by itself is described in `RE-010-node115-exchange-perp-distribution` and `RE-004-route-amounts-115`.

## Reproduce

From the repository root, with the pinned `artifacts/node/115/hl-node` present. The binary is read, never executed.

```sh
python3 research/work-items/RE-007-node115-i3916-adl-distribution/verify.py --controls
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test adl_distribution_115
```

`joined.py` has 24 named cases. The other 166 are the draws, out of 2,400 seeds, that reach the distributor.
`vectors.txt` has one line each, `name|input|result`; to the format of the earlier packet it adds the routes and prices,
every payment and the counter at tracker `+0x178`.

## Observations

1. Auto-deleveraging passes 0 as the first amount and the surplus as the second, once per account with a surplus. On the
   main DEX the routes and the remainder account share it. On a named DEX the first payment goes to the fee recipient or
   deployer and is always 0; the all-`fe` address gets the whole surplus. A payment of 0 still creates the account and
   marks it touched.
2. Payments are made before the next surplus is looked at. If an account that is settled later in the round is also a
   recipient, its payment is part of its own surplus and is taken again. In the case `an account closed later is a route`
   the surpluses are 990, 1180, 900 and 95; without payments they are 990, 190, 900 and 95. The counter then includes the
   990 twice: 3165 is added, where 2175 is what the trades had left over.
   The least case is `least case, the route is closed second`. Accounts A and B each hold −1010 in cash and one contract; the
   mark is 1000 and the trade price 1100, so each is 10 below zero and has 90 left after its trade. B is the only route, with
   rate 1. A is settled first (address order).

   | | B is the route | another account is |
   | --- | ---: | ---: |
   | collected from A | 90 | 90 |
   | collected from B | 180 | 90 |
   | added to the counter | 270 | 180 |
   | the route's cash afterwards | 180 | 180 |

   Shown, by the target's own bytes on these two states: the amounts, the payments and the counter. All cash is conserved in
   both; only the counter differs, by the 90 that is collected twice. It follows, but was not run, that with a second recipient B
   also loses to it a part of what it was just paid. `RE-007-node115-i3916-risk-step` shows the same through the real caller.
   Not shown: that a route, the remainder account or a DEX's fee recipient was ever below zero on a live network. The counter
   is tracker `+0x178`; that this is `total_fees_collected` is inferred. What else reads it was not followed.
3. An account that has been settled keeps what it is paid afterwards. If the closed account is itself a route
   (`the closed account is a route`) it gets its surplus back.
4. A price at clearinghouse `+0x4e0` that converts the surplus to `i64::MIN` ends the call in a panic
   (`library/core/src/num/mod.rs:418:5`), after the payments.

So the amounts that `RE-007-node115-i3916-adl-whole-call` records hold only while no payment reaches an account that the
rest of the call looks at.

## Implementation and comparison

`src/exchange/tests/adl_distribution_115.rs` passes `exchange::perp_distribution::distribute_perp_fee` and
`clearinghouse::auto_deleverage::credit_cross` to `auto_deleverage`. The first was taken out of
`Exchange::perp_fee_distribution`, the second out of the settlement of a cross account; neither computation changed. The
test compares all that the earlier packet compares, and every payment and the counter: 190 of 190 equal.

Controls (`offline.log`):

- Target: every conditional branch that the cases reach in `0x4479590` and `0x4477930` is inverted in turn. 28 of 35
  are noticed: 21 change a result, 7 stop the interpreter. Seven change nothing: a choice between two equal forms of the
  route ring (`0x44796d6`), range checks before a clamp that gives the same value (`0x4479802`, `0x447980c`, `0x447990b`,
  `0x4479915`, `0x44799bc`), and the update of the active set, which a credit cannot change (`0x4477b58`). The same
  procedure on unmodified bytes notices nothing.
- Model: six single edits of the Rust code (routes applied to what is left, the named DEX's second amount, payments of 0, the
  touched mark, the counter's limit, payments delayed to the end of the round) each make the replay fail.

## Limits

- 232 of the 278 instructions of `0x4479590` and 134 of the 218 of `0x4477930` are reached. The B-tree and wrapped forms of
  the route map, a sum that overflows and a credit that saturates are not; the packets named above cover the distributor's.
- Not modelled: that the Rust distributor reports the saturation of its counter. The test compares its value.
- The caller `0x2bf2ed0` and what it does with the trades: `RE-007-node115-i3916-risk-step`.
