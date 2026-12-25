# RE-007 (`#3916`): auto-deleveraging and backstop in the risk step `0x2bf2ed0` on node #115

- Component ID: risk
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: what gives auto-deleveraging `0x446c200` its prices, its accounts and the set it closes at once, and what happens
  to its trades? When does the step use the backstop takeover `0x2c300a0`?
- Claim status: observations from interpreting the target's bytes; a Rust function compared on every case. Names are
  inferred, except those of checkpoint fields, which `RE-008-abci-state-fields-115` ties to their offsets.
- Included, first part: `0x2bf2ed0..0x2bf3fac` and the same part of the copies `0x54d57b0` (to `0x54d68f2`) and `0x54cfa90` (to `0x54d0bda`),
  with the account scan `0x4479a20`, the price copy `0x2cd8720`, `0x446c200`, its distributor `0x4479590` and the credit
  `0x4477930`, all interpreted. Second part: `0x2bf6d66..0x2bf73e0` with the scan and the whole of `0x2c300a0`, and the same
  part of the copies (`0x54d9866`, `0x54d3ba6`) with their own takeovers `0x5571e70` and `0x5570660`. Excluded: the rest of `0x2bf2ed0`, how new marks are computed (`0x447ab80`, `0x274f9d0`), the
  bodies of the cancel, drain and fill callees, byte identity, any network or live state. No progress gate is requested and
  no byte window is registered.

## Reproduce

From the repository root, with the pinned `artifacts/node/115/hl-node` present. The binary is read, never executed.

```sh
python3 research/work-items/RE-007-node115-i3916-risk-step/verify.py --twins --controls
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test risk_step_115 --test named_dex_backstop_115
```

`risk.py` combines the exchange of `RE-007-node115-i3916-takeover-step` with the clearinghouse and distributor of
`RE-007-node115-i3916-adl-distribution`. The refresh `0x274f9d0` is replaced by one that installs the case's new marks. Cancel
`0x23e33b0`, drain `0x2419810`, fill `0x276d4d0`, `0x447ab80` and the status copy `0x2ceb900` are recorded with their arguments.
`vectors.txt` has 379 lines `name|input|result`; `risk_cases.py` also checks the order of all recorded calls in every case.

`backstop.py` runs the function's own prologue up to `0x2bf2f4b` and goes on at `0x2bf6d66`. It sets what the skipped part leaves
there: the DEX, the exchange and the set of accounts at `rsp+0x130`. `backstop-vectors.txt` has 326 lines.

## Observations: deleveraging

1. **A named DEX is refused with error `0x7c`** if less than 2.5 s have passed since the time at clearinghouse `+0x4fc`. At
   exactly 2.5 s it goes on. The main DEX has no such limit. The byte argument in `r8` leaves that time as it is.
2. **Shortfalls are found at the new marks and closed at the old ones.** The oracle is copied before the refresh, and the copy
   is what `0x446c200` gets as its trade prices.
3. **Whom it checks:** the active accounts whose cross margin or any isolated margin is below maintenance (requirement 2) at
   the new marks. With the byte at clearinghouse `+0x140` it is all accounts.
4. **Whom it closes at once:** the set at exchange `+0x41e8`, the checkpoint's `allowed_liquidators`. A shortfall of one of
   these is closed whatever the others add up to.
5. If there was any trade, the word at `+0xb70` goes up by one, not once a trade.
6. The trades become fills in the order of asset and side, with 1 in `r8`, where the backstop takeover passes 0. The closed
   account's side is 1 for cross and 2 for isolated, the counterparty's is 4. After all fills there is one drain.
7. Then, asset by asset, every order of the closed accounts in that asset is cancelled with reason 13, with one drain an
   asset. The counterparties' orders stay.
8. The case `least case, the route is closed second` of `RE-007-node115-i3916-adl-distribution` gives the same double count
   here: 270 on the fee counter for 180 collected from trades.
9. Both copies give the same 379 results. `0x54cfa90` keeps its exchange fields from `+0x7c0` on `0xb70` higher.

## Observations: backstop

1. It runs for a named DEX only, and only if the byte at exchange `+0x3850` is 0. In the checkpoint this is `hil.m`, with the
   values `e`, `x`, `d` for 0, 1, 2. With 1 the step goes straight to the sales of the DEX account's positions, with 2 it does
   neither. On the main DEX the byte does not matter.
2. The accounts below backstop margin (requirement 3) among the given ones are listed once, by address and then with the cross
   account before the isolated assets. Each row is one call of `0x2c300a0`.
3. The only liquidator is the DEX's own address: `0x40`, eleven zero bytes, the DEX index in eight bytes, big-endian. It is
   never taken over itself.
4. A row of an asset that only allows isolated margin is passed over.
5. An error of the takeover is dropped and the next row follows. Seen here: 34 (the liquidator has isolated margin there) and
   35 (it is below zero itself).
6. Both copies give the same 326 results.

## Implementation and comparison

`exchange::risk_step::deleverage_step` joins `clearinghouse::auto_deleverage` to `exchange::perp_distribution` in this order. It
is the first caller of `auto_deleverage` in `src/exchange`. `accounts_below_maintenance` shares its test of one account with
the backstop takeover. `src/exchange/tests/risk_step_115.rs` compares the accounts found, fills with their sides,
cancellations, payments, counters and the clearinghouse left behind: 379 of 379 equal.

`exchange::takeover_step::named_dex_backstop` is the second part. `src/exchange/tests/named_dex_backstop_115.rs` compares each
call, its ledger rows, cancellations, fills and error, and the state left behind: 326 of 326 equal.

Controls (`offline.log`):

- Target: every conditional branch that the cases reach in the two parts of `0x2bf2ed0` is inverted in turn. The same
  procedure on unmodified bytes notices nothing.
  - First part: 35 of 45 are noticed, 23 by another result and 12 by a stop. Of the other ten, nine only decide whether
    memory is freed. `0x2bf3386` is about the seconds since the last update, which only later code uses.
  - Second part: 19 of 24 are noticed, 13 by another result and 6 by a stop. `0x2bf7285` and `0x2bf7292` only decide what is
    freed. `0x2bf7098`, `0x2bf70c9` and `0x2bf70d0` find the place of an account in a set that only later code uses.
- Model: ten single edits of the first Rust function and seven of the second each make its replay fail.

## Limits

- 633 of the 752 instructions of the first part and 240 of the 272 of the second are reached. The callees' reach is in the
  packets named above.
- The refresh is a stand-in, so this says when new marks arrive and not what they are.
- The accounts given to the second part are inputs here. They are those that the market liquidations found
  (`RE-007-node115-i3916-market-liquidation`).
- Nothing in `src/exchange` calls the two functions yet: the crate's `Exchange` does not hold a `PerpClearinghouseState`.
- Read, not interpreted, between the two parts: open interest and prices, and trigger orders for each book. The market
  liquidations after them are in the packet named above.
