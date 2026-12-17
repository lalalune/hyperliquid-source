# Reply of node #115 to `clearinghouseState` in `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.

`hl-node` keeps balances and positions since
[`RE-010-i3929-perp-fills`](../RE-010-i3929-perp-fills/README.md), but answered this request with an
error. The formulas and the layout come from earlier work: the position at `0x2c7fd80` and `0x2f063f0` in
`src/info-api`, the totals at `0x3beb980`, and the JSON in `src/node115-position-integer`, which
Cargo cannot link.

## Observed in the target

`0x2b91f90` makes the reply. A user without an account gets the values of an empty one.

| Member | Source |
| --- | --- |
| `marginSummary` | `0x3beb980` with isolated positions, margin of the leverage |
| `crossMarginSummary` | the same without isolated positions |
| `crossMaintenanceMarginUsed` | the margin of a third call, with the maintenance margin |
| `withdrawable` | `0x446bdd0`, which also limits withdrawals |
| `liquidationPx` | `0x2f063f0`, from what the account or the isolated position has above its maintenance margin (`0x3beb700`) |

`0x2f13fb0` writes the reply and `0x2f06b30` a position. Their members come in the order of
the code, which `check.py` pins.

## In `hl-node`

`clearinghouse_state.rs` takes cash, positions, leverages, margin tables and mark prices from the
ledger. A value at which #115 would panic gives status 500. So does a name in `dex`, since
only the first DEX exists here, and it has no name. An engine without a market still answers that the
state is not loaded.

## Limits

- The text of the errors is local. #115 has tag `0x158` for a name of more than 100 bytes and
  `0x156` for an unknown one.
- `time` is the time of the last block with one, as in `exchangeStatus`.
- The word that `0x2c65980` adds for accounts with a class of their own is 0. `hl-node` has none.
- Margin tables with an ID below 50 are built into #115. Here a table has to be in the ledger.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the calls with their arguments and 20 member names in
the target, and that each rejects a changed byte. [`expected.py`](expected.py) calculates two replies
with exact fractions and without the formulas of the target: a liquidation price is where the equity is
the maintenance margin. The replies have long, short, cross and isolated positions, both tiers of a
table, funding, reserved margin and a name with a quote. `hl-node` gives the same text.
`a_position_is_answered_over_http_after_a_restart` trades in a block, restarts from the
checkpoint and asks over loopback HTTP. `a_position_holds_margin_against_a_withdrawal` withdraws
exactly what `withdrawable` says, and 0.000001 more is rejected.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 22 deliberate
faults in the source that each fail a test.

```
python3 research/work-items/RE-012-i3929-clearinghouse-state-reply/check.py
python3 research/work-items/RE-012-i3929-clearinghouse-state-reply/expected.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test trades --test info_state
```
