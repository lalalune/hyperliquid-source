# RE-007 (`#3916`): the takeover step `0x2c300a0` on node #115

- Component ID: risk
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: what do the callers of the backstop takeover `0x4473d10` do with its result?
- Claim status: observations from interpreting the target's bytes; a Rust function compared on every case. Names are
  inferred.
- Included: `0x2c300a0` (6,254 B) whole with the takeover, and its copies `0x5570660` and `0x5571e70`. Excluded: the bodies
  of the cancel, drain, fill and ledger callees, byte identity, any network or live state. No progress gate is requested
  and no byte window is registered.

## Reproduce

From the repository root, with the pinned `artifacts/node/115/hl-node` present. The binary is read, never executed.

```sh
python3 research/work-items/RE-007-node115-i3916-takeover-step/verify.py --twins --controls
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test takeover_step_115
```

`trading.py` lays out the exchange around the clearinghouse of `RE-007-node115-i3916-backstop-takeover` and records five
callees with their arguments: cancel `0x23e33b0`, drain `0x2419810`, fill `0x276d4d0`, ledger row `0x3fbb2a0` and the context
of an event `0x421dc00`. `step_cases.py` makes 398 cases; `vectors.txt` has one line each, `name|input|result`.

## Observations

1. The takeover's error is returned unchanged; nothing else happens.
2. For each liquidator's record, in address order, the account gets one row of ledger kind 10: `"Cross"` or `"Isolated"`,
   the notional and the account value divided by 10^6, and the coins with sizes divided by 10 to the asset's decimals.
3. Then its orders are cancelled with reason 13. For an isolated takeover this is one book. For a cross takeover it is every
   book of the DEX, except those of assets in which the account still has an isolated position with size.
4. Then come the fills. A record takes one number from exchange `+0x38` for each of its positions, also for one without
   size, which gets no fill. The liquidator is the counterparty.
5. The price of a fill is not the mark. The position's share of the account value (its part of the record's notional, in
   `f64`, truncated) comes off its notional, and the rest is divided by the size, rounded down. So if the account still has
   value, a long is filled lower than the mark and a short higher; below zero it is the other way round. A long's remainder
   is at least 1, a short's at most −1, and the price is at least 1.
6. Price times size above 2^63 − 2 panics at `impl_trading.rs:903:14`, after the takeover, the ledger row and the
   cancellations.
7. The size "before the fill" of each side is worked out backwards: the size after the whole takeover less this fill.
8. Both copies give the same 398 results. `0x5570660` keeps its exchange fields from `+0x7c0` on `0xb70` higher and also calls
   `0x50fc360` once a record if a sink at `+0x11b0` is set. The cases leave the sink out.

The caller `0x2bf7276` in the periodic risk step `0x2bf2ed0` is interpreted in `RE-007-node115-i3916-risk-step`: named DEXs only,
with the DEX's own address as the liquidator. Read, not interpreted: the other caller `0x262ae09`, in the handler `0x262aa00`,
refuses an address that is not in the set at `+0x41e8` (`allowed_liquidators`) with error `0x24`. It always passes DEX index 0
(`0x262ae01`), so of the two callers only this one takes over accounts of the main DEX.

## Implementation and comparison

`exchange::takeover_step::takeover_step` calls `clearinghouse::backstop_takeover` and returns the records, the assets whose
orders are cancelled and the fills; `liquidation_update` gives the ledger row. `src/exchange/tests/takeover_step_115.rs`
compares every field, both counters and the clearinghouse left behind: 398 of 398 equal.

Controls (`offline.log`):

- Target: each of the 68 conditional branches of `0x2c300a0` that the cases reach is inverted in turn. 58 are noticed: 48
  change a result, 10 stop the interpreter. Ten change nothing: eight only decide whether memory is freed, and
  `0x2c30d4c` and `0x2c30d56` are range checks before a clamp that gives the same value. The same procedure on unmodified bytes
  notices nothing.
- Model: ten single edits of the Rust code each make the replay fail.

## Limits

- 793 of the 1,176 instructions are reached. Most of the others are B-tree forms of the maps and unwinding.
- What the recorded callees do with their arguments is outside this packet. Next question: what the handler `0x262aa00` lets
  an allowed liquidator choose.
