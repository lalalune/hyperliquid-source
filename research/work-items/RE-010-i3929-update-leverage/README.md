# `updateLeverage` of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-007-node115-update-leverage-margin-gate`](../RE-007-node115-update-leverage-margin-gate/README.md)
recovered the gate and its writer, but had no implementation. This packet reads the way to
the gate, and implements the part that an account without a position reaches.

## Observed in the target

**The market.** The handler `0x25bfd90` resolves the asset with `0x46aac00`. A number
without a perpetual market is `0x64`, and one without a spot pair `0x195`. A spot market is
`0x174`.

**The way to the gate.** `0x2c2cf50` reads the mode of the account at `+0x3c`. Modes 0 and 1
go to the gate `0x447c7d0` directly (`0x2c2d172`). For other modes there can be calls
before and after it (`0x2a88af0`, `0x2a83ef0`), which were not read for this packet.

**The gate.** The largest leverage is that of the first tier of the margin table, or 3 if
the table has no tiers. More is `0x46`. Then the gate reads the size of the position. If it
is 0, it skips all further checks (`0x447ca2f`): the switch between cross and isolated, the
tier of the position, and both checks of the margin. So an account can lower its leverage
until its resting orders hold more than its balance.

**The writer.** `0x4203000` makes a position of size 0 if there is none, and stores the
margin table, the mode and the leverage in it. The account gets a row if it had none. If the
leverage is new, `0x44831a0` changes the margin that resting orders hold.

**Zero.** A leverage of 0 cannot be decoded, so it is no rejected action.

## In `hl-node`

`leverage.rs` runs the reconstructed dispatcher, then the steps above on the exchange state
that orders use. Orders before this change always had the default leverage, which is the first
tier but at most 20. The choice of an account is a new last section of `ledgers.bin`. It is
left out when empty, so earlier checkpoints are read as before.

## Limits

- An account with a position refuses the block. No trade runs in a block, so there is none.
  The margin checks of the gate (`0x48`, `0x49`, `0x4a`, `0x52`, `0x53`) are not implemented.
- Markets have no mark for isolated margin only, so `0x47` never occurs.
- Accounts have no mode here, and are taken for mode 0.
- `0x4203000` also adds the account to the set at `+0x128` and a zero to the sizes at `+0xf0`.
  Neither is stored.
- The order checks divide by the byte at `+0x509` for each cross position, also for one of
  size 0. It is not stored. 255 stands for it, which gives the same result for that size.
- `/info` does not report the choice. The #115 form of `activeAssetData` is not recovered.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. Before this change `plan` had no arm for `updateLeverage`, which
refuses the block.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-update-leverage/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test leverage --test perp_orders
```
