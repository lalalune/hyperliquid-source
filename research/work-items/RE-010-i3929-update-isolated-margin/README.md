# `updateIsolatedMargin` of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-010-node115-margin-handlers`](../RE-010-node115-margin-handlers/README.md)
recovered the handler up to the call of `0x2c2d6f0`. This packet reads what follows, and
implements it.

## Observed in the target

**The handler.** `0x25c0200` resolves the asset as `updateLeverage` does, and then refuses an
amount of `0x0ccccccccccccccc` or more on either side of 0 with `0x154`. It does not read `isBuy`.

**The way to the gate.** `0x2c2d6f0` reads the mode of the account at `+0x3c`. Modes 0 and 1 go
to the gate `0x447d1d0` directly. The calls of other modes were not read.

**The gate.** Its checks follow in this order:

| Check | Tag |
| --- | --- |
| The account has a row | `0x4b` |
| The amount is not 0 | `0x4c` |
| An amount below 0 is not for a market with isolated margin only | `0x51` |
| The amount is at most what `0x446bdd0` lets out of the balance | `0x4e` |

**The writer.** `0x4202460` finds the position. Without one it first makes one of size 0, with
cross margin and the leverage of the first tier, at most 20, or 3 without tiers (`0x420adb0`).
That one stays, although a size of 0 is `0x4d`. A cross position is `0x50`.

Then it tries the move on a copy of the account: the position gets the amount (`0xc3` if that
overflows) and the balance loses it (`0xc4`). If the amount is below 0, `0x3beb700` has to find
no less than 0 left in the copy of this position, or it is `0x4f`. The margin is that of its
leverage, or of the byte at `+0x509` if that is lower. That is the cap for withdrawals too. At last the
account itself changes in the same way.

So adding to a position needs no margin there, and taking out stops at the initial margin.

## In `hl-node`

`isolated_margin.rs` runs the reconstructed dispatcher, then these steps on the exchange state
that orders use. The stored state has no new field: the balance of a position is part of the
terms of trades, and the first leverage goes where `updateLeverage` puts its own.

## Limits

- Markets have no mark for isolated margin only, so `0x51` never occurs.
  `topUpIsolatedOnlyMargin`, which is for such markets, is still refused with the block.
- Accounts have no mode here, and are taken for mode 0.
- Without the terms of trades there are no positions, and each request ends in a tag.
- The account set at `+0x128`, the sizes at `+0xf0` and the hook `0x4206f70` are not reproduced. The
  size does not change here.
- No signed block reaches an open isolated position in the tests. There is no private key, so each
  action has another signer. Those cases call the function that a block calls, and go through the
  stored form before each step.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks 66 anchors in the target, and that each rejects a
changed byte. Before this change a block with the action was refused, which the test of a signed block
still shows for a state without a market. The amounts in the tests are worked out by hand, with both
sides of each limit to a unit of 10^-6 USD.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 24 deliberate
faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-update-isolated-margin/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test leverage
```
