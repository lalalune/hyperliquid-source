# Staking withdrawals in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.

`RE-008-node115-staking-withdrawal-queue` left open what happens to a withdrawal after
it leaves the staking queue. This packet answers that.

## Observed in the target

**Payout.** The begin-block work at `0x54b66b0` takes the due rows from the queue
(`0x3c3b790`) with the clock of the state. For each one it adds the amount to the spot
balance of the native token (`0x3bfa910`). Without a native token it skips all of this
(`0x54bc798`). The other two callers of the drain (`0x2be5898`, `0x54b0132`) start
the same way.

**When.** `0x5483850` divides the block time in milliseconds by the period at +0x4198
and does the begin-block work only if the result is larger than the one at +0x41a0.
This pair is the state field `begin_block_logic_guard`. Every place found that sets it
copies it from other state. No default period was found.

**Entry value.** The credit also raises the entry value of the balance if `0x3bf61d0`
finds a price. A token that is in no spot pair has none (`0x3bf640f`).

**Native token.** Registering a token named `HYPE` fails with `0xee`, "Native token
already exists", if +0x80 holds one (`0x2c51f41`). Inferred from that: the token with
this name is the native one.

**`cWithdraw`.** `0x2c16460` and `0x2c697a0` refuse in this order: `0x154` for an
amount from `0x0ccccccccccccccc`, `0x10a` without a native token, `0x31` for 0, `0x141`
for a lock, `0x142` for too small a balance, `0x143` for a sixth row.

## In `hl-node`

- A block can carry `cWithdraw`, with these results.
- The begin-block work runs before the actions of a block, on the same condition, and
  pays out what is due. The period and the last bucket are in `ledgers.bin`. Files
  without them are read as before.
- The period has to be set in the state. Until then a block with `cWithdraw` is
  refused, because the withdrawal would never be paid.

## Limits

- `hl-node` has no spot pairs, so the entry value never changes.
- It has no delegations, deployments or validators. Their stake requirements, which
  #115 adds to the amount, are therefore 0.
- It has no action that sets a long-term lock. The `0x141` case has a unit test in
  `block_actions.rs`.
- The begin-block work does nothing else here. In particular it does not advance TWAP
  orders, which `hl-node` stores.
- Blocks with opaque payloads carry no time and pay nothing out.

## Checks

```
python3 research/work-items/RE-010-i3929-staking-withdrawal/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test staking_actions
```

`offline.log` has their output, and eleven deliberate faults in the source that each
fail a test.
