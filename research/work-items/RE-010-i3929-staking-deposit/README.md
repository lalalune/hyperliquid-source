# Signed `cDeposit` in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run. The target side was read before in
`RE-010-node115-staking-deposits`. This packet checks the order of the refusals again
and runs the action in `hl-node`.

## Observed in the target

`0x2c17820` handles the action, and `0x2c3d2e0` does the work:

1. `0x10a` without a native token, before the amount is read.
2. Two admission checks with the token as a key. For a token with a class, an account
   that is not known gives `0x36`, and one of the other class `0x1a0`.
3. An account class of 3 or more can need its balances prepared first.
4. `0x154` for an amount from `0x0ccccccccccccccc`, then `0x30` for 0.
5. `0x2d` if the hold and the amount together exceed the total of the spot balance.
6. `0x141` for a staking lock that has not passed. A past one is cleared.
7. `0xc3` if the stake would overflow.
8. The stake grows, and the spot total shrinks by the same amount. The hold stays.

## In `hl-node`

A block can carry `cDeposit`, with steps 1 and 4 to 8. With `cWithdraw`, a balance can
now go from spot to staking and back. A payout in a block comes before its actions.

## Limits

- `hl-node` stores no classes of tokens or accounts and no frozen accounts. Steps 2
  and 3 are not made, so `0x36`, `0x16e` and `0x1a0` cannot occur.
- It has no spot pairs, so there is no price and the entry value does not change.
- Nothing in `hl-node` puts a spot balance on hold or sets a lock. Unit tests in
  `block_actions.rs` set them directly.
- The second form of the deposit (action 91) is not run.

## Checks

```
python3 research/work-items/RE-010-i3929-staking-deposit/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test staking_actions
```

`offline.log` has their output, and ten deliberate faults in the source that each fail
a test.
