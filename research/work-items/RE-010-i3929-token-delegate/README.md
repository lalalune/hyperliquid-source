# `tokenDelegate` of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-008-node115-staking-delegation`](../RE-008-node115-staking-delegation/README.md),
[`RE-010-node115-token-delegate-lock-deadline`](../RE-010-node115-token-delegate-lock-deadline/README.md)
and [`RE-010-node115-delegate-commit`](../RE-010-node115-delegate-commit/README.md) recovered
the rules, and `node115-staking` has them. This packet reads the order of the refusals in the
wrapper and what delegated stake means for `cWithdraw`, and runs both in `hl-node`.

## Observed in the target

**The wrapper.** `0x2c060b0` makes two admission checks, then refuses an amount from
`0x0ccccccccccccccc` with `0x154`, and only then calls `0x2c68bb0`. That gives `0x10a` without
a native token, `0x33` for 0, and then goes to the ledger at `0x3c34fd0`.

**A validator's own stake.** To take it back, the minimum at `+0x1090` has to stay for 365.25
days after the registration. For the addresses in the list of `0x46f40b0` it always has to.

**`cWithdraw`.** `0x3c3bda0` compares the amount, with the stake that the account is required
to keep, with the result of `0x3c3bf50`: free and delegated stake together, less what is
queued, but at least 0. If the sum overflows there is no result, which counts as 0. Too little
is `0x142`. The queue at `0x36cb770` comes after that and looks only at the free stake. So if
five rows leave too little free stake, the result is `0x143` when delegated stake makes up for
it, and `0x142` when there is none.

## In `hl-node`

`delegation.rs` runs the action on the reconstructed rules. The free stake stays in the
withdrawal queue, which is lent to them for the call. Validators, delegations, the epoch and
both minimums are a new last section of `ledgers.bin`, so they are in the local state root.
Files without it are read as before. `cWithdraw` counts delegated stake as above.
`delegatorSummary` and `delegations` in `/info` have a new field `delegated`. Their shape is
local.

## Limits

- The action needs an epoch in the state, or the block is refused. No action here registers a
  validator or advances the epoch. Both are set through `NodeEngine::delegations_mut`, which
  only tests do, so a node started from the command line still refuses the action.
- The two admission checks and the set of blocked accounts at `+0xb78` (`0x120`) are missing.
- #115 stops with `invalid chain` when it needs the list of addresses on a `Local` chain. Here
  the block is refused.
- If the stake of a validator overflows, #115 reports it and the action succeeds. Here the
  block is refused.
- If the delegations of one user overflow when added, #115 counts them as 0 in `cWithdraw`.
  Here the sum stops at the largest value, which gives `0x142` with any free stake.
- Required stake is 0 here, as before.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. Before this change `plan` had no arm for the action, which refuses the
block. `delegated_stake_survives_a_restart` still sees that refusal in a state without an
epoch, then runs the same block with one.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 17
deliberate faults in the source that each fail a test. One of them, a list of addresses that
is not cleared, passed at first. The test that now fails was extended for it.

```
python3 research/work-items/RE-010-i3929-token-delegate/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test staking_actions
```
