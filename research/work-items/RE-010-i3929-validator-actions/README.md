# `CValidatorAction` of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-010-node115-validator-register-self-delegation`](../RE-010-node115-validator-register-self-delegation/README.md),
[`RE-010-node115-validator-registration-rows`](../RE-010-node115-validator-registration-rows/README.md)
and [`RE-008-node115-staking-crate-map`](../RE-008-node115-staking-crate-map/README.md)
recovered the rules, and `node115-staking` has them. This packet reads the parts of the
action's entry that they left out, and runs the action in `hl-node`.

## Observed in the target

`0x2c0f350` makes two admission checks and calls `0x2c77640`.

**Unregister.** The entry compares the form of the action with 2 at `0x2c7766b`, and returns
`0x92` from `0x2c77671`. This comes before the list of admitted addresses and before any other
read of the state. So this action cannot unregister a validator. The rule for it in
`0x3c3d480`, which gives `0x144` when stake is left, is not reached from here. The slot of
`0x3c3d480` is called from two other places, `0x560fe0c` and `0x561037c`, which were not read.

**A change.** The order is: the list of admitted addresses (`0x98`), then for a new signer the
current one from `0x3c3f5a0` and the rule of `0x3c377b0` (`0x155`), then a new address on a
`Local` chain (`0x92`), and then `0x3c3d480`.

**Two lists of addresses.** `0x3c3a700` takes those that may have a private IP from
`0x46f3fc0`. `0x3c377b0`, which decides if a signer may be replaced, has another list for
Mainnet, with one address more. Elsewhere both are the same. `Local` has none, and #115 stops
there with `invalid chain`.

**The jail.** A flag of the action, `unjailed` by elimination, keeps `0x3c35a10` from jailing
the signer of a new validator, or of one that states an address.

## In `hl-node`

`validators.rs` decodes the action and runs it on the reconstructed rules. A registration
with stake moves it from the free stake of the withdrawal queue. A changed profile reaches
`tokenDelegate`, which is refused with `0x10c` if the profile takes no stake. Profiles, the
list of admitted addresses, the waiting times, jails and retired signers are a new last section
of `ledgers.bin`, and so are in the local state root. Files without it are read as before.

## Limits

- As for `tokenDelegate`, the state needs an epoch, or the block is refused. No action here
  sets it, or the list of admitted addresses. Only tests do, so a node started from the
  command line still refuses the action.
- #115 notes the last epoch in its history when a signer is retired. `hl-node` has no history
  and stores no number.
- On a `Local` chain, every change by a registered validator refuses the block, also where
  #115 gives a tag before it needs the list. Nobody can register there.
- The two admission checks and the set of blocked accounts (`0x120`) are missing.
- Jails have no effect on blocks here, which have no quorum.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. Before this change `plan` had no arm for the action, which refuses the
block. `a_registered_validator_takes_stake_after_a_restart` still sees that refusal in a state
without an epoch, then runs the same block with one.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 21
deliberate faults in the source that each fail a test. One of them, a time map stored twice in
place of another, passed at first. The round trip of the ledgers now compares this state.

```
python3 research/work-items/RE-010-i3929-validator-actions/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test staking_actions --test validator_actions
```
