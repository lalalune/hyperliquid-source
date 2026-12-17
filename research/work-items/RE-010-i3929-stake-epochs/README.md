# The stake epochs of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.

`tokenDelegate` and a registration with stake need the current epoch. Until now only tests
could put one in the state of `hl-node`. In #115 it comes from a history of stakes that blocks
write. [`RE-008-node115-staking-crate-map`](../RE-008-node115-staking-crate-map/README.md)
recovered how that history stores, drops and finds rows, and `node115-staking` has the rules.
[`RE-008-alt-epoch-records`](../RE-008-alt-epoch-records/README.md) has the names of its fields.
This packet reads when blocks use it, and does the same in `hl-node`.

## Observed in the target

Offsets are from `c_staking`, which is at `+0xd88` of the state.

| Field of `EpochTracker` | Offset | Use |
| --- | --- | --- |
| `epoch_values` | `+0x48` | The rows, each with its round. The anchor is at `+0x68` |
| `period` | `+0x70` | Rounds from one row to the next |
| `n_keep` | `+0x78` | How many rows stay |
| `current_round` | `+0x80` | The clock of the lookup |

**Before the actions.** `begin_block` writes the round of the block to the state at `0x54838f1`
and to `current_round` at `0x54838f5`.

**In an action.** `tokenDelegate` looks up the row for `current_round` at `0x3c35145`. The round
of that row is the epoch. Without a row the result is `0x9b`.

**After the actions.** `end_block` calls the staking work `0x3c3f780` at `0x548994c`. A row is due
if there is none, or if the round has reached the last row plus `period`, which stops at the
largest number (`0x3c3fc5f`). The row is a copy of the stakes at that time, so it has what the
actions of this block did. Then the same lookup gives the epoch, and signers that were retired
before it are forgotten.

**The anchor.** `0x3c12800` sets it to the round of the state. The same function adds one to the
version of the hard fork at `0x3c128e2`, and has one caller, `0x2b41f2d`. So it is the load for a
hard fork, and not that of a restart.

**No default.** The decoder of #115 does not take a `period` of 0. A scan for code that stores
`period` and `n_keep` next to each other as constants found none for this structure. They are
taken here as part of a state. The scan covers plain stores only, so it does not prove that
no constructor exists.

## In `hl-node`

`epochs.rs` has the tracker. Each block sets the clock before its actions, and adds a row and
forgets signers after them, also if it has no actions. A refused block changes nothing.
`tokenDelegate` and `CValidatorAction` read the history, and a retired signer now gets the round
of the last row. The tracker is a new last section of `ledgers.bin`, and so is in the local state
root. Files without it are read as before, and keep their root.

In the block that writes the first row there is no epoch yet. A `tokenDelegate` there gets `0x9b`.
A registration stands, but without its stake.

## Limits

- `period`, `n_keep`, the anchor and the limit of validators have to be in the state. Without a
  period, blocks with these two actions are refused. Only tests set it, so a node started from
  the command line still refuses them.
- `0x3c3f780` first pays rewards and lets stakes decay. This is missing, so the stakes of a row
  are those that the actions left.
- A row in #115 has a second collection, from `+0x30`, which is not read here.
- `hl-node` has no hard fork load, so nothing moves the anchor.
- `current_epoch` of `node115-staking` is still stored with the delegations, but not used.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. `epochs_go_on_after_a_restart` delegates in three epochs, and compares
a restarted node with one that went on. In it, a block that an action refuses comes after the
clock was set, and the clock goes back.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 21
deliberate faults in the source that each fail a test. One of them, a row stored with the limit
of the tracker in place of its own, passed at first. A test now compares the decoded rows.

```
python3 research/work-items/RE-010-i3929-stake-epochs/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test staking_actions --test validator_actions --test epochs
```
