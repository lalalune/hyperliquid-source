# `CSignerAction` of node #115 in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-010-node115-signer-handler`](../RE-010-node115-signer-handler/README.md) and
[`RE-008-node115-staking-crate-map`](../RE-008-node115-staking-crate-map/README.md) recovered
the rules of the jail, and `node115-staking` has them. This packet reads how a block gets to
them and when votes run out, and runs the action in `hl-node`. It needs the
[epochs](../RE-010-i3929-stake-epochs/README.md), which came before it.

## Observed in the target

**Who signs.** The class of the action `0xc2` is 2, so any key may sign it. The key needs no
account. The entry `0x2c172e0` makes the admission checks with an address that it looks up, but
asks for the signer of a validator (`0x2c17624`) with the address that came in. If there is no
such signer, the result is `0x99`. Then `0x3c3c260` runs the action at the time of the block.

**When votes run out.** `0x54b66b0`, which pays out staking withdrawals at the start of a block,
calls `0x3c35fe0` after that, at `0x54bcae1`. The jump at `0x54bc798` goes there when there are no
payouts to make. The call drops votes against a signer if all their times have passed, then
deadlines and the times of release.

**Who decides.** This follows from the known rule for weights at `0x4224d7f`. #115 raises the
weight of the four validators of the chain until any three of them have just over two thirds,
also if they are not registered. So a vote needs three of them, however much stake the others
have.

## In `hl-node`

`signers.rs` decodes the action and runs it on the rules of `node115-staking`, with the stakes of
the epoch. Votes run out with the begin-block work that `hl-node` already does once in each
period. The state of the jail was already in `ledgers.bin`.

The text of a time must be the one that #115 writes, with 0, 3, 6 or 9 digits after the second
([`RE-005-node115-validator-wire`](../RE-005-node115-validator-wire/README.md)). #115 signs what
it writes, so another text has another signer there. `hl-node` refuses the block.

## Limits

- The state needs a period for its epochs, or the block is refused. Only tests set one, so a
  node started from the command line still refuses the action.
- The two admission checks (`0x2c202b0`, `0x2c206b0`) and the set of blocked accounts (`0x120`)
  are missing.
- `0xa0` carries a time in #115. The result here is the number only.
- On a `Local` chain an action of a signer refuses the block. #115 has no list of validators for
  that chain and stops when it needs one. It was not read if each form of the action does.
- The jail has no effect on consensus here.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. Before this change `plan` had no arm for the action, which refuses the
block. `votes_jail_a_signer_or_run_out` still sees that refusal in a state without epochs. Then
two signed votes are stored, and the node is restarted twice. A third vote one millisecond before
the end of the first two sends the signer to jail, and one at the end does not.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 13
deliberate faults in the source that each fail a test. Two passed at first: a later row in place
of that of the epoch, and another limit for a state without rows. A new test covers both.

```
python3 research/work-items/RE-010-i3929-signer-actions/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test signer_actions
```
