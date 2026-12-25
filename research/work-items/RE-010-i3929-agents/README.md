# Agents in node #115, and in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-010-node115-agent-approval`](../RE-010-node115-agent-approval/README.md) recovered
`approveAgent`, and [`staking-admission-gate-115`](../staking-admission-gate-115/README.md)
the classes of actions. This packet puts the lookup of a signer in its place in a block,
and reads when an agent stops to act.

## Observed in the target

**Who an action is for.** `0x4d907c0` takes the class of the action from `0x79dd60`. An
action of class 3, such as an order or a cancel, goes to `0x55fedb0`. A key in
`agent_to_user` (`+0x3b80`) acts for its owner. Any other key has to have a perpetual or a
spot account, and acts for itself. If not, the result is `0x5b`. Class 2 is for actions
signed as typed data, such as `usdSend`. They are always for the key that signed.

**When.** `0x5a04e40` applies a block. It does the begin-block work at `0x5a04fe9`, and
looks up the signers of all actions at `0x5a052ed`. The actions run after that. So an agent
cannot act in the block that approves it.

**Nonces.** The row of an action has the account at `+3` and the key that signed at `+0x2b`
(`0x59222bf`, `0x59222db`). `0x54848e0` takes the nonces of the key and the usage of the
account.

**The end of an agent.** The lookup does not read the time up to which an agent is valid.
The begin-block work does. `0x3be8660` removes keys that are due from `agent_to_user`, and
also their nonces if the key has no usage of its own. Then, if the hour of the clock has
changed since the last block, `0x3be7fc0` finds the agents that have expired and makes them
due in six seconds. Both clocks are set back by 10 seconds before that comparison. So an
expired agent acts until the next full hour and a little longer.

**How many have a name.** `0x2c75620` adds the volume of the owner (`0x2c75f2f`) and of its
sub-accounts (`0x2c75f4f`), in units of 0.01 USD. From 100,000 USD on the owner may have
20 more named agents than the first three, and two more for each 100,000,000 USD, for at
most 70 times. The writer takes the number in `r9`, as in
[`account-allowance`](../RE-001-node115-agent-erase-source/account-allowance/README.md).

## In `hl-node`

Blocks can carry `approveAgent`, and the signer of each action is looked up as above.
Before, every key was taken for an account, so an order by an agent would have been an order
of the agent. The nonces and the usage were both kept for the signer. A comment in
`block_actions.rs` had the two the wrong way around, which made no difference without agents.

`agents.rs` joins the rules of `node115-agent-erase-state` to the ledgers. The agents are a
new last section of `ledgers.bin`. It is left out when empty, so earlier checkpoints are
read as before.

The volume is that of the trades in blocks and of sub-accounts. Before blocks had trades, it
was always 0.

The reply to `extraAgents` in `/info` has the fields and the order of `0x294a930`, which the
`info-api` crate had already recovered. Agents that expired are in it until they are swept.

Existing tests signed with keys that have no account. Those keys now get an empty spot
balance first. What the tests expect is unchanged.

## Limits

- An action of class 2 by a key that is no account is still admitted. #115 refuses it with
  `0x36` unless one of three tables has the key (`0x5484b5c`). They are not stored.
- Also not stored are accounts with several signers (`0x124`) and the list behind
  `0x55ffa50` (`0x81`). [`RE-010-i11358-signer-guards`](../RE-010-i11358-signer-guards/README.md)
  names both: `multi_sig_tracker`, and the field `ta2` of `SpotMeta`.
- The sweep in #115 also removes the agents of owners that `0x4e37630` does not return, and
  nonces older than two days. Neither is done here. The window check refuses such nonces.
- `approveAgent` refuses the block if the state has no begin-block period, because an agent
  would then never expire. It also does so on the local chain for a named agent with a key,
  where #115 panics (`0x2c75c73`, `0x46f401e`).
- `/info` reports only the agents with a name, as `extraAgents`.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. Before this change `plan` had no arm for `approveAgent`, which
refuses the block.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-agents/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test agents --test block_actions
```
