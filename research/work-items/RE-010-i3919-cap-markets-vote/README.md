# RE-010 #3919: the vote that sets the main DEX's markets at their open interest cap

Question: which governance vote writes the set at `+0x3d0` of the main DEX, what does it accept, and what do blocks do with
the set?

- Component ID: `exchange` (#3919).
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: the commit that adds this packet. The rig comes from
  [`RE-011-i3917-bridge-switch-votes`](../RE-011-i3917-bridge-switch-votes/README.md).
- Claim status: the table is observed by interpreting the target bytes with `tools/x86_115.py`. The binary is never run.
- Scope included: word 30 (`l`) of a selected global vote, from the entry of each of the three handlers to its return.
- Scope excluded: how a vote is selected (`RE-010-node115-exchange-global-vote`), the state file, votes on indexed
  outcomes that exist. No gate is requested.

## Observations

| | `0x28cd7a0` | `0x538cd30` | `0x5397b50` |
| --- | --- | --- | --- |
| jump table | `0x5fc024` | `0x92246c` | `0x9226b4` |
| arm of word 30 | `0x28cf7b7` | `0x538eddb` | `0x5399bfb` |
| DEX registry in the exchange | `+0x7c0` | `+0x7c0` | `+0x1330` |

The payload is a B-tree set of `u32` asset IDs, as on the wire ([`RE-005-vote-l-511b3a0`](../RE-005-vote-l-511b3a0/README.md)).

1. More than 10,000 entries: `0x158` (`0x24a44b0`).
2. The entries are resolved in ascending order by `0x46aac00`. The first refusal is the answer, and nothing is stored.

   | ID on the wire | Meaning | Answer |
   | --- | --- | --- |
   | 0 to 9,999 | market of the main DEX | `0x64` if it does not exist |
   | 10,000 to 109,999 | spot pair | `0x174` if it exists, else `0x195` |
   | 110,000 to 99,999,999 | market `ID - 100,000` | `0x64` if it does not exist, `0x65` if a created DEX has it |
   | from 100,000,000 | indexed outcome | `0x195` if it does not exist |

   `0x64` and `0x65` come with the market number in the word at `+8`, for example 10,000 for ID 110,000.
3. Success (`0x1a2`) replaces the set at `+0x3d0` of the main row. The old members do not stay. An empty vote empties it.

[oracle.tsv](oracle.tsv) has 58 votes. The three handlers give the same rows, and the rest of the exchange state in the
rig is the same before and after. Otherwise the run stops.

Control: each of the 36 conditional jumps in the arm of `0x28cd7a0` and in the two functions was turned around. 29 change
a row. The other seven:

- `0x24a44d3`, `0x24a4551` and `0x28d5c4c` free a tree. The table does not record what is freed.
- `0x28cf9f3` and `0x28cfa15` are in the search for the place of a new member. Members come in ascending order, so the
  place is always the end.
- `0x46aac8c` and `0x46aacb0` check the ID of a stored outcome for overflow. No case has an outcome.

## Inferences

- The voters need more than two thirds of the stake and no listed address: `l` is one of the words with minimum 0 at
  `0x2bf03e3` (`RE-010-node115-exchange-global-vote`).
- Two votes with the same assets in another order are one proposal, because the proposal is a set.
- The step `cancel_aggressive_orders_at_oi_cap` reads this set
  ([`RE-008-i3919-begin-block-active-run`](../RE-008-i3919-begin-block-active-run/README.md)). So does the check of a new
  order, with status 11 or 12 (`RE-010-node115-exchange-perp-caps`).
- The period of that step, `cancel_aggressive_orders_at_open_interest_cap_guard`, comes from the state file
  (`0x3c2e860`). No constant for it was found.

## Rust

- `exchange::global_actions::markets_at_cap` has the checks, and `Exchange::apply_global` applies `l`. `GlobalVotes` sorts
  the assets of `l` before it compares proposals.
- `src/exchange/tests/cap_markets_vote_115.rs` replays all 58 rows with equal status, detail and set.
- `hl-node`: blocks take the vote. The set and the guard of the cancels are stored in a new last section of the state, so
  older files still load. `begin_block` cancels the aggressive orders between funding and due deadlines.
- `src/hl-node/src/block_actions/tests/begin_block_active.rs` now also compares the seven runs of the target with the cap
  step and without trigger orders. `tests/cap_markets_vote.rs` there and `engine/deployment_tests.rs` run the vote in blocks.

## Unknowns and limits

- The period of the guard. `hl-node` starts with 0, which means no cancels, until the operator state gives one.
- An indexed outcome that exists. `Exchange::apply_global` answers `Unsupported` if there is any outcome and the vote has
  an ID from 100,000,000. `hl-node` has no outcomes.
- Runs with trigger orders are not compared in `hl-node`. In the target they stay.
- `/info` `perpsAtOpenInterestCap` still answers `[]` for the main DEX (#11361).
- No gate changes and no byte window.

## Reproduce

From the repository root, offline, no side effects:

```sh
python3 -B research/work-items/RE-010-i3919-cap-markets-vote/verify.py    # about 30 seconds
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test cap_markets_vote_115
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib cap_markets_vote
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib begin_block_active
(cd research/work-items/RE-010-i3919-cap-markets-vote && sha256sum -c MANIFEST.sha256)
```
