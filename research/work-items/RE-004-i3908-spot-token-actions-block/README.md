# RE-004 #3908: six more spotDeploy actions in signed blocks, and what a freeze set refuses

- Component ID: `assets` (issue #3908)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: composition in `hl-node` of functions that earlier packets compared with emulated #115
  bytes; three new facts read from the instructions at `0x2c55040`; 672 more emulated rows compared
- Scope included: `userGenesis`, `genesis`, `setFullName`, `enableFreezePrivilege`, `freezeUser` and
  `revokeFreezePrivilege` as signed actions of a block, their checkpoint, and `spotSend`,
  `subAccountSpotTransfer` and the two cancels where they read a freeze set, an outcome token or the switch
- Excluded: see "Not established". No gate change, no byte window registered.

## What #115 does

| Fact | Where | Read in |
|---|---|---|
| the rules of the six arms | `0x2948700` | [token switches](../RE-004-i3908-spot-token-switches/README.md), [genesis](../RE-004-i3908-spot-genesis/README.md), [user genesis](../RE-004-i3908-spot-user-genesis/README.md) |
| a frozen sender is refused with `0x16e` before the action's own code | `0x2c202b0` | [admission](../RE-010-node115-admission-freeze/README.md) |
| cancels name markets, and a market has both tokens of its pair | arms 3 and 4, `0x3c48920` | the same packet, `src/action-dispatch/src/selection.rs` |
| the order `0x108`, `0xed`, `0x1c`, `0x171`, `0x16e` of a send | `0x2bfd360` | [body checks](../RE-004-i3908-spot-send-body-checks/README.md) |

New here, from the loop at `0x2c55120` of `freezeUser`:

- it goes through the listed pairs of the token row (`+0x58`, count `+0x60`) and calls `0x23e3680` for the
  user in the book of each pair, with trigger orders (`edx` 1) and **reason 16** (`0x2c5518d`). A due
  `scheduleCancel` has reason 15 (`0x2be2408`);
- after each book, `0x2d34a60` takes the TWAPs of the user in that book;
- `0x23e3680` is the function that [the scheduled cancel](../RE-010-i3919-scheduled-cancel-spot-linked/README.md)
  ran from #115 bytes, so `hl-node` uses one function for both.

[verify.py](verify.py) checks these eight instructions in the pinned file.

## hl-node

- `spot_token_actions.rs` reads the six actions and lends the ledgers of a block to `DeployGate`.
- `SpotMarketInputs::frozen` has the freeze sets. The checkpoint has them in a section of their own, and only if
  there are any, so older checkpoints are read as before.
- A genesis changes the price at `+0x108` of the token's USDC books. That is the last price of a live book.
- `spot_send.rs` gives the dispatcher the real freeze sets and the switch, and `0x2bfd360`'s own checks follow.

## Comparison and controls

- `spot_send.rs` replays the emulated rows of earlier packets that `hl-node` could not represent before:
  336 more of the body checks (1,444 of 1,654 compared), 90 more of the settle rows (441 of 527), and the
  helper rows with the switch or with excluded tokens (1,938 instead of 741). Every compared row is equal.
  Left out: states with the contract of token 0 or the EVM limit, and 38 rows that name a side of an outcome.
- `engine/deployment_tests/token_actions.rs` runs signed local blocks with each action, restarts from disk
  between them and checks refusals, balances, holds, book prices and freeze sets.
- 16 Rust mutations ([mutations.sh](mutations.sh)) each fail a test. `verify.py` changes one byte of each
  named instruction and must notice it. Output in [offline.log](offline.log).

## Not established

- `freezeUser` while any TWAP runs refuses the block: `hl-node` does not store the market of a TWAP. Until
  [RE-004-i3908-quote-token-cancels](../RE-004-i3908-quote-token-cancels/README.md) it also refused a user
  with a trigger order. Those are all in perpetual markets, which a freeze does not touch.
- The reason 16 reaches `Exchange::cancel_spot_order`, but `hl-node` keeps nothing that shows it. No test
  would notice another number.
- `hl-node` does not record the tokens each user was ever credited with (exchange `+0x610`, `0x3c003c0`)
  or the ledger event of a genesis balance.
- The cancels of `disableQuoteToken`: that packet.
- The `spotDeploy` arm `registerHyperliquidity` is not read in blocks; for `requestEvmContract`, `setTokenAnnotation`
  and `setDeployerLabel` see [RE-004-i3908-spot-token-records](../RE-004-i3908-spot-token-records/). `hl-node` places no spot orders, so a frozen user's order is
  refused as before, for that reason.
- `hl-node` does not store which token is which side of an outcome. A send that names one refuses the block.
- `usdSend`, `usdClassTransfer` and vault transfers still pass the dispatcher without freeze sets or switch.
- The captured binary was not run, and no recorded #115 block was replayed.

```
python3 research/work-items/RE-004-i3908-spot-token-actions-block/verify.py
python3 -m unittest tests.test_assets_spot_token_actions_block_115
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib -- token_actions spot_send
bash research/work-items/RE-004-i3908-spot-token-actions-block/mutations.sh
```
