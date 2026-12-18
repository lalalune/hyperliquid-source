# Acting for a sub-account or a vault through `vaultAddress` in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11358. Static reading only. The target was not run.
[`RE-010-i3929-agents`](../RE-010-i3929-agents/README.md) found the lookup of signers at
`0x5a052ed`, which gives the row of each action with the account at `+3` and the key at
`+0x2b`. This packet reads the end of that lookup, `0x5921e20`, which handles the
`vaultAddress` of a signed action (`+0x150`).

## Observed in the target

1. `0x5b3c230` calls `0x5921e20` for each action of the block (`0x5b3c490`). After the
   account of the key is found (`0x4d907c0`), the account named at `+0x150` is checked
   only if there is one (`0x592227c`).
2. `0x36c2fa0` puts the action in a class through a table of 92 entries at `0x79ab60`,
   indexed by `tag - 0x86`. Class 0 has 19 trading actions, such as `order`, `cancel`,
   `updateLeverage` and `spotUser`. Class 1 has the five vault actions. `multiSig` takes
   the class of what it holds. The other 67 are class 2, which gives `0x15` (`0x59222ad`).
3. On the testnet and the mainnet (`+0xb9a` of 2 or 3), HLP can be named only by
   `createVault`, `netChildVaultPositions` and `vaultTransfer`: the mask
   `0x100000002080` at `0x59223b1`. Any other action gives `0x15`. The two addresses are
   at `0x93801d` and `0x938031`, with their last four bytes in the code.
4. Then `0x55e8d30` looks the named account up among vaults (`+0xa18`), and gives its
   leader at `+0xa0`. If the leader is a vault too, it gives the leader of that one
   (`0x55e8e6f`, `0x55e8fde`).
5. For a vault, `0x4d90ba0` gives the set of perpetual DEXs of the assets in the action,
   through a table at `0x914eb8`:
   - `noop`, `scheduleCancel` and `spotUser` give an empty set (`0x4d90bf3`), and the
     four vault actions that `hl-node` runs give the first DEX only (`0x532fb80`).
   - `cancel`, `cancelByCloid` and `batchModify` first give `0x158` for 10,001 rows or
     more. `order` has no such limit.
   - Their readers take the asset of each row in order (at `+0x20` of 0x38 bytes for an
     order, `+8` of 0x10 for a cancel, `+0x10` of 0x14 for a cancel by client ID, `+0x38`
     of 0x50 for a `batchModify`). `modify`, `updateLeverage` and `updateIsolatedMargin`
     have one asset (`0x50d6980`). The first error ends the loop.
   - `0x46aac00` looks each asset up. Below 10,000 it is a perpetual of the first DEX.
     From 10,000 to 109,999 it is a spot pair, which gives `0x174` if it exists and
     `0x195` if not (`0x46aac29`, `0x46aacf7`). From 110,000 the asset - 100,000 gives the
     DEX (/ 10,000) and the index. A DEX or index that is not there gives `0x64`. Above
     99,999,999 the asset is an outcome, looked up by the same call, with `0x195` if it is
     not there.
   - Each perpetual adds its DEX (`0x50d6a43`). The first DEX is taken out
     (`0x5922482`), and anything left gives `0x15`. Then the account of the key has to
     be the leader, else `0x80`. Class 1 is allowed for a vault.
6. Otherwise the account has to be in the index of sub-accounts (`+0x3ca0`), else `7`
   (`0x59226c7`). Its owner, from the rows at `+0x3c58` (`0x366af60`, `+0x1c` of a row of
   0x30 bytes), has to be the account of the key, else `0xeb` (`0x59225d0`). Class 1
   then gives `0xea` (`0x592272f`).
7. A named account goes to `+3` of the row, and the account of the key to `+0x17`, with
   the mark 1 at `+2` (`0x5922758`). The dispatcher gets `+3` as the user (`0x22ec9e1`),
   and `+3` has the usage while `+0x2b` has the nonces.
8. On chains other than the mainnet `0x5921e20` also computes the DEX set of every action,
   and drops it. It changes no result.

`check.py` checks 70 anchors and the 14 arms of `0x4d90ba0` for the actions that `hl-node`
runs, and that each of 89 changed bytes is reported once. It also reads the class lists,
both HLP addresses and the mask of HLP actions from `src/hl-node/src/vault_address.rs`,
and compares them with the target.

## In `hl-node`

`vault_address.rs` applies points 2 to 6 to the account that the key acts for, before
the first action of the block, and the action then runs for the vault or the
sub-account. So a key cannot act for a sub-account in the block that creates it. Only
the nonces stay with the key. `named_assets` in `block_actions.rs` gives the assets of
point 5, and the number of perpetuals of the first DEX is that of the stored markets.

## Limits

- `hl-node` stores no spot pair, outcome or second DEX, as for `updateLeverage`. So for
  a vault a spot pair or an outcome gives `0x195` and another DEX `0x64`, through the
  model of `0x46aac00` in `action-dispatch` (`SelectorState::market`). `0x174` and the
  set of other DEXs (`0x15`) are not reached, and refuse the block if they ever are.
- The handlers run for a vault as for any account. Branches inside them that depend
  on the account being a vault were not checked.
- `multiSig` is not run, so its class is never needed.
- `0x5921e20` also gives `0x124` and `0x81` before the vault address, for every action.
  [`RE-010-i11358-signer-guards`](../RE-010-i11358-signer-guards/README.md) names what
  they read. Neither is checked in `hl-node`.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors and the tables of `vault_address.rs`.
The tests in `hl-node` follow points 2 to 5, and show that an action for a sub-account
changes the sub-account. Before this change a block with a `vaultAddress` was refused.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i11358-vault-address/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```
