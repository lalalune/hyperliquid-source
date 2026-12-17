# Acting for a sub-account through `vaultAddress` in blocks of `hl-node`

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
4. Then `0x55e8d30` looks the named account up among vaults (`+0xa18`). For a vault,
   `0x4d90ba0` gives the set of perpetual DEXs of the assets in the action (the DEX is
   the asset / 10000 at `0x50d6a43`, and an asset that is not perpetual gives `0x174`).
   The first DEX is taken out (`0x5922482`), and anything left gives `0x15`. Then the
   account of the key has to lead the vault, else `0x80`.
5. Otherwise the account has to be in the index of sub-accounts (`+0x3ca0`), else `7`
   (`0x59226c7`). Its owner, from the rows at `+0x3c58` (`0x366af60`, `+0x1c` of a row of
   0x30 bytes), has to be the account of the key, else `0xeb` (`0x59225d0`). Class 1
   then gives `0xea` (`0x592272f`).
6. A named account goes to `+3` of the row, and the account of the key to `+0x17`, with
   the mark 1 at `+2` (`0x5922758`). The dispatcher gets `+3` as the user (`0x22ec9e1`),
   and `+3` has the usage while `+0x2b` has the nonces.
7. On chains other than the mainnet `0x5921e20` also computes the DEX set of every action,
   and drops it. It changes no result.

`check.py` checks 29 anchors, and that each of 34 changed bytes is reported once. It also
reads the class lists, both HLP addresses and the mask of HLP actions from
`src/hl-node/src/vault_address.rs`, and compares them with the target.

## In `hl-node`

`vault_address.rs` applies points 2 to 5 to the account that the key acts for, before
the first action of the block, and the action then runs for the sub-account. So a key
cannot act for a sub-account in the block that creates it. Only the nonces stay with the
key. An action that names a stored vault refuses the block.

## Limits

- Acting for a vault is not run: the DEX sets of each action (`0x4d90ba0` and its
  callees for orders, cancels and modifies) are not reconstructed. A block where an
  action names a vault is refused.
- `multiSig` is not run, so its class is never needed.
- `0x5921e20` also gives `0x124` for an account in the set at `+0x4018` whose key is
  not in `+0x3b80`, and `0x81` if `0x55ffa50` holds. Both come before the vault address,
  apply to every action, and are not checked in `hl-node`, before or after this change.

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
