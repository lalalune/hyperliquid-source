# Sub-accounts in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11358. The target was not run. `check.py` interprets two of its functions with
`tools/x86_115.py`. The handlers were recovered before in
[`RE-010-node115-sub-account-handlers`](../RE-010-node115-sub-account-handlers/README.md).
This packet runs them in `hl-node`.

## Observed in the target

1. `0x366a620` checks a `createSubAccount` in this order: `0xec` for a volume below
   10,000,000 units of 0.01 USD, `0xe5` for an owner that has
   `10 + min(volume / 10^10, 70)` sub-accounts, `0xe7` for an address that the index has,
   `0x158` for a name over 100 bytes, then the check of the name at `0x366b350`.
2. `0x2c007e0` checks a `subAccountTransfer` in this order: `0x154` for an amount of
   `0x0ccccccccccccccc` or more, `0x32` for 0, `0xe9` if the signer does not own the
   account, `0x34` if the amount exceeds what can leave the sender. Then it debits the
   sender, credits the receiver, and adds the amount to a counter of each.
3. `vectors.tsv` has the results of both for 29 inputs, and 11 addresses. The addresses
   come from a separate Keccak in `check.py`, which also gives the 13 of the earlier packet.
4. `readers.tsv` lists functions that name the rows of an owner (`+0x3c58`) or the index of
   sub-accounts (`+0x3ca0`). The begin-block selection of fees is one: an account in the
   index is left out, and gets the result of its owner.

## In `hl-node`

`createSubAccount`, `subAccountModify` and `subAccountTransfer` run the handlers of the
dispatcher crate. The rows are stored in a section at the end of `ledgers.bin`, which is
absent without any. A new sub-account takes the fees of its owner, and the selection of
fees writes those of both. `usdClassTransfer` moves the balances of a sub-account that the
amount names, where it gave `0xeb` before.

## Limits

- Nobody can act for a sub-account. A block with an action that names another account
  (`vaultAddress`) is still refused, so a sub-account has balances but no orders,
  positions or volume.
- `subAccountSpotTransfer` runs since
  [`RE-010-i11358-sub-account-spot-transfer`](../RE-010-i11358-sub-account-spot-transfer/README.md).
- `/info` does not answer `subAccounts`. The reply needs the state of each account.
- The counters of both accounts at `+0x10` and `+0x18` of the user are not stored, as for
  other transfers of USDC.
- Without a market there is no DEX. The target panics for a transfer then, and `hl-node`
  refuses the block.
- `readers.tsv` is not complete. Other functions name the two fields too, and `check.py`
  prints how many.
- `0x285c7e0` first looks for the new address in the users at `+0x968`, and gives `0xe7`.
  `hl-node` has no such table. There an account exists if it has a perpetual or a spot row,
  as for the fee of a new account in `usdSend`.
- The check of a name, the derivation of the address and the writes of `0x285c7e0` are
  those of the earlier packet. They are not interpreted here.

## Evidence

Change types: non-ui

Proof of change: `check.py` interprets the two functions and compares all results with
`vectors.tsv`. Eight changed bytes each change results. The tests in `hl-node` give the
same inputs to its handlers. Before this change `plan` had no arm for these actions, which
refuses the block.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i11358-sub-accounts/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```
