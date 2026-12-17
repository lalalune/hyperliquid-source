# Vaults that users lead, in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11358. The target was not run. `check.py` interprets three of its functions with
`tools/x86_115.py`. Other packets recovered the handlers before:
[`RE-010-node115-vault-dispatch`](../RE-010-node115-vault-dispatch/README.md),
[`RE-010-node115-vault-withdrawal`](../RE-010-node115-vault-withdrawal/README.md),
[`RE-001-node115-vaults-behavior-vectors`](../RE-001-node115-vaults-behavior-vectors/README.md)
and [`RE-005-node115-vault-address-derivation`](../RE-005-node115-vault-address-derivation/README.md).
This packet runs them in `hl-node`.

## Observed in the target

1. `0x2c3d6a0` checks a `createVault` in this order: `0x15a` if less than the first deposit
   and 10,000 USD can leave the balance of the signer, `0x15b` if the action allows a
   smaller fee than that, `0x1a` if a vault has the name in any case, then 0 if a vault has
   the address. The last one is a result of 0, not a success, which is `0x1a2`.
2. `0x2c3f5e0` checks a `vaultTransfer` in this order: `0x1f` within 300 ms of the last
   transfer of anyone, `0x154` for an amount of `0x0ccccccccccccccc` or more, `0x19` if the
   signer has the address of a vault, 7 without the vault, 8 if it is closed, `0x2a` for a
   deposit below 5 USD. Any result but `0x1f` moves the clock at `+0x42a0`.
3. `0x2bde430` gives 7 without the vault and `0x11` to anyone but its leader. Then it writes
   the bytes `+0xb5` and `+0xb6` of the vault, and leaves one that the action omits.
4. `vectors.tsv` has the results for 31 inputs.
5. `0x2bfd360`, which is `spotSend`, looks for the destination in the vaults (`0x2bfd632`)
   and gives `0x1c` for one. `usdSend` (`0x2bfb080`) does not.

## In `hl-node`

`createVault`, `vaultTransfer`, `vaultModify` and `vaultDistribute` run the handlers of the
dispatcher crate with the balances of the block. The vaults and the clock of the last
transfer are stored in a section at the end of `ledgers.bin`, which is absent without any.
The fee of a new vault goes to the fee routes. `spotSend` refuses a vault as its destination.

A flag of `vaultModify` may be absent. #115 writes it as nil in its place: the `Serialize` and
`Deserialize` of `VaultModifyAction` have `Option<bool>` fields, and compile to the target's
code in [`RE-005-i3912-alt-serializers-u16`](../RE-005-i3912-alt-serializers-u16/) and
[`RE-010-alt-action-deserializers`](../RE-010-alt-action-deserializers/README.md).
`action-wire` reads it so too, and the handler keeps that flag, as the rows with a 2 show.
Only the canonical form is read: an action that leaves out the key is refused with the block.

## Limits

- Nobody can act for a vault. A block with an action that names a vault (`vaultAddress`)
  is still refused, see
  [`RE-010-i11358-vault-address`](../RE-010-i11358-vault-address/README.md). So a vault holds USDC, but no orders or positions, and
  its value changes only with what it is sent. A withdrawal never has to close anything.
  `hl-node` refuses the block if a vault has a position or margin for orders.
- No vault is the parent of another. `NetChildVaultPositionsAction` is refused.
- The price of the collateral and the fee routes belong to the state of trades. Without it
  a block with any of these actions is refused.
- `/info` does not answer requests about vaults.
- The ledger events of the target are not recorded, and neither are the counters of the
  users at `+0x10` and `+0x18`, as for other transfers of USDC.
- `check.py` ends where the first deposit and the moves begin (`0x44ae320`, `0x2dcfb60`).
  Their arithmetic, and that of `vaultDistribute`, is in the packets above. The amounts in
  the test of a whole life of a vault were worked out by hand from those rules.

## Evidence

Change types: non-ui

Proof of change: `check.py` interprets the three functions and compares all results with
`vectors.tsv`. Ten changed bytes each change results. The tests in `hl-node` give the same
inputs to its handlers. Before this change `plan` had no arm for these actions, which
refuses the block.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i11358-vaults/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```
