# Signed `usdClassTransfer` in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run. The handler and its balance changes were
recovered before in [`RE-010-node115-usd-class-transfers`](../RE-010-node115-usd-class-transfers/README.md)
and [`RE-010-node115-account-ledgers`](../RE-010-node115-account-ledgers/README.md). This
packet runs them in `hl-node` and settles where one of their inputs comes from.

## Observed in the target

1. `0x2c1b7d0` makes the two admission checks with DEX 0 as the key. Then `0x23989e0`
   reads the amount: `0x158` over 100 bytes, `0x146` if empty, `0xbb` for a bad address
   after `subaccount:`, `0xb0` for a bad number, `0xeb` if the signer does not own that
   account. Half of the last of six decimals goes to the even neighbour.
2. `0x2c037a0` gives `0x108` if sends are off, and inverts `toPerp`.
3. `0x2a82ea0` compares before it looks for a zero amount. To perpetuals, `0x106` if the
   hold and the amount exceed the spot total. To spot, `0x34` if the amount exceeds what
   `0x446bdd0` returns.
4. `0x446bdd0` takes the balance, and subtracts the word at `+0x48` of the user in the
   table at `+0xa8` of the DEX. `0x44831a0` keeps the margin of the open orders in that
   word when the leverage changes. So the margin of resting orders cannot leave the
   perpetual balance. The earlier packets call this input a reserve and do not say what
   it is.

## In `hl-node`

`class_transfer.rs` gives the dispatcher crate the balances, the spot table and the order
margin of one account, runs router arm 51 and the settlement, and stores the result. The
parser, the order of the refusals and the arithmetic are those of the crate. Both
balances were in the checkpoint before, so its format does not change.

## Limits

- `hl-node` stores no account classes, sub-accounts, vaults, frozen accounts or switch for
  sends. So `0x36`, `0x15`, `0x108`, `0x16e`, `0x185` and `0x1a0` cannot occur, and every
  transfer for a sub-account gives `0xeb`.
- It does not store the DEX total at `+0x4a8`, the price at `+0x4e0` or the user counter at
  `+0x18` that the target also updates.
- It has no positions, so their value and margin are not part of what can leave.
- Without a market there is no DEX. The target panics there, and `hl-node` refuses the
  block.
- The system form of the action (arm 59) is not run.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks 29 anchors in the target, and that each
rejects a changed byte.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and ten
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-usd-class-transfer/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test class_transfer
```
