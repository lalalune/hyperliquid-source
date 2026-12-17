# `usdSend` in node #115, and in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-010-node115-transfer-handlers`](../RE-010-node115-transfer-handlers/README.md)
recovered the admission up to the call of `0x2bfb080`. This packet reads that function.

## Observed in the target

`0x2457b20` checks the class of the sender (`0x185`) and both lengths (`0x158`). Then
`0x2bfb080` goes on in this order:

1. The time of the action times 1,000 is `0xca` if it overflows. It is `0x5d` if it is not
   more than the first word of the user row at `+0x968`, which is 0 without a row.
   So each `usdSend` has to be later than the last one of the user. The nonces of
   other actions can come out of order.
2. The amount is read with six decimals, half to even. `0x32` if that is 0.
3. `0xbb` for a bad destination, `0xed` for the sender.
4. `0x15f` for `0x2222…22` and for the system address of token 0. That is `0x2000…00`,
   or `0x2222…22` if token 0 is the native one.
5. `0x2bfad60` finds the fee, see below.
6. `0x4482740` gives `0x5e` if the amount is not more than the fee, and `0x34` if it is more
   than `0x446bdd0` lets out of the balance. Then it debits the amount and credits the
   amount less the fee. `0x4482950` shares a fee out.
7. The time goes into the user row. With a fee, the byte at `+0x3e` of the sender is
   cleared, and `0x2c01570` pays what waits for the new account.

The fee is 1 USD, or nothing in these cases, in this order:

- The destination is in one of the families `0x30`, `0x31` and `0x32` of `0x4200d90`.
- The byte at `+0x3e` of the sender is 0, and the destination has a row in a perpetual
  table (`+0x60` of a DEX) or in the spot table (`+0x3f0`), is `0x2222…22` or is in the
  family `0x20`.
- That byte is 0, and the sender is the address at `+0x12d` of token 0. The byte of the
  destination is then set, so the new account pays for its own first send, to anyone.
- The sender is in one of the families of the first case.

That the address at `+0x12d` is a contract linked to the token is a guess from its use.

## In `hl-node`

`usd.rs` runs the admission of the dispatcher crate and then steps 1 to 7. The times of
the last sends are a new last section of `ledgers.bin`. It is left out when empty, so
earlier checkpoints are read as before.

The fee goes first to the validators of the selected epoch by stake, as in
[`withdraw3`](../RE-011-node115-withdraw3/README.md). The rest goes to the fee routes and
counts in the fee tracker. Then the byte at `+0x3e` is cleared.

## Limits

- A send with a fee refuses the whole block after the checks of step 6 if the validators
  leave some of it and the state has no trades. The fee routes are stored with those.
- The address at `+0x12d` is not stored, so the third case does not occur. Neither do the
  other effects on the user row, what waits for the new account, and the classes of
  accounts. The byte at `+0x3e` is the mark of
  [deposits](../RE-011-node115-bridge-deposit-credit/README.md).
- Without a market or a token the block is refused.
- The limits of the class transfer packet on positions and on the DEX total hold here too.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks 48 anchors in the target, and that each
rejects a changed byte.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 16
deliberate faults in the source that each fail a test. 13 more are in the code of the fee,
with the tests in `src/hl-node/tests/activation_fee.rs`.

```
python3 research/work-items/RE-010-i3929-usd-send/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test class_transfer --test activation_fee
```
