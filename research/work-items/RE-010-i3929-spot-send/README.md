# `spotSend` in node #115, and in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-010-node115-transfer-handlers`](../RE-010-node115-transfer-handlers/README.md) and
[`RE-010-node115-spot-send-admission`](../RE-010-node115-spot-send-admission/README.md)
recovered the admission. This packet reads the body `0x2bfd360`, which was open, and the
token lookup by identifier in `0x46dbba0`.

## Observed in the target

The token is `USDC` (0), `PURR` (1), `outcomeToken<n>`, or two parts at one `:`. The second
part is 16 hexadecimal bytes after an optional `0x` (`0x5bb84d0`), and white space between
the digits is skipped. It is looked up at `+0x268` of the metadata, and the first part has
to be the name of that token. Anything else is `0x107`.

`0x2c00460` scales the amount with the decimals at `+0x49` and passes it on as kind 3. An
amount of 0 is allowed. Then `0x2bfd360` goes on in this order:

1. `0x108` if spot sends are off, and `0xed` for the sender.
2. `0x1c` for an address in the table at `+0xa18`, and for `0xff…ff`.
3. `0x171` for a token that `0x3c07600` finds, and for a receiver in one of the families
   `0x30`, `0x31` and `0x32`. Other kinds of transfer skip this.
4. `0x16e` if the sender or the receiver is in the freeze set of the token.
5. The system address of the token itself starts a transfer to the EVM. That is `0x20`
   and the index, or `0x2222…22` for the native token. `0x15f` for `0x2222…22` and the
   family `0x20` otherwise.
6. `0x2bfad60` finds the fee, as for [`usdSend`](../RE-010-i3929-usd-send/README.md).
7. `0x106` if the amount and what is on hold are more than the total (`0x3bf4fa0`).
8. With a fee, `0x2bfc4e0` looks for a token that can pay it.
9. `0x3bf4b00` puts the amount on hold. `0x3bfa910` takes it from the hold and the total,
   and `0x2c01920` credits the receiver. Both make the rows they do not find, also for an
   amount of 0. `0x2c01570` then pays what waits for the receiver.

The time of the action goes only into the reported event. Unlike for `usdSend`, it does not
have to be later than the last one.

## In `hl-node`

`spot_send.rs` runs the admission of the dispatcher crate and then these steps. The
identifiers of tokens are a new last section of `ledgers.bin`, and `spotMeta` shows them.
The section is left out when empty, so earlier checkpoints are read as before.

## Limits

- A transfer to the EVM and a send with a fee refuse the whole block. The first is refused
  before step 7, so a block that #115 would answer with `0x106` is refused too.
- So is one with an unknown identifier, as long as some token has none in the state.
- Outcome tokens, freeze sets, the switch for spot sends and what waits for an account are
  not stored. Their checks never refuse here. The vaults at `+0xa18` are stored since
  [`RE-010-i11358-vaults`](../RE-010-i11358-vaults/README.md).
- Also not stored are a per-user counter (`0x2a8a8e0`), the set at `+0x590` of the spot state
  that `0x3c003c0` adds to, and the event. Without spot pairs there is no price, so the
  entry value does not change.
- A system address as the sender has another path in #115. No signature is known for one.
- Without a market or a token the block is refused.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. Before this change `plan` had no arm for `spotSend`, which refuses the block.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and 20
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i3929-spot-send/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test class_transfer --test info_state
```
