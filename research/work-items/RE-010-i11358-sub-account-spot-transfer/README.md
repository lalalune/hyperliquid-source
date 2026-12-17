# `subAccountSpotTransfer` in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11358. Static reading only. The target was not run.
[`RE-010-node115-signer-and-transfer-handlers`](../RE-010-node115-signer-and-transfer-handlers/README.md)
recovered the admission of arm 33 (`0x2c032c0`), and
[`RE-010-i3929-spot-send`](../RE-010-i3929-spot-send/README.md) the body of `spotSend`.
This packet shows that arm 33 ends in that body, and runs it.

## Observed in the target

1. `0x2c032c0` orders the signer and its sub-account by the direction byte at `+0x44`
   (`0x2c032e1`), gives `0xe9` if the table at `+0x3ca0` does not map the sub-account to
   the signer (`0x2c0347b`), and then `0x158` for a token or an amount over 100 bytes.
2. It calls `0x2c00460` at `0x2c034fa`, as `spotSend` does at `0x245b84a`. The arguments
   differ in one word: `spotSend` pushes 1 and its time, arm 33 pushes 0. So `0x2c00460`
   looks up the token (`0x107`), converts the amount in the tolerant mode, and builds the
   same request of kind 3 for `0x2bfd360`, with the two accounts as sender and receiver.
3. `0x2bfd360` compares that word with 3 at `0x2bfd68b`, before the check of `0x171`.
   Both 0 and 1 are below 3, so the body runs the same steps for both actions.

`check.py` checks 13 anchors for these points, and that each rejects a changed byte.

## In `hl-node`

`spot_send.rs` runs the admission of arm 33 in the dispatcher crate with the sub-accounts of
the signer, and then the steps of `0x2bfd360` that `spotSend` already ran. The sender is
the signer for a deposit and the sub-account otherwise, and the mark of an unpaid fee is
that of the sender.

## Limits

These are those of `spotSend`: a send that needs a fee for a new account, and one to the
EVM, refuse the block. Neither happens between an owner and its sub-account, which both
have accounts. The event and the counters of the users are not stored. Without a market or
a token the block is refused.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors. The tests in `hl-node` follow the order of
the checks of arm 33, and move USDC both ways. Before this change `plan` had no arm for
`subAccountSpotTransfer`, which refused the block.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-010-i11358-sub-account-spot-transfer/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```
