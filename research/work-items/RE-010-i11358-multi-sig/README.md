# `multiSig` in the blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11358. Static reading only. The target was not run.

## Observed in the target

1. Each action resolves its signer in `0x5921e20` (`0x5b3c490`). For the tag `0xba`
   (`multiSig`, `0x5921e41`) that calls `0x4d90ee0` in place of `0x4d907c0`.
   An error of either is written as the result of the action in the same way
   (`0x5921ed2`, `0x5921f44`, `0x5922157`). As for other errors of `0x5921e20`, the
   action is then rejected, and its nonce is left.
2. `0x4d90ee0` gives, in order:
   - `0x121` for a `multiSig` inside one (`0x4d90f10`);
   - `0x12b` if the key that signed is not the outer signer named in the action
     (`0x4d90f20`, `0x4d90f56`);
   - `0x121` if the class of the inner action is not 2 or 3 (`0x4d90f9c`, `0x4d90fa2`);
   - `0x123` if the account is not in `multi_sig_tracker` (`+0x4018`, `0x4d90fd8`,
     `0x4d910fb`).

   The later checks need an account in the tracker.
   [`RE-005-node115-action-multisig`](../RE-005-node115-action-multisig/README.md) has
   them and compares them with both copies of the function.

`check.py` checks 15 anchors for these points, and that each rejects a changed byte.

## In `hl-node`

`block_actions.rs` runs the checks of `action-wire` (`check_multi_sig_payload`) with an
empty tracker. `hl-node` does not store the tracker, and `convertToMultiSigUser` refuses
the block, so no account is in it. A `multiSig` is therefore rejected with one of
`0x121`, `0x12b` and `0x123`, and leaves its nonce. Before this change it refused the
block.

## Limits

- Accounts with several signers need `convertToMultiSigUser` (`0x2c77bb0`) and the
  tracker in the state. Neither is in `hl-node`. Until then, nothing reaches the checks
  after `0x123`, the inner action, or the `0x81` check that follows success in
  `0x5921e20`.
- A test cannot reach `0x123` through a block. The outer signer is part of what is
  signed, and the tests have no private key. A unit test reaches it by calling the
  function.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors. The tests named in `offline.log` check
the tags and that a rejected `multiSig` does not stop the action after it.

Runtime logs: [`offline.log`](offline.log).

```
python3 research/work-items/RE-010-i11358-multi-sig/check.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml multi_sig
```
