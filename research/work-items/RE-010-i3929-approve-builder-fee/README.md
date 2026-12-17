# Signed `approveBuilderFee` in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.

## Observed in the target

`0x5533140` handles the action after the signature, nonce and expiry checks:

1. It makes two admission checks (`0x5551140`, `0x5551540`) with no keys.
2. A fee text of 101 bytes or more is `0x158`, whatever it says.
3. `0x421e240` reads the text. It must end with `%`, be a multiple of 0.001% and, in
   that unit, be from 0 to 2^63 - 2. Otherwise the result is `0x13b`.
4. `0x55f43a0` wants more than 99,999,999 (10^-6 USD) from the account value of the
   *builder* on the first DEX, or gives `0x138`. A fee of 0 skips this. With no DEX at
   all, a nonzero fee panics.
5. `0x3c1a510` writes. A fee of 0 removes the approval and always succeeds. Any other
   fee is `0x13c` if the user has more than ten approvals already, also when it would
   replace one of them. So a user can have eleven.

The stored value is the parsed integer.

## In `hl-node`

- A block can carry the action. It runs steps 2 to 5 with the reconstructed parser
  (`action-dispatch`) and writer (`node115-builder-approval`), and changes what
  `maxBuilderFee` and `approvedBuilders` answer.
- Approvals are stored by user and builder as the integer of #115. Before, they were
  binary64 rates, with a limit of 1% that #115 does not have here.
- `NodeEngine::approve_builder_fee` refused the eleventh builder, and a test expected
  that. Both now follow step 5.

## Limits

- The account value is the cross balance of the builder. #115 adds its positions, and
  `hl-node` has none.
- `hl-node` has no restricted, frozen or linked accounts, so step 1 and the account
  substitution before it have nothing to act on and are not made.
- A nonzero fee without a perpetual market refuses the block. #115 would panic.
- `ledgers.bin` has a new layout for approvals. Those in a checkpoint of an earlier
  build are not converted. Such a file should fail to decode, which was not tested.
  Without approvals the bytes are the same as before.
- `node115-fees` still refuses the eleventh builder in `approve_builder_fee_capped`.
  `hl-node` no longer calls it. That crate belongs to other work and was not changed.
- The tests have no private key. Each body recovers to its own address, so approvals
  that a test needs beforehand are set directly.

## Checks

```
python3 research/work-items/RE-010-i3929-approve-builder-fee/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test block_actions
```

`offline.log` has their output, and eleven deliberate faults in the source that each
fail a test.
