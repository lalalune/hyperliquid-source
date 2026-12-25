# `convertToMultiSigUser` and `multi_sig_tracker` in `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11358. Static reading only. The target was not run.

## Observed in the target

1. Arm 53 of the handlers (`0x2c08f00`) reads the text of the action. More than 1,000
   bytes gives `0x158`, and text that is neither `null` nor the JSON of the signers gives
   `0xc2` ([`RE-010-node115-signer-and-transfer-handlers`](../RE-010-node115-signer-and-transfer-handlers/README.md)).
   Then it calls `0x2c77bb0` (`0x2c09353`).
2. `0x2c77bb0` looks for the account on each perpetual DEX (`0x2c77bd6`) and among spot
   users (`0x2c77cd5`). If it is in neither, the result is `0x127` (`0x2c77e45`).
3. Without signers (`null`, `0x2c77d40`), it takes the account out of the tracker at
   `+0x4018` with `0x3bf12b0` (`0x2c77dd5`, `0x2c77dff`, slot `0x64e7930`). If the
   account is not there, that gives `0x127` (`0x3bf153d`), else success (`0x3bf1673`).
4. With signers, each member, in the order of the set, has to be a user in the same way
   (`0x128`, `0x2c78567`), neither a vault (`+0xa18`, `0x2c7832f`) nor a sub-account
   (`+0x3ca0`, `0x2c78403`) (both `0x129`, `0x2c78496`), and not the account itself
   (`0x2c77ed1`, `0x12a` at `0x2c785c8`).
5. Then `0x3bf1740` (`0x2c78570`, `0x2c785c0`, slot `0x64e7f18`) gives `0x122` for a
   threshold of 0 or above the number of members (`0x3bf1760`, `0x3bf1764`), then `0x126`
   for more than 10 members (`0x3bf1771`, `0x3bf176d`). Otherwise it stores the members
   and the threshold for the account.
6. The rows of the tracker are 56 bytes: the account, the set of members and the
   threshold ([`RE-009-i11359-compact-multi-sig-tracker`](../RE-009-i11359-compact-multi-sig-tracker/README.md)).
7. Once the account is in the tracker, `0x5921e20` gives `0x124` when a key that is not
   an agent signs for it ([`RE-010-i11358-signer-guards`](../RE-010-i11358-signer-guards/README.md)).
   For a `multiSig` the checks after `0x123` apply ([`RE-005-node115-action-multisig`](../RE-005-node115-action-multisig/README.md)).

8. For a `multiSig` whose user is in the tracker, `0x4d90ee0` goes on: the outer key has
   to have a row in Locus `ust` (`+0x968`, an indexed map of 0x60-byte rows keyed by
   address, see `src/hl-node/src/checkpoint_root/locus_ust.rs`), else `0x12c`
   (`0x4d9112b`, `0x4d91145`, `0x4d9125f`). Then it is resolved by `0x4d907c0` (`0x5b`)
   and has to be a member (`0x51d19b0`, else `0x12b`). More than 10 signatures give
   `0x158`, a signature by no member `0x12d`, and fewer distinct members than the
   threshold at `+0x18` of the row `0x125`. `NamedAction::check_multi_sig_payload` in
   `src/action-wire` already has this order.

`check.py` checks 33 anchors for these points, and that each rejects a changed byte.
The two slots were resolved with the relocations of the target (scratch `calls.py`).

## In `hl-node`

- `multi_sig_users.rs` keeps the tracker. It is a new last section of `ledgers.bin`,
  left out when empty, so earlier files are read as before.
- `convertToMultiSigUser` runs these checks. A user is an account of the first
  perpetual DEX or of spot, as for the fee of a new account. A vault and a sub-account
  are those that `hl-node` stores.
- The `0x124` check runs before the vault address, for the whole block before its first
  action, like the other lookups.
- A `multiSig` for an account in the tracker refuses the block when it passes the first
  three checks.

## Limits

- The checks of a `multiSig` after `0x123`, and the inner action, are not implemented.
  So a multi-sig user can be made, but cannot act or be undone in `hl-node`. The block
  is refused instead. What blocks them is point 8: `hl-node` does not store Locus `ust`,
  and which actions add its rows is only partly known (the row writers in
  [`RE-004-i3908-b6-user-totals`](../RE-004-i3908-b6-user-totals/README.md)), so `0x12c`
  cannot be decided.
- Other perpetual DEXes are not stored, so a user of one of them is unknown here.
- That the sets of users of `0x2c77bb0` and of `0x2bfad60` agree was read, not compared
  byte for byte.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors. The tests named in `offline.log` check
the tags, their order, the stored rows and the `0x124` rejection in a block.

Runtime logs: [`offline.log`](offline.log).

```
python3 research/work-items/RE-010-i11358-multi-sig-users/check.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml multi_sig
```
