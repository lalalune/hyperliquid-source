# The checks of `0x124` and `0x81` in the lookup of signers

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11358. Static reading only. The target was not run.
[`RE-010-i11358-vault-address`](../RE-010-i11358-vault-address/README.md) read the end of
`0x5921e20`. Between the account of the key and the vault address, it makes two more
checks for every action that is not `multiSig`. This packet names what they read.

## Observed in the target

1. `0x5921e20` looks the account of the key up in the tracker at `+0x4018` (`0x592216f`,
   or a B-tree search when the tracker has its other form, `0x5921f79`). If it is there,
   the key itself has to be in `agent_to_user` (`+0x3b80`, `0x59221b8`), else `0x124`
   (`0x59221c2`). So an account in the tracker acts only through an agent.
2. `+0x4018` is slot 35 of the state, `multi_sig_tracker`
   ([`RE-008-abci-state-fields-115`](../RE-008-abci-state-fields-115/README.md)); its
   writer for the checkpoint reads it at `0x54812fc`.
3. Then `0x55ffa50` gives `0x81` (`Action not allowed`, `0x5922200`) if the account is the
   address at `+0x78` of a row of 0xa8 bytes in the collection at `+0x398`
   (`0x55ffa5c`, `0x55ffada`, `0x55ffb54`).
4. `+0x398` is `+0x308` of `SpotMeta`, which is at `+0x10` of `SpotClearinghouse`, which
   is at `+0x80` of the state (`0x5480b4e`). The writer of `SpotMeta` emits that field at
   `0x3c43d03` with the key `ta2` (`0x3d2d838`, three bytes at `0x7b995d`).

5. `ta2` is a map keyed by a `u64`, with two forms like the tracker: rows of 0xa8 bytes in
   a ring buffer, a key and 0xa0 bytes each (`0x55ffada`, `0x2c568ff`), or a B-tree. The
   address of point 3 is at `+0x70` of the 0xa0 bytes.
6. The key is a token: the arm of the vote-global handler `0x28cd7a0` that calls
   `0x2c56810` (`0x28cdbb6`) first gives `0xfa` (`Invalid token`) for a key not below the
   count at `+0xb8` (`0x28cdb9b`, `0x28d1115`). `0x2c56810` then gives `0x101` (`Invalid
   quote token`) if no row has the key (`0x2c5683b`), else sets the byte at `+0x98` of the
   0xa0 bytes (`0x2c5691a`) and succeeds (`0x2c56920`). So rows are for quote tokens, and
   this vote changes a flag of a row; it does not add one.
7. `0x2c57e90`, called by arm Y of `0x2913750` (`0x2c51b96`), reads `ta2` with an address
   (`0x2c58021`) on a path that can give `0x166` (`0x2c58060`). Its other conditions were
   not traced.

`check.py` checks 31 anchors for these points, and that each rejects a changed byte.

## In `hl-node`

Check 1 is in `hl-node` since
[`RE-010-i11358-multi-sig-users`](../RE-010-i11358-multi-sig-users/README.md), which also
stores the tracker. `hl-node` does not store `ta2`.

- Check 3 is not decided. No code that adds a row to `ta2` was found: a scan of the
  sites that take `+0x398` with rows of 0xa8 bytes found the readers above, the flag
  vote, the checkpoint code and drops. `hl-node` does not run vote-global actions. If an
  action that `hl-node` runs adds rows, `hl-node` lets through actions that #115 refuses
  with `0x81`.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors. The packet changes no code.

Runtime logs: [`offline.log`](offline.log) has the output of the command below.

```
python3 research/work-items/RE-010-i11358-signer-guards/check.py
```
