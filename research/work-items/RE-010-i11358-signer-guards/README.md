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

`check.py` checks 20 anchors for these points, and that each rejects a changed byte.

## In `hl-node`

Nothing changes. `hl-node` stores neither `multi_sig_tracker` nor `ta2`.

- The tracker is empty in every state that `hl-node` can reach: `convertToMultiSigUser`
  refuses the block, and states are only made by blocks. So check 1 never refuses here,
  and leaving it out gives the result of #115. A reader of #115 state files will have to
  add it.
- Check 3 is not decided. What the rows of `ta2` are, and which actions add them, is not
  known. If one of the actions that `hl-node` runs adds them, `hl-node` lets through
  actions that #115 refuses with `0x81`.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors. The packet changes no code.

Runtime logs: [`offline.log`](offline.log) has the output of the command below.

```
python3 research/work-items/RE-010-i11358-signer-guards/check.py
```
