# The fee of a `spotSend` to a new account

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11358. Static reading only. The target was not run.
[`RE-010-i3929-spot-send`](../RE-010-i3929-spot-send/README.md) found that a send with a
fee goes to `0x2bfc4e0`. This packet names what that function reads. The result is
that `hl-node` cannot pay the fee yet.

## Observed in the target

1. `0x2bfd360` calls `0x2bfc4e0` on both of its paths (`0x2bfdea2`, `0x2bfff48`). With
   no fee, it succeeds and pays nothing (`0x2bfc4f7`, `0x2bfc5c5`).
2. With a fee, it reads the map at `+0x378` of the state (`0x2bfc521`). That is `+0x2e8`
   of `SpotMeta`, which the writer of `SpotMeta` emits as `quote_token_to_status`
   (`0x3c43cde`, `0x3d2c6a8`, 21 bytes at `0x7b9948`).
3. If the token sent has status 0 there, only that token can pay (`0x2bfc618`).
   Otherwise every token in the map is tried, except those with status 1 (`0x2bfca75`).
   If there is none, the result is `0x105` with the text at `0x60e27e`,
   `quote token (e.g., 1 USDC or USDT)` (`0x2bfc785`, `0x2bfc8b8`).
4. For each token tried, the fee times 100 (`0x2bfc90e`) is converted with a function of
   `SpotMeta` (slot `0x64e7168`, with `SpotMeta` at `+0x90` of the state, `0x2bfc7ad`)
   and with `0x4217e60` (`0x2bfcaa1`).

`check.py` checks 19 anchors for these points, and that each rejects a changed byte.

## In `hl-node`

- `hl-node` does not store `quote_token_to_status`, and no action that it runs adds to
  it. So a `spotSend` or `subAccountSpotTransfer` to a new account still refuses the
  block. That this would be `0x105` cannot be concluded: a state of #115 can have
  quote tokens that `hl-node` cannot hold.
- `usdSend` already pays its fee to the validators (`571b995f97`). The README of
  `hl-node` said otherwise. This change corrects it.

## Unknowns

- The function in slot `0x64e7168` and `0x4217e60`, which give the fee in a token.
- What writes `quote_token_to_status`, and what its statuses 0, 1 and others mean.
- How the token found pays the fee, and who gets it. The validators get the fee of
  `usdSend`. That the same holds here is not established.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors.

Runtime logs: [`offline.log`](offline.log).

```
python3 research/work-items/RE-010-i11358-spot-send-fee/check.py
```
