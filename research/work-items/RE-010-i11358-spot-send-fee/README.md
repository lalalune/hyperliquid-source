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
3. If the token sent has status 0 there, only that token can pay (`0x2bfc618`). Otherwise
   every token of the map with status 0 is tried, in the order of the map: `0x3d71740`
   keeps those (`0x3d717cd`, `0x3d7180f`). An earlier version of this packet said
   "except those with status 1"; that was wrong.
4. For each token tried, the fee times 100 (`0x2bfc90e`) is converted with a function of
   `SpotMeta` (slot `0x64e7168`, with `SpotMeta` at `+0x90` of the state, `0x2bfc7ad`)
   and with `0x4217e60` (`0x2bfcaa1`). An overflow there is `0x154`.
   Inferred from `src/node115-assets/src/meta.rs`, which has both functions: the result
   is `fee × 100 × 10^(wei − sz of the token) / 10^(wei of USDC − sz of the token)`, so
   the fee of 1 USD (1,000,000) is one whole token when USDC has 8 wei decimals. This
   matches the text below; it is not compared with the target here.
5. The token sent needs the amount on top (`0x2bfcab9`). If the hold and that need fit in
   the spot total (slot `0x64e64a0`, `0x2bfcb17`), the result is kind 1: the spot balance
   pays, in this token (`0x2bfcd50`, `0x2bfcd5e`).
6. Otherwise the fee over 100, rounded up (`0x2bfcb2c`), is looked for on the perpetual
   DEXes of one form (`0x2bfcbb0`) whose collateral is this token (`0x2bfcbc3`). If what
   can leave the account there (slot `0x64e5078`, `0x2bfcbed`) is enough, the result is
   kind 2: that DEX pays (`0x2bfcca6`). The caller then calls `0x2a82ea0`.
7. If no token pays, the result is `0x105`. If one token only was tried, the text names
   it (`USDC` for token 0, `0x2bfce0f`, else its name, `0x2bfcdec`). Otherwise it is the
   text at `0x60e27e`, `quote token (e.g., 1 USDC or USDT)` (`0x2bfc785`, `0x2bfc8b8`).
8. The result also records whether the fee is 1,000,000 or more (`0x2bfc766`).

`check.py` checks 34 anchors for these points, and that each rejects a changed byte.

## In `hl-node`

- `hl-node` does not store `quote_token_to_status`, and no action that it runs adds to
  it. So a `spotSend` or `subAccountSpotTransfer` to a new account still refuses the
  block. That this would be `0x105` cannot be concluded: a state of #115 can have
  quote tokens that `hl-node` cannot hold.
- `usdSend` already pays its fee to the validators (`571b995f97`). The README of
  `hl-node` said otherwise. This change corrects it.

## Unknowns

- How `0x2bfbe20` and `0x2a82ea0` take the fee from the balance found, and who gets it.
  `0x2bfbe20` calls none of the functions that share out the fee of `usdSend`
  (`0x4482950`, `0x4479590`). That the validators get it is not established.
- What writes `quote_token_to_status`, and what statuses other than 0 mean.
- The form of perpetual DEX that `0x2bfcbb0` selects (`+0x378` of a DEX is
  `0x8000000000000000`).

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors.

Runtime logs: [`offline.log`](offline.log).

```
python3 research/work-items/RE-010-i11358-spot-send-fee/check.py
```
