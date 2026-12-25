# RE-012 #11358: `send-signed-action` signs 19 more L1 payloads (wave 2)

- Component ID: node runtime (`src/hl-node`), issue #11358, follow-up to
  [`RE-012-i11358-send-signed-l1-bodies`](../RE-012-i11358-send-signed-l1-bodies/README.md)
  (its next question: "the bodies of the remaining L1 payloads").
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the two tables and the `named.tsv` rows;
  inference where marked.
- Scope: the MessagePack body that the L1 route `0x36aaf10` of the signer
  `0x36c5350` hashes, for 19 more of the 71 L1 payloads (37 in total).
  Excluded: the other 34 L1 payloads, the 21 signer arms, the send, and the
  byte identity of any function.

Static reading only. The target was not run. Only keys made inside the tests
were used. Nothing was sent.

## Observed in the target

1. For each of the 19 indices (tag - 0x86) below, entry `i` of `0x79acd0`
   (used by `0x36c3000`) returns true at `0x36c3024`, so the request carries
   an expiry. Entry `i` of `0x79b290` (used by `0x36c5350`) selects the L1 pad
   `0x36c5382`, which calls `0x36aaf10`.

   | index | payload | index | payload |
   |---:|---|---:|---|
   | 7 | `createVault` | 55 | `startFeeTrial` |
   | 22 | `validatorL1Stream` | 74 | `borrowLend` |
   | 28 | `spotUser` | 78 | `agentSetAbstraction` |
   | 31 | `subAccountModify` | 79 | `userOutcome` |
   | 32 | `subAccountTransfer` | 80 | `gossipPriorityBid` |
   | 33 | `subAccountSpotTransfer` | 81 | `agentSendAsset` |
   | 42 | `vaultDistribute` | 82 | `hip3LiquidatorTransfer` |
   | 43 | `vaultModify` | 84 | `authorizeAqav2Role` |
   | 44 | `vaultTransfer` | 89 | `trailingStop` |
   | | | 91 | `cDeposit2` |

2. The bodies and `Agent` digests of these payloads for case 0 (Local, no
   vault, no expiry) and case 3 (Mainnet, vault `0x03..03`, expiry 123) are
   the rows of [`RE-005-node115-action-named-wire`](../RE-005-node115-action-named-wire/README.md)
   `named.tsv`, pinned by its manifest.

`check.py` checks the 38 table entries, the FDE starts of `0x36c3000`,
`0x36c5350` and `0x36aaf10`, and the `named.tsv` manifest digest. It also
checks that every added index has cases 0 and 3 and that the `type` of those
rows is the payload named above. Finally, `COVERED` in the source must equal
the union of the first packet's 18 indices and these 19. Each of the 38
one-bit table changes is reported exactly once. The first packet's
`check.py` now requires its 18 indices to be a subset of `COVERED` rather
than equal to it. That is the only change to that packet.

## Inferences

- As in the first packet, the body is `rmp_serde::to_vec_named` of the
  writer crate's `Action`. This rests on the equality of all 38 added
  target rows (19 indices × 2 cases) with the reconstruction's output, not
  on a reading of the writer's code.
- The probes fill `Option` fields with a value: `createVault` has no
  `maxUsdcFee`, and the others are filled. So the encoding of an absent
  `vaultModify.allowDeposits`, `subAccountModify.name`, `borrowLend.amount`,
  `gossipPriorityBid.maxGas` or `trailingStop.activationPx` comes from the
  writer crate's attributes (`nil`, not skipped). No target row tests it.

## In `hl-node`

- `src/hl-node/src/l1_action_body.rs`: 19 more field-by-field conversions
  from the reader crate (`node115-alt-trading-action-deserialize`) to the
  writer crate (`node115-alt-trading-action-serialize`). `COVERED` grows from
  18 to 37. The unit test now compares 72 rows instead of 34, and a new
  test, `each_bool_of_a_covered_row_is_its_own_field`, flips each bool. The
  row test's
  uncovered-payload control uses `SystemSpotSendAction` in place of the
  now-covered `vaultTransfer`.
- `src/hl-node/tests/send_signed_action.rs`: the process test also signs
  `vaultTransfer` and `subAccountTransfer` on Testnet and Mainnet and
  recovers the wallet from the printed signature. The `noop` body is the
  negative control.

## Limits

- `l1_action_body` does not build 34 L1 payloads: 0, 5, 8–10, 13, 16, 17,
  20, 21, 23–25, 27, 30, 41, 45–47, 56–60, 67, 68, 70–72, 83, 86–88, 90.
  Three of them (0 `noop`, 5 `claimRewards`, 72 `agentEnableDexAbstraction`)
  are unit structs, which `send_signed::unit_body` already signs. That
  leaves 31 L1 payloads that stop unsigned. The 21 signer arms are unchanged.
- No byte comparison of any function; no byte window is registered.
- The request is not serialized or sent.

## Evidence

Change types: non-ui

Proof of change: the unit tests rebuild the body of every readable covered
`named.tsv` row (36 indices × 2 cases = 72 rows) from its JSON and compare
the bytes and the `Agent` digest. Every uncovered row that parses returns
`None`. The probes set every bool to `false`, so a new test sets each of the
18 `false` fields of the covered case-0 rows to `true`, one at a time. Each
change must alter exactly its own byte of the target row, from `c2` to `c3`.
Six source mutants were run. Five failed the row test in round 1: a negated
`subAccountTransfer.isDeposit`, a swapped `Aqav2Role`, a dropped
`activationPx`, a forced `maxUsdcFee` and a swapped `BoleOperation`. The
sixth, a `vaultModify` bool swap, passed the row test because both probe
bools are `false`. It fails once the flip test is in place (round 2). See
`offline.log`.

Runtime logs: [`offline.log`](offline.log).

```
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave2/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies/check.py
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- l1_action_body send_signed
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_signed_action
```

Next question: the validator/system payloads (`VoteGlobalAction`,
`validatorL1Vote`, `SetGlobalAction`, the `VoteEth*` bridge votes) and the
deploy payloads (`spotDeploy`, `perpDeploy`, `outcomeDeploy`), whose reader
and writer types differ more.
