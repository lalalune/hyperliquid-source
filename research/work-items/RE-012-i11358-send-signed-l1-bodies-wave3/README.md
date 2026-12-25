# RE-012 #11358: `send-signed-action` signs 15 more L1 payloads (wave 3)

- Component ID: node runtime (`src/hl-node`), issue #11358, follow-up to
  [`RE-012-i11358-send-signed-l1-bodies-wave2`](../RE-012-i11358-send-signed-l1-bodies-wave2/README.md)
  (its next question: the validator/system payloads).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the two tables and the `named.tsv` rows;
  inference where marked.
- Scope: the MessagePack body that the L1 route `0x36aaf10` of the signer
  `0x36c5350` hashes, for 15 more of the 71 L1 payloads (52 in total).
  Excluded: the other 19 L1 payloads, the 21 signer arms, the send, and the
  byte identity of any function.

Static reading only. The target was not run. Only keys made inside the tests
were used. Nothing was sent.

## Observed in the target

1. For each of the 15 indices (tag - 0x86) below, entry `i` of `0x79acd0`
   (used by `0x36c3000`) returns true at `0x36c3024`, so the request carries
   an expiry. Entry `i` of `0x79b290` (used by `0x36c5350`) selects the L1 pad
   `0x36c5382`, which calls `0x36aaf10`.

   | index | payload | index | payload |
   |---:|---|---:|---|
   | 13 | `NetChildVaultPositionsAction` | 59 | `SystemUsdClassTransferAction` |
   | 23 | `validatorL1Status` | 70 | `SystemApproveBuilderFeeAction` |
   | 41 | `ValidatorSignWithdrawalAction` | 71 | `SystemSendAssetAction` |
   | 45 | `VoteEthDepositAction` | 83 | `l1ValidatorVoteBridgeDeposit` |
   | 47 | `VoteEthFinalizedWithdrawalAction` | 86 | `voteL1Hash` |
   | 56 | `SystemBoleAction` | 87 | `voteAbciDigest` |
   | 57 | `SystemSpotSendAction` | 88 | `activateOutcomeDeployer` |
   | 58 | `deployerSendToEvmForFrozenUser` | | |

2. The bodies and `Agent` digests of these payloads for case 0 (Local, no
   vault, no expiry) and case 3 (Mainnet, vault `0x03..03`, expiry 123) are
   the rows of [`RE-005-node115-action-named-wire`](../RE-005-node115-action-named-wire/README.md)
   `named.tsv`, pinned by its manifest.

`check.py` checks the 30 table entries, the FDE starts of `0x36c3000`,
`0x36c5350` and `0x36aaf10`, and the `named.tsv` manifest digest. It also
checks that every added index has cases 0 and 3 and that the `type` of those
rows is the payload named above. Type names of 32 bytes or more are `str8`
(`d9 len`) rather than fixstr, so this check reads both. Finally, `COVERED`
in the source must equal the union of the two earlier packets' 37 indices
and these 15. Each of the 30 one-bit table changes is reported exactly once.
The wave-2 `check.py` now requires its indices to be a subset of `COVERED`
rather than equal to it. That is the only change to that packet apart from
its manifest.

## Inferences

- As in the earlier packets, the body is `rmp_serde::to_vec_named` of the
  writer crate's `Action`. This rests on the equality of all 30 added target
  rows (15 indices × 2 cases) with the reconstruction's output, not on a
  reading of the writer's code.
- The probes leave `validatorL1Status.v`, `SystemBoleAction.wei` and the
  three `Option` fields of `SystemSendAssetAction` as `nil`, so their filled
  encodings come from the writer crate. The process test signs one
  `SystemSendAssetAction` with `sourceDexOrSpot` set, checked by recovery
  against the same reconstruction, not against a target row.
- The probes use zero signatures (`r = s = 0x0`). The minimal-hex form of
  the non-zero `0x1f` that the zero-hex test expects (`a4 "0x1f"`) is the
  writer crate's, not a target row.
- `NetChildVaultPositionsAction` probes have empty sets, so the order of a
  non-empty `BTreeSet` is not checked.

## In `hl-node`

- `src/hl-node/src/l1_action_body.rs`: 15 more field-by-field conversions
  from the reader crate (`node115-alt-trading-action-deserialize`) to the
  writer crate (`node115-alt-trading-action-serialize`), with helpers for
  `Signature`, `Hash`, `Index`, `EthEventId` and `BoleOperation`. `COVERED`
  grows from 37 to 52. The row test now compares 102 rows instead of 72,
  and the bool-flip test covers 19 `false` fields instead of 18 (the new one
  is `SystemUsdClassTransferAction.toPerp`). A new test,
  `each_zero_hex_field_of_a_covered_row_is_its_own_field`, replaces each
  zero address (17), hash (5) and minimal-hex `U256` (6) of the covered
  case-0 rows with a non-zero value, one at a time. The body must equal the
  target row with only that value's own text changed. The uncovered-payload control
  uses `VoteEthFinalizedValidatorSetUpdateAction` in place of the
  now-covered `SystemSpotSendAction`.
- `src/hl-node/tests/send_signed_action.rs`: the process test also signs
  `voteL1Hash` (non-zero signature) and `SystemSendAssetAction` on Testnet
  and Mainnet and recovers the wallet from the printed signature. The
  `noop` body is the negative control.

## Limits

- `l1_action_body` does not build 19 L1 payloads: 0, 5, 8, 9, 10, 16, 17,
  20, 21, 24, 25, 27, 30, 46, 60, 67, 68, 72, 90. Three of them (0 `noop`,
  5 `claimRewards`, 72 `agentEnableDexAbstraction`) are unit structs, which
  `send_signed::unit_body` already signs. That leaves 16 L1 payloads that
  stop unsigned. The 21 signer arms are unchanged.
- No byte comparison of any function; no byte window is registered.
- The request is not serialized or sent.

## Evidence

Change types: non-ui

Proof of change: the unit tests rebuild the body of every readable covered
`named.tsv` row (51 indices × 2 cases = 102 rows) from its JSON and compare
the bytes and the `Agent` digest. Every uncovered row that parses returns
`None`. The bool-flip and zero-hex tests check that each probed `false`,
zero address, zero hash and zero `U256` is its own field. Six source mutants
were run, each alone (`offline.log`):

| mutant | result |
|---|---|
| M1 `EthEventKind::Deposit` written as `InvalidatedWithdrawal` | caught (row test, zero-hex test) |
| M2 `SystemUsdClassTransferAction.toPerp` forced `false` | caught (bool-flip test) |
| M3 `activateOutcomeDeployer.venueName` written empty | survives: the probe's venue is `""` |
| M4 `Signature` `r` and `s` swapped | caught (zero-hex test only) |
| M5 `VoteEthFinalizedWithdrawalAction` `user`/`destination` swapped | caught (zero-hex test only) |
| M6 `SystemSendAssetAction` source/destination dex swapped | survives: both probes are `nil` |

M4 and M5 pass the row test, because the probe values are equal. Strings
that the probes leave empty and `Option`s that they leave `nil` are not
checked by any target row. That holds for M3, M6 and the other empty or
`nil` fields of the wave-3 payloads.

Runtime logs: [`offline.log`](offline.log). The mutants come from [`mutants.sh`](mutants.sh), run from the repository root (it keeps a copy of the source under `work/` and restores it).

```
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave3/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave2/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies/check.py
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- l1_action_body send_signed
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_signed_action
```

Next question: the validator-set payloads (`VoteEthFinalizedValidatorSetUpdateAction`,
`SignValidatorSetUpdateAction`, `RegisterValidatorAction`, `CValidatorAction`,
`CSignerAction`), then `VoteGlobalAction`, `SetGlobalAction`, the oracle
update and the deploy payloads.
