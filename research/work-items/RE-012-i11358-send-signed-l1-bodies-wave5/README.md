# RE-012 #11358: `send-signed-action` signs `evmRawTx` and `spotDeploy` (wave 5)

- Component ID: node runtime (`src/hl-node`), issue #11358, follow-up to
  [`RE-012-i11358-send-signed-l1-bodies-wave4`](../RE-012-i11358-send-signed-l1-bodies-wave4/README.md).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: the two tables and the `named.tsv` rows are observations.
  Inferences are marked.
- Scope: the MessagePack body that the L1 route `0x36aaf10` of the signer
  `0x36c5350` hashes, for 2 more of the 71 L1 payloads (64 in total).
  Excluded: the other 7 L1 payloads, the 21 signer arms, the send, and the
  byte identity of any function.

This is static reading only. The target was not run, only keys made inside
the tests were used, and nothing was sent.

## Observed in the target

1. For index 8 (`evmRawTx`) and index 27 (`spotDeploy`) (tag - 0x86),
   entry `i` of `0x79acd0` (used by `0x36c3000`) returns true at
   `0x36c3024`, so the request carries an expiry. Entry `i` of `0x79b290`
   (used by `0x36c5350`) selects the L1 pad `0x36c5382`, which calls
   `0x36aaf10`.
2. The bodies and `Agent` digests of these payloads for case 0 (Local, no
   vault, no expiry) and case 3 (Mainnet, vault `0x03..03`, expiry 123) are
   the rows of [`RE-005-node115-action-named-wire`](../RE-005-node115-action-named-wire/README.md)
   `named.tsv`, pinned by its manifest. `evmRawTx` is `{type, data: bin8 ""}`.
   `spotDeploy` is `setTokenAnnotation` with token 0, empty strings, a
   `displayName` of `""` (present, not nil) and no keywords.

`check.py` checks the 4 table entries, the FDE starts of `0x36c3000`,
`0x36c5350` and `0x36aaf10`, and the `named.tsv` manifest digest. It also
checks that each added index has cases 0 and 3 and that the `type` of those
rows is the payload named above. `COVERED` in the source must equal the
union of the four earlier packets' 62 indices and these 2. Each of the 4
one-bit table changes is reported exactly once. The wave-4 `check.py` now
requires its indices to be a subset of `COVERED` rather than equal to it,
and its manifest no longer pins the two source files, which this packet now
pins. Those are the only changes to that packet.

## Inferences

- As in the earlier packets, the body is `rmp_serde::to_vec_named` of the
  writer crate's `Action`. This rests on the 4 added target rows being equal
  to the reconstruction's output, not on a reading of the writer's code.
- The rows fix only `setTokenAnnotation`. The other 15 `spotDeploy` variants
  and all filled values are copied field by field into the writer crate's
  types. `filled_wave5_spot_deploys_keep_the_writer_forms` checks them
  against that crate's forms, not against target rows: `fullName`,
  `blacklistUsers` and `nSeededLevels` are skipped when absent,
  `noHyperliquidity` is skipped when false, pairs are 2-arrays and
  `evmRawTx` data is raw bytes. `RegisterToken` wraps its `TokenSpec` in
  `Unvalidated` in the reader and `RegisterToken2` does so in the writer.
  Both are transparent, so the bytes do not depend on it.
- `Token` is `usize` in the reader and `u64` in the writer. On x86-64 the
  cast is lossless.

## Why not `perpDeploy` (68)

The writer crate builds `Hip3DeployAction` map payloads as vectors of pairs
unless its `hip3-maps` feature is on. hl-node does not turn it on.
[`RE-002-i11389-hip3-l1map-entries`](../RE-002-i11389-hip3-l1map-entries/README.md)
shows that #115 writes `SetDeployerFees` and `SetOpenInterestCaps` as maps.
The form of the other map variants (`SetMarginTableIds`,
`SetFundingMultipliers`, `SetFundingInterestRates`, `SetFundingClamps`,
`SetMarginModes`) has no evidence here. Covering 68 needs that question
settled first, so the uncovered controls now use `perpDeploy`.

## In `hl-node`

- `src/hl-node/src/l1_action_body.rs`: conversions for `EvmRawTx` and for
  all 16 `SpotDeployAction` variants (`spot_deploy`). `COVERED` grows from
  62 to 64, and the row test compares 126 rows instead of 122. The probes add
  no `false` or zero-hex fields, so those counts stay at 21 and
  [21, 6, 10]. The new test `filled_wave5_spot_deploys_keep_the_writer_forms`
  encodes 21 bodies covering every `spotDeploy` variant and a 3-byte
  `evmRawTx`, and compares their JSON form. The uncovered-payload control
  uses a `perpDeploy` `registerAsset` in place of the now-covered `evmRawTx`.
- `src/hl-node/tests/send_signed_action.rs`: the process test also signs
  `evmRawTx` `0x0102` and `spotDeploy` `setDeployerLabel` on Testnet and
  Mainnet, then recovers the wallet from the printed signature. The `noop`
  body is the negative control. The process control for a payload without a
  body is now `perpDeploy` `registerAsset` (with `marginTableId` 1, because
  the reader refuses 0), and it still exits 3 unsigned.

## Limits

- `l1_action_body` does not build 7 L1 payloads: 0, 5, 20, 21, 68, 72 and
  90. Three of them (0 `noop`, 5 `claimRewards`, 72
  `agentEnableDexAbstraction`) are unit structs, which
  `send_signed::unit_body` already signs. That leaves 4 L1 payloads that
  stop unsigned: 20 `VoteGlobalAction`, 21 `validatorL1Vote`,
  68 `perpDeploy` and 90 `outcomeDeploy`. The 21 signer arms are unchanged.
- No function is compared byte for byte, and no byte window is registered.
- The request is not serialized or sent.

## Evidence

Change types: non-ui

Proof of change: the unit tests rebuild the body of every readable covered
`named.tsv` row (63 indices × 2 cases = 126 rows) from its JSON, then
compare the bytes and the `Agent` digest. Every uncovered row that parses
returns `None`. Eight source mutants were run, one at a time (`offline.log`):

| mutant | result |
|---|---|
| M1 `evmRawTx` data dropped | caught (filled test) |
| M2 `registerSpot` pair swapped | caught (filled test) |
| M3 `noHyperliquidity` forced false | caught (filled test) |
| M4 `startPx`/`orderSz` swapped | caught (filled test) |
| M5 annotation `category`/`description` swapped | caught (filled test) |
| M6 `enableQuoteToken` written as `disableQuoteToken` | caught (filled test) |
| M7 `spotDeploy` left unconverted | caught (row test, filled test) |
| M8 `registerToken2.fullName` dropped | caught (filled test) |

M1 to M6 and M8 pass the row test, because the probes are empty or zero.
For them, the catch is made against the writer crate's form, not a target
row.

Runtime logs: [`offline.log`](offline.log). The mutants come from
[`mutants.sh`](mutants.sh), run from the repository root. It keeps a copy of
the source under `work/` and restores it.

```
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave5/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave4/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave3/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave2/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies/check.py
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- l1_action_body send_signed
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_signed_action
```

Next question: the form #115 uses for the five unproven Hip3 map payloads,
which decides `perpDeploy` (68). After that come `VoteGlobalAction` (20),
`validatorL1Vote` (21) and `outcomeDeploy` (90).
