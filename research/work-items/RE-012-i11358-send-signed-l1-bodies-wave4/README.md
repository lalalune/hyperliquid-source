# RE-012 #11358: `send-signed-action` signs 10 more L1 payloads (wave 4)

- Component ID: node runtime (`src/hl-node`), issue #11358, follow-up to
  [`RE-012-i11358-send-signed-l1-bodies-wave3`](../RE-012-i11358-send-signed-l1-bodies-wave3/README.md)
  (its next question: the validator-set payloads, then the oracle payloads).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the two tables and the `named.tsv` rows;
  inference where marked.
- Scope: the MessagePack body that the L1 route `0x36aaf10` of the signer
  `0x36c5350` hashes, for 10 more of the 71 L1 payloads (62 in total).
  Excluded: the other 9 L1 payloads, the 21 signer arms, the send, and the
  byte identity of any function.

Static reading only. The target was not run. Only keys made inside the tests
were used. Nothing was sent.

## Observed in the target

1. For each of the 10 indices (tag - 0x86) below, entry `i` of `0x79acd0`
   (used by `0x36c3000`) returns true at `0x36c3024`, so the request carries
   an expiry. Entry `i` of `0x79b290` (used by `0x36c5350`) selects the L1 pad
   `0x36c5382`, which calls `0x36aaf10`.

   | index | payload | index | payload |
   |---:|---|---:|---|
   | 9 | `ForceIncreaseEpochAction` | 25 | `SetGlobalAction` |
   | 10 | `liquidate` | 30 | `SignValidatorSetUpdateAction` |
   | 16 | `RegisterValidatorAction` | 46 | `VoteEthFinalizedValidatorSetUpdateAction` |
   | 17 | `CValidatorAction` | 60 | `CSignerAction` |
   | 24 | `validatorL1UpdateReferenceOracle` | 67 | `finalizeEvmContract` |

2. The bodies and `Agent` digests of these payloads for case 0 (Local, no
   vault, no expiry) and case 3 (Mainnet, vault `0x03..03`, expiry 123) are
   the rows of [`RE-005-node115-action-named-wire`](../RE-005-node115-action-named-wire/README.md)
   `named.tsv`, pinned by its manifest.

`check.py` checks the 20 table entries, the FDE starts of `0x36c3000`,
`0x36c5350` and `0x36aaf10`, and the `named.tsv` manifest digest. It also
checks that every added index has cases 0 and 3 and that the `type` of those
rows is the payload named above (fixstr or `str8`). Finally, `COVERED` in the
source must equal the union of the three earlier packets' 52 indices and
these 10. Each of the 20 one-bit table changes is reported exactly once. The
wave-3 `check.py` now requires its indices to be a subset of `COVERED`
rather than equal to it, and its manifest no longer pins the two source
files, which this packet pins. Those are the only changes to that packet.

## Inferences

- As in the earlier packets, the body is `rmp_serde::to_vec_named` of the
  writer crate's `Action`. This rests on the equality of all 20 added target
  rows (10 indices × 2 cases) with the reconstruction's output, not on a
  reading of the writer's code.
- The probes leave every map, set and list of these payloads empty
  (`validatorsAndSignatures`, `liquidator_to_assets`, `profiles`,
  `oraclePxs`, `externalPerpPxs`, `pxs`). They also pick one variant of each
  enum (`Cross`, `register`, `unjailSelf`, `create`). The filled forms checked by
  `filled_wave4_collections_keep_their_contents` are the writer crate's
  (pairs as 2-arrays, profiles as `power-validator-signer` from
  RE-005-i3912-validator-set-rmp, minimal-hex `U256`), not target rows.
- `L1Map` values are copied in their own form (ring stays ring, tree stays
  tree). No target row has a non-empty map, so the order of a non-sorted
  ring is not checked.

## Odd-length hex in signatures

A signature `r` of `"0x5"` reads as zero. The reader in
`node115-alt-trading-action-deserialize/src/bytes.rs` writes one hex pair per
two digits and returns `len / 2` bytes, so a single digit is dropped. Vendored
`impl-serde` 0.4.0 `from_hex_raw` would keep it as one byte. This is not
changed here: 5eedfa6c95 restored this text, because the odd-length fix
(70aab5258d) made 8 registered windows of `RE-010-alt-action-deserializers`
stop matching. The crate tests pin even-length hex as the #115 behaviour. The
new test therefore uses even-length `r`/`s` (`"0x05"`, `"0x0006"`). The
wave-3 process test's `"s":"0x2"` signs a zero `s`. Whether #115 refuses or
zeroes odd-length input from a real user is not shown by any row here.

## In `hl-node`

- `src/hl-node/src/l1_action_body.rs`: 10 more field-by-field conversions
  from the reader crate to the writer crate, with helpers `l1_map`,
  `decimal`, `validator_set`, `unvalidated_string`, `node_ip` and
  `c_validator` (all three `CValidatorAction` variants). `COVERED` grows
  from 52 to 62. The row test now compares 122 rows instead of 102. The
  bool-flip test covers 21 `false` fields instead of 19 (the new ones are
  `CValidatorAction.register.profile.delegations_disabled` and `unjailed`).
  The zero-hex test covers addresses 21 (was 17), hashes 6 (was 5) and `U256` 10 (was
  6). A new test, `filled_wave4_collections_keep_their_contents`, encodes 12
  filled or other-variant bodies (non-empty sets, maps and lists,
  `Isolated`, `voteJail`, `jailSelf`, `firstStorageSlot`, `changeProfile`,
  `unregister`, non-zero `R_bytes`/`s_bytes`) and compares their JSON form.
  The uncovered-payload control uses a `perpDeploy` `setOracle` instead of the
  now-covered `VoteEthFinalizedValidatorSetUpdateAction`.
- `src/hl-node/tests/send_signed_action.rs`: the process test also signs a
  one-profile `VoteEthFinalizedValidatorSetUpdateAction` and `CSignerAction`
  `unjailSelf` on Testnet and Mainnet, and recovers the wallet from the
  printed signature. The `noop` body is the negative control.

## Limits

- `l1_action_body` does not build 9 L1 payloads: 0, 5, 8, 20, 21, 27, 68,
  72, 90. Three of them (0 `noop`, 5 `claimRewards`, 72
  `agentEnableDexAbstraction`) are unit structs, which
  `send_signed::unit_body` already signs. That leaves 6 L1 payloads that stop
  unsigned: 8 `evmRawTx`, 20 `VoteGlobalAction`, 21 `validatorL1Vote`,
  27 `spotDeploy`, 68 `perpDeploy`, 90 `outcomeDeploy`. The 21 signer arms are
  unchanged.
- No byte comparison of any function; no byte window is registered.
- The request is not serialized or sent.

## Evidence

Change types: non-ui

Proof of change: the unit tests rebuild the body of every readable covered
`named.tsv` row (61 indices × 2 cases = 122 rows) from its JSON and compare
the bytes and the `Agent` digest. Every uncovered row that parses returns
`None`. Seven source mutants were run, each alone (`offline.log`):

| mutant | result |
|---|---|
| M1 validator profile `validator`/`signer` swapped | caught (filled test) |
| M2 `newActiveEpoch` taken from `nonce` | caught (filled test) |
| M3 `liquidate` `user`/`defaultLiquidator` swapped | caught (zero-hex test, filled test) |
| M4 `register.unjailed` taken from `delegations_disabled` | caught (bool-flip test) |
| M5 `SetGlobalAction` pair elements swapped | caught (filled test) |
| M6 `RegisterValidatorAction` `R_bytes`/`s_bytes` swapped | caught (filled test) |
| M7 `firstStorageSlot` written as `customStorageSlot` | caught (filled test) |

M1, M2, M5, M6 and M7 pass the row test because the probes are empty or
zero, so for them the catch is against the writer crate's form, not a target
row.

Runtime logs: [`offline.log`](offline.log). The mutants come from
[`mutants.sh`](mutants.sh), run from the repository root (it keeps a copy of
the source under `work/` and restores it).

```
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave4/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave3/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies-wave2/check.py
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies/check.py
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- l1_action_body send_signed
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_signed_action
```

Next question: `VoteGlobalAction` (20) and `validatorL1Vote` (21), whose
probes each pick one of many nested variants, then the three deploy payloads
(27, 68, 90) and `evmRawTx` (8).
