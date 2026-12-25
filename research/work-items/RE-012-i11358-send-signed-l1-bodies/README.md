# RE-012 #11358: `send-signed-action` signs 18 more L1 payloads

- Component ID: node runtime (`src/hl-node`), issue #11358, follow-up to
  [`RE-012-i11358-send-signed-action`](../RE-012-i11358-send-signed-action/README.md)
  ("how JSON reaches the MessagePack body of the other L1 actions").
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the two tables and the `named.tsv` rows;
  inference where marked.
- Scope: the MessagePack body that the L1 route `0x36aaf10` of the signer
  `0x36c5350` hashes, for 18 of the 71 L1 payloads. Excluded: the other L1
  payloads, the 21 signer arms, the send, and byte identity of any function.

Static reading only. The target was not run. Only keys made inside the tests
were used. Nothing was sent.

## Observed in the target

1. For each of the 18 indices (tag - 0x86) 2, 3, 4, 6, 12, 14, 15, 18, 19,
   26, 35, 36, 37, 38, 39, 64, 65, 66, entry `i` of `0x79acd0` (used by
   `0x36c3000`) returns true at `0x36c3024`, so the request carries an expiry,
   and entry `i` of `0x79b290` (used by `0x36c5350`) selects the L1 pad
   `0x36c5382`, which calls `0x36aaf10`.
2. The bodies and `Agent` digests of these payloads for case 0 (Local, no
   vault, no expiry) and case 3 (Mainnet, vault `0x03..03`, expiry 123) are
   the rows of [`RE-005-node115-action-named-wire`](../RE-005-node115-action-named-wire/README.md)
   `named.tsv` (pinned by its manifest; checked here).

`check.py` checks the 36 table entries, the FDE starts of `0x36c3000`,
`0x36c5350` and `0x36aaf10`, the `named.tsv` manifest digest, the presence of
cases 0 and 3 for every covered index, and that `COVERED` in the source equals
its list. Each of the 36 one-bit table changes is reported exactly once.

## Inferences

- The body is the reader's `Action` (`0x2bd34f0`) written by the writer crate
  with the map flag set and the human-readable flag clear, i.e.
  `rmp_serde::to_vec_named`. This is supported by the equality of all 34
  readable target rows with the reconstruction's output, not by a reading of
  the writer's code.
- Index 39 (`updateLeverage`): its zero-filled probe has `leverage: 0`, which
  the reader refuses (`NonZeroU32`). It is checked by changing that one field
  to 7, which changes only the last byte of the target row.

## In `hl-node`

- `src/hl-node/src/l1_action_body.rs`: field-by-field conversion from the
  reader crate (`node115-alt-trading-action-deserialize`) to the writer crate
  (`node115-alt-trading-action-serialize`) for the 18 payloads, then
  `to_vec_named`. Any other payload returns `None`.
- `src/hl-node/src/send_signed.rs`: `build_request_for` takes the parsed
  action; `run` uses it. Unit bodies are unchanged; payloads that are still
  not covered stop with the same "MessagePack body is not built" line.
- `src/hl-node/tests/send_signed_action.rs`: the process test that expected
  `cancel` to stop unsigned now uses `evmRawTx`; a new test signs `cancel`,
  `order`, `updateLeverage` and `scheduleCancel` on Testnet and Mainnet and
  recovers the wallet from the printed signature, with the `noop` body as a
  negative control.

## Limits

- 53 L1 payloads still stop unsigned, and the 21 signer arms are unchanged.
- No byte comparison of any function; no byte window is registered.
- The request is not serialized or sent.

## Evidence

Change types: non-ui

Proof of change: the unit tests rebuild the body of every readable covered
`named.tsv` row (17 indices x 2 cases = 34 rows) from its JSON and compare the
bytes and the `Agent` digest; every uncovered row that parses returns `None`.
User JSON with long aliases, other key order, `20.10` and an omitted `f`
produces the target's short form. Five source mutants (`to_vec`, forced `f`,
`limit_px`<-`sz`, `weight + 1`, wrong grouping) each fail the tests (see
`offline.log`).

Runtime logs: [`offline.log`](offline.log).

```
python3 research/work-items/RE-012-i11358-send-signed-l1-bodies/check.py
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- l1_action_body send_signed
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_signed_action
```

Next question: the bodies of the remaining L1 payloads (spot/perp deploy,
vault and staking actions), whose reader and writer types differ more.
