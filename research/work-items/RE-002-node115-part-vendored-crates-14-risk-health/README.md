RE-002-node115-part-vendored-crates-14-risk-health
===================================================

One node #115 function on the vendored-crates part 14 list (issue #11389): 0x2ebed90 (474 bytes), the
serde_json `SerializeMap::serialize_entry` that writes the `health` entry of the risk type
`BoleAccountHealth`. Its only caller is the `BoleAccountHealth` writer 0x2f0fd90 (call at 0x2f0fe06, key
`health` at 0x643e5a), and it calls the `BoleHealthStatus` writer 0x2edeef0. Both of those are registered
already (research/byte-windows/fp-risk.json) and are not credited here. The window is upstream serde code
(dependency vendored-crates), instantiated over the node's risk types.

Build: the trading-state encoder library of RE-002-node115-trading-state-encoders with the edits of
RE-002-node115-part-vendored-crates-14-reserve-rmp, plus a model of the two risk types appended to
`l/src/exch.rs` (plan.json `edit`):
- `BoleHealthStatus`: four unit variants in camelCase, in the order fullLiquidatable, partialLiquidatable,
  atRisk, healthy. The order is read from the jump table of 0x2edeef0 (0x641f68: index 0 goes to the
  `fullLiquidatable` block, 1 to `partialLiquidatable`, 2 to `atRisk`, 3 to `healthy`). Four variants make
  `None` of `Option<BoleHealthStatus>` the tag 4 (`cmp byte ptr [rbx], 4` at 0x2ebee36).
- `BoleAccountHealth { token_to_state, health: Option<BoleHealthStatus>, health_factor }` in camelCase. The
  `tokenToState` and `healthFactor` types are stand-ins (`L1Map<BoleToken, f64>`, `Option<f64>`); they do
  not enter this window.
- Build device: `BoleHealthStatus` is also given to the serializers directly (`all::<BoleHealthStatus>()`), so
  its writer has a second caller. Whether the match needs this device is not tested.

Observations (offline.log)
- Control, `--plain` (no risk model): the target does not match.
- `--rebuild DIR --write` and `--rebuild DIR`: 1 of 1 matches, and the rebuilt body equals the stored one.
- `python3 packet.py`: 1 function, 474 bytes, 443 raw-equal. Every byte outside the relocation fields is
  equal; callee sizes 7 equal, 0 different. 4 of 4 negative controls are rejected.

Limits
- Relocation fields are recorded from #115, not linked.

Rebuild after upstream harness change (2026-12-23)
- 891efa0788 changed the shared encoder harness (SeqMap through indexmap serde_seq; two LevelSummary roots removed), so
  the plan edit for SeqMap no longer applied. plan.json now carries two edits that restore the earlier harness text.
  The rebuild with them gives the stored bodies again (last entry of offline.log).

Registry status (2026-12-23)
- The window of this packet was dropped as a duplicate in merge 855a03e3e8: the same extent was registered
  concurrently from source as node115-health-entry-2ebed90 (research/work-items/RE-007-i3916-health-entry,
  component risk). This packet stays as an independent rebuild of 0x2ebed90 and adds no registry credit; its shard
  is empty.
