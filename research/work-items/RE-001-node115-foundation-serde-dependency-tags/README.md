# RE-001 node 115: dependency tag for 64 foundation serde deserializer monomorphs (issue 3906)

- Lead review of foundation registrations. Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 64 windows (325,051 B) registered as first-party `foundation` are compiled matches whose symbol is a
  `rmp_serde::decode::Deserializer::any_inner` or `serde_json::de::Deserializer::deserialize_struct` monomorph
  (the visitor of a state type is inlined into it). Inside foundation, 872 windows with the same label prefixes
  already carry `dependency: vendored-crates`; 65 did not, in one case within a single packet shard
  (`foundation-p07-json-second-band-b`: 4 untagged next to tagged siblings). This commit adds the tag to 64 of them. Only the
  `dependency` field changes; ids, extents, labels, sources, relocations and match status are untouched, and the
  windows stay under component `foundation`. No new window, no denominator or gate change.

## Evidence

- Observation ([tag.py](tag.py), [review.tsv](review.tsv), [offline.log](offline.log)): every listed window is
  component `foundation`, has no dependency tag, has a label starting with one of the three prefixes in `PREFIXES`,
  has its registered `target_body_sha256` over the #115 extent, and contains at least one direct call.
  Counts: 872 tagged before, 65 untagged; 936 tagged after, 1 untagged (below).
- By shard: `fp-foundation.json` 57 (alt-decode3/5/7/18, p02-decode, state-json-readers, abci-tracker-json,
  foundation-median-stream-json), `serde-family-b.json` 3, `foundation-p07-json-second-band-b.json` 4.
- Kept untagged: `node115-i3920-p05r-3fea760` (3,782 B, `dex-registry-p05-second-rematch.json`), because
  `tests/test_dex_registry_p05_second_rematch_115.py` pins its dependency as none. Left to the dex-registry lane.
- The changes are appended to `RE-001-node115-function-owners/moved-windows.tsv` (old and new component
  `foundation`, new dependency `vendored-crates`); its MANIFEST digest is rebound.

## Inference and limits

- Rule: published-crate functions carry their dependency tag (swarm brief, rule i), so these bytes count as
  dependency code registered under foundation, not first-party credit. Their bodies are mostly the inlined derived
  visitor; the tag follows the symbol, as for the 872 siblings.
- The label is the symbol of the compiled body that matched, not a #115 symbol: #115 is stripped.
- Other components keep the same kind of monomorph without a tag (for example 75 action-wire and 64 staking rmp
  `any_inner` windows). That is for their leads to decide; this commit only makes foundation consistent with itself.
- `serde-family-b-1eda470` keeps its label (`BackstopLiquidator`) although its body loads
  `struct EthEventId with 5 elements`; the label question is left to the risk lane that reviewed that packet.

## Check

```sh
python3 -B research/work-items/RE-001-node115-foundation-serde-dependency-tags/tag.py
python3 -B tools/run_tests.py --only test_foundation_serde_dependency_tags_115.py
```

The first command prints `0 of 1 untagged windows to tag` on the registry after this commit.
