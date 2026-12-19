# RE-001-node115-foundation-node-artifacts-owner

Target: Hyperliquid node 115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the binary is read as data.

## What this packet does

Moves 23 registered windows (3,022 bytes) of the `node_artifacts` types (IndexedArtifactSerde,
IndexedArtifactContentSerde, SignedIndexedUpload, NodeArtifact, NodeMetadata, VisorMetadata, HotfixMetadata,
HotfixArgs, PublisherBinaryMetadata) from component `foundation` to `node-runtime`. Only the component field
changes: labels, extents, match status and dependency tags stay (0x14ff880 keeps `vendored-crates`).
No window is newly matched or newly registered; this is an owner correction, not new credit.

## Observations (offline.log, review.tsv)

- 20 windows load a node_artifacts type or variant name from their own code: the `expecting` bodies load
  `struct T` from .rodata, the content-enum `visit_str` bodies load `NodeMetadata` through a .data.rel.ro
  (&str) slot filled by an R_X86_64_RELATIVE relocation, and the four typed `IndexedArtifact<M>` reads call
  0x14ff880 and `drop_in_place<IndexedArtifactSerde>` (0x150c210).
- 0x14ff880 (serde_json `Value::deserialize_struct` for the IndexedArtifactSerde visitor) is called by those four
  reads and calls 0x1577810 (visit_array of IndexedArtifactSerde).
- 0x15001f0 (visit_enum of IndexedArtifactContentSerde) is called from 0x1506410, the derived
  `Deserialize for IndexedArtifactContentSerde` (registered node-runtime).
- 0x15b68f0 (HotfixArgs field visitor) is called from 0x157af30, the HotfixArgs map decoder (registered node-runtime).
- 0x59ff7b0 (the other HotfixArgs field-visitor copy) has neither a type-name load nor a call edge to or from a
  node_artifacts-labelled window, so it stays in foundation (verdict "kept").

## Inference

The node_artifacts types are the artifact-update metadata of the node runtime: their derive strings sit beside
`download_signed_indexed_upload`, `node artifact updater` and `update_node_artifact` in .rodata, and 29 sibling
windows of these types were already registered `node-runtime` (alt-state-type-decoders, harness-rematch-05,
fp-node-runtime, node-runtime-artifact-map-decoders). The owner table (RE-001-node115-function-owners/type-owners.tsv)
lists IndexedArtifactSerde as split (foundation 2, node-runtime 1); node-runtime-lead agreed to the move on 2026-12-18.
The .rodata neighbourhood is an observation; the owner choice is an inference from it and from the sibling windows.

Not moved on purpose: `drop_in_place` windows of these types keep their `rust-core` tag and component, and the
`L1Map<K, V>` generic windows stay foundation (base-type rule).

## Files

- candidates.tsv: the 24 windows checked (foundation windows whose label names a node_artifacts type, minus L1Map
  and drop glue, plus 0x14ff880).
- verify.py: rechecks every candidate against the ELF and registry; `--apply` moves the checked ones and appends rows
  to RE-001-node115-function-owners/moved-windows.tsv (so packets built before the move replay with moved.restore).
- review.tsv, summary.json: output after the move; moved.tsv: the 23 moves; offline.log: the commands and outputs.

Replay: `python3 verify.py --out DIR` from any directory, then compare DIR/review.tsv and DIR/summary.json.
