# RE-014: node #115 u128 remainder migration validation packet

- **Work item:** `RE-014-node115-u128-remainder-migration-validation`
- **Task:** `RE-014` (`Migration validation`, P2; depends on `RE-001`).
- **Target:** Linux x86-64 `hl-node` #115, size **105,896,032** bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Base checkout:** `15351440b8da18fdc752332db4df876ce3c39193` (`upstream/main`).
- **Status:** Phase 0 and offline packet verification complete; target
  validation Phases 1 and 2 are **not-run**; authenticated target availability
  is **blocked** by a 134-byte Git LFS pointer.
- **No gate, no activation:** no `src/node115-u128-remainder` component is
  created or activated and no component gate is changed.
- **No production keys:** no keys, signing, chain action or money movement are
  involved; none were used.
- **Bounded question:** can the retired node94 unsigned-128 remainder component
  (nonzero-divisor value rule) be validated for node #115 as a bounded reusable
  implementation while preserving target, address and compiler mismatches and
  without inheriting retired addresses, activating a component, advancing a
  gate, or duplicating existing #115 `__umodti3`/`__udivti3` provenance?

This packet selects the `u128-remainder` entry from
`research/migration.json`'s `unmatched_migration_candidates` (which also lists
the excluded sibling `u128-division`). It pins the retired implementation from
local Git object blobs, freezes 18 boundary cases against an independent
integer-modulo oracle, preserves all mismatches, and stops at the planning and
offline-verification boundary because authenticated node #115 target bytes are
not hydrated.

## Historical candidate and mismatch preservation

Historical source is read only from local Git objects at
`c3b77a8e84c3f2b10db7a2a69b6b66bfddea93d4`, immediately before migration commit
`8fd8db680ec4bfef40996e5616bce3d5156d0b86` retired the path. The candidate is
absent from the active tree.

| Retired file | Git blob | Size | SHA-256 |
| --- | --- | ---: | --- |
| `src/node94-u128-remainder/README.md` | `54b7e77ef943fcc052ea1d8cb508ff3a0e9794f6` | 2027 | `741020112d66de68b097309eccdfdfe388fff3ad4c9d50592c51547375321b6b` |
| `src/node94-u128-remainder/input_only_driver.rs` | `b26dde630dcd734dcfcfcb923562235099cc1500` | 1132 | `2b61af32482b6ea6c3c7f358c5366ec9a14565d1364e42d9d07a667885219395` |
| `src/node94-u128-remainder/lib.rs` | `07a97c5262c90eac3a1e64f2032f46e31913a966` | 1528 | `3646981ca7eb1a1cac4ebca77d26b035dc58ca49cb3a88e8d2263f64fc353b3c` |
| `src/node94-u128-remainder/unit-vectors.tsv` | `a9d5de53b88b45df0d8a95994a25085d26d2122b` | 1400 | `8331af3b177680a02da0bea4da6681bade4c6c94c0e620846dc714a2092cec89` |

Preserved mismatches (also enumerated in `records.json`):

- **Target identity:** node94 SHA-256
  `3b7179cd967d1b13b683e05debfc685ad4c750e918226402d5d575eff1c0459f`
  (91,774,280 bytes) versus node #115 target identity above.
- **Address:** historical node94 leaf `0x565f7f0..0x565f8b5` versus the node #115
  validation coordinate `__umodti3` at `0x63efd70..0x63efe35`, file offset
  `0x63eed70`, length 197 bytes. The historical address is preserved only as
  retired metadata and is **not inherited**.
- **Compiler correspondence:** node94 used Rust 1.94.1; the existing #115
  `__umodti3` source-build anchor reproduces 197/197 bytes with Rust 1.95.0.
  The retired build recipe is not inherited as #115 proof.
- **Anchor migration:** retired `RE-004-u128-remainder-94` is replaced by the
  existing `RE-002-node115-umodti3-source-build` anchor. That anchor's 197 bytes
  are cited by reference and not re-counted or rebuilt.
- **Sibling boundary:** `u128-division` and `src/node94-u128-division` are
  excluded; its existing #115 anchor is
  `RE-002-node115-u128-division-source` (`__udivti3`, `0x63efec0..0x63eff7e`,
  190 bytes).

## Census and non-duplication check

`census.json` deterministically pins local files. In this base checkout:

- `research/migration.json` (SHA-256
  `099098d3bd52e22210f08790d7ac8c1289bc17d577a7983b5f904fa199691f7d`)
  marks both `u128-division` and `u128-remainder` as
  `unmatched_migration_candidates`; `u128-remainder` is selected here.
- `docs/TASKS.md` line 30 defines RE-014: "Validate a bounded reusable
  implementation against #115; preserve mismatches and do not inherit old
  addresses".
- 51 existing RE-014 work-item directories (692 files) and the single RE-014
  progress row contain **0** matches for the selected overlap identifiers
  `node94-u128`, `u128-division`, `u128-remainder`, `udivti3`, `umodti3`.
- `docs/COMPONENTS.md` lists 52 implementation paths, including
  `src/node115-u128-binary64` but no retired `node94-u128` path.
- `docs/PROGRESS.md` rows 15356 and 15357 record the existing #115
  `__udivti3` (190/190) and `__umodti3` (197/197) source-build anchors.
- `artifacts/node/115/hl-node` is present only as the 134-byte LFS pointer with
  observed SHA-256
  `ee8e8dce60b77e09c651ad07f5498816d2c2c8cfe9bd88e920f62594c2489f0e`,
  declaring `oid sha256:a6e2897c...b5301` and `size 105896032`.

## Frozen cases and phases

`cases.json` freezes 18 cases: the 13 retired unit vectors plus 5 independent
boundary controls. Every case has `expected: not-run`,
`observation: not-run`, `classification: pending-phase1`, a nonzero divisor,
and a `frozen_remainder_hex` checked by Python big-integer modulo. Target
observation is not claimed.

- **Phase 0 (complete):** scope, historical blob pins, mismatch map and
  non-duplication census.
- **Phase 0 target availability (blocked):** LFS pointer only; target bytes are
  not hydrated.
- **Phase 1 (not-run):** node #115 target-byte/semantic validation of the
  nonzero-divisor value rule at `0x63efd70..0x63efe35`.
- **Phase 2 (not-run):** case-by-case target observation and mismatch
  preservation; any captured execution requires separate explicit approval.
- **Phase 3 (complete):** offline manifest, payload, oracle and mutation
  controls.
- **Phase 4 (not-run):** node #115 source component activation; no path is
  created or copied and no gate advances.

## Reproduce

From the checkout root:

```sh
(cd research/work-items/RE-014-node115-u128-remainder-migration-validation && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-014-node115-u128-remainder-migration-validation/verify_packet.py \
  --packet-dir research/work-items/RE-014-node115-u128-remainder-migration-validation --repo .
python3 -m unittest discover -s tests \
  -p 'test_re014_node115_u128_remainder_migration_validation.py' -v
```

## Explicit not-run / authorization boundaries

- Target byte read/inspection: **not-run** (`target_bytes_read: false`).
- Captured target execution: **not-run**; requires new explicit approval for
  exact question, target hash, arguments, fixtures, isolation and limits.
- Live network: **not-run**; no sockets or remote fetches used during packet
  verification.
- Signing/chain action/money: **not-run**; no production keys used.
- GitHub issues/comments/reviews/self-approval/merge/deploy: **none**.
- Push/publishing: **none**; local commit/patch only.
- Gate advancement and source activation: **none**.

## Provider / model / client disclosure

- Provider: `divebar`
- Model: `deepseek-flash`
- Client: `pi coding agent`
