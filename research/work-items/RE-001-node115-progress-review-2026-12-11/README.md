# RE-001: node #115 module and gate review, 2026-12-11

- Component ID: all 23 components in `research/components.json`, plus six crates that had no owning component.
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `a01d63c5fe93e75d36c97401630282f1f268cb83`. This is `main` after 230 contributor pull requests were merged and `develop` was integrated. Fixes found by this review landed afterwards, as listed below.
- Claim status: observation for build/test results and evidence-file checks; reviewer judgement (independently re-checked) for gate support.
- Scope included: every registered implementation path, every Python test listed as gate evidence in `research/progress.json`, and each component's four gate claims. Excluded: target execution, runtime capture, network access and chain actions. This review requests no gate and changes no gate.

## Method

One reviewer agent per component read the component's scope, its gate claims and evidence list, and its first-party totals in `research/catalogue/byte-coverage.json`. It ran `cargo test --offline --locked` for every implementation path, with a separate target directory per component, and retried without `--locked` only where no lockfile exists. It also ran every Python test listed as gate evidence. It then rated each gate against its definition in `research/progress.json`. One more reviewer handled the crates with no owning component.

Two independent skeptic agents re-checked every claimed gate rated `partially_supported` or `unsupported`. Each was told to refute the rating, meaning to show the gate is met for the full declared scope. A rating is upheld unless both skeptics refute it.

The orderbook reviewer missed `src/node115-twap-quantity`, so the coordinating session built and tested that crate (4 tests passed). All structured results are in [`review.json`](review.json).

## Component status

Columns: paths reviewed; paths that build; paths with no `Cargo.toml` (bare `lib.rs` packets built only by direct `rustc`); Rust tests passed/failed; built paths with no tests; and the reviewed rating of each gate.

| Component | Paths | Build | No manifest | Rust tests passed/failed | No tests | mapped | built | behavior | identity |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | --- |
| `foundation` | 50 | 43 | 7 | 166/0 | 21 | partial | partial | partial | unsupported |
| `serialization` | 26 | 24 | 2 | 126/0 | 8 | partial | partial | partial | not claimed |
| `storage` | 8 | 8 | 1 | 97/0 | 0 | partial | partial | partial | unsupported |
| `transport` | 19 | 18 | 1 | 109/0 | 7 | partial | partial | partial | unsupported |
| `consensus` | 20 | 20 | 5 | 179/0 | 4 | partial | partial | partial | unsupported |
| `node-runtime` | 15 | 14 | 2 | 92/0 | 0 | partial | partial | unsupported | unsupported |
| `abci` | 7 | 7 | 0 | 106/0 | 0 | partial | supported | partial | unsupported |
| `action-wire` | 12 | 12 | 0 | 50/0 | 0 | partial | supported | partial | not claimed |
| `action-dispatch` | 11 | 11 | 0 | 50/0 | 0 | partial | supported | partial | unsupported |
| `exchange` | 15 | 15 | 5 | 54/0 | 2 | partial | partial | partial | unsupported |
| `orderbook` | 16 | 16 | 1 | 79/0 | 1 | partial | partial | partial | not claimed |
| `risk` | 24 | 23 | 1 | 139/0 | 1 | partial | partial | partial | partial |
| `assets` | 18 | 18 | 8 | 66/0 | 2 | partial | partial | partial | partial |
| `fees` | 9 | 6 | 3 | 35/0 | 1 | partial | partial | partial | not claimed |
| `vaults` | 7 | 7 | 0 | 54/0 | 0 | partial | supported | partial | unsupported |
| `bridge` | 6 | 6 | 0 | 22/0 | 0 | partial | partial | partial | not claimed |
| `evm` | 10 | 10 | 0 | 43/0 | 0 | partial | partial | partial | unsupported |
| `staking` | 7 | 7 | 0 | 75/0 | 0 | partial | supported | partial | unsupported |
| `dex-registry` | 3 | 3 | 0 | 10/0 | 0 | partial | supported | partial | unsupported |
| `l1-shared` | 6 | 6 | 0 | 39/0 | 0 | partial | supported | partial | partial |
| `info-api` | 3 | 3 | 1 | 18/0 | 0 | partial | partial | partial | unsupported |
| `evm-rpc` | 7 | 7 | 0 | 47/0 | 0 | partial | supported | partial | unsupported |
| `constants` | 4 | 4 | 0 | 20/0 | 0 | supported | supported | partial | partial |

Totals: 303 registered paths reviewed. 288 build. 37 have no Cargo manifest. 1,676 Rust tests passed and 0 failed, and 47 built paths have no tests. Every Python evidence test passes once the ignored FDE index (`make fde-index`) exists; without it, closure tests raise `FileNotFoundError` for `work/index/node-115-fde.tsv`.

## Gate-status finding

`research/progress.json` (reviewed 2026-11-27) accepts mapped, built and behavior for all 23 components: 69/92 gates (75.00%). Against the gate definitions, this review rates **10 of those 69 accepted gates fully supported**:

- `built` is supported for abci, action-wire, action-dispatch, vaults, staking, dex-registry, l1-shared, evm-rpc and constants.
- `mapped` is supported for constants.

Every other accepted gate is rated partially supported, or unsupported for node-runtime `behavior`. Skeptics upheld every disputed rating: in 118 skeptic checks, only one vote (storage `built`) refuted. The recurring reasons are:

- **mapped**: inventories are panic-Location reference scans. They miss functions with no panic site (serde visitors, `Debug`/`Display`, inlined and monomorphized code, async state machines), and `total_function_windows` is null for every component.
- **built**: 37 registered paths have no Cargo manifest or lock, and several crates have no `Cargo.lock`, so they do not build from a pinned lock as the definition requires.
- **behavior**: tests are self-derived from statically extracted constants or hand-written scenarios. None is a differential or target-grounded test over the full component scope.
- **identity**: correctly false everywhere. First-party matches are 4,514 relocation-qualified windows (1,272,928 bytes; 12 raw-equal windows) out of 83,719,936 target `.text` bytes.

This packet does not edit gates. Whether to withdraw the 2026-11-27 acceptances is a maintainer decision. The generated tables keep reporting `research/progress.json` until it is changed.

## Defects found and fixed

- `src/hl-node/Cargo.toml` declared `serde` and `serde_json` twice after the merge of PR #8020. Cargo could not parse the manifest, and `tests/test_hl_node_workspace_115.py` errored. Fixed: `hl-node` now builds and passes its tests offline.
- Six crates merged from pull requests had no owning component. They are now registered in `research/components.json` as the review assigned them:
- `src/node115-asset-metadata-encoder` → `serialization`
- `src/node115-context-encoder` → `abci`
- `src/node115-info-request-value` → `info-api`
- `src/node115-link-staking-logical-state` → `staking`
- `src/node115-quantity-preparation-adapter` → `assets`
- `src/node115-rlp-flag-pair` → `serialization`

## Open issues recorded, not fixed here

- `src/node115-link-staking-logical-state` uses the same package name as `src/node115-link-staking-state`, which has an incompatible API.
- The action-wire review notes that the RE-010 business FDEs `0x44e5db0` (`<[V] as Concat>::concat`) and `0x1680500` (`core::fmt::write`) are foundation code, so the EIP-712 digest and template-decoder entry points are still unbound.
- dex-registry byte windows include outcome/question action enums and an 18-variant registerAsset/setOracle enum that may belong to other components.
- The assets and info-api reviewers suggest that nine crates registered under other components belong to theirs. They are not moved here:
  - `src/node115-f64-powi-leaf` (registered elsewhere) → suggested `assets`
  - `src/node115-price-list-retain` (registered elsewhere) → suggested `assets`
  - `src/node115-quantity-notification` (registered elsewhere) → suggested `assets`
  - `src/node115-quantity-preparation-adapter` (registered elsewhere) → suggested `assets`
  - `src/node115-quantity-source` (registered elsewhere) → suggested `assets`
  - `src/node115-signed-scalar` (registered elsewhere) → suggested `assets`
  - `src/node115-three-digit-decimal` (registered elsewhere) → suggested `assets`
  - `src/node115-replica-response-json` (registered elsewhere) → suggested `info-api`
  - `src/node115-json-string-scanner` (registered elsewhere) → suggested `info-api`
  - `src/node115-json-error-position` (registered elsewhere) → suggested `info-api`
- Per-component remaining gaps, most important first, are in `review.json` under `remaining_gaps`.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-progress-review-2026-12-11/verify.py
make fde-index   # needed by the closure tests
python3 -m unittest tests.test_progress_review_2026_12_11
```

`verify.py` recomputes the totals from `review.json`. It checks that every implementation path registered in `research/components.json` exists and was reviewed, that the six newly registered crates sit under the components the review assigned, and that the table above matches the record. It must reject three negative controls: an inflated supported-gate count, a dropped crate and an edited table row.

## Results and limitations

This is a static review at one commit. Agent ratings are judgements bound to the cited files and were re-checked adversarially; they are not a proof. Build results come from rustc 1.95.0 offline, with the vendored and path dependencies present at the source commit.

Next question: for each component, what target-bound function denominator, such as FDE/CFG ownership closure, would let `mapped` be accepted for the full scope? That denominator is a prerequisite for meaningful `behavior` and `identity` gates.
