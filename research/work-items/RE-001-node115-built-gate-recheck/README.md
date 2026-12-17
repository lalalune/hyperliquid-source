# RE-001: do the registered #115 crates build from their locks?

- Components: all 23. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `637a6f4cb`, checked out clean, with `node115-risk-question-template` rerun after the fix below.
- Claim status: observation for builds and tests; reviewer judgement for what they mean. No gate changes.

The [December 11 review](../RE-001-node115-progress-review-2026-12-11/README.md#gate-status-finding) rated 14 of
the 23 accepted `built` gates partially supported. This packet repeats the build part of that review.

## Result

[recheck.py](recheck.py) ran `cargo +1.95.0 test --offline --locked` on every first-party lock under a
registered path, with an empty `CARGO_HOME`. 363 of 368 crates build and pass: 4,700 tests passed and none
failed. Four of the passing crates have no tests. Per-crate results are in [builds.tsv](builds.tsv). Two crates
belong to several components and appear once under each, so the rows add up to more than 368.

This second run found breakage that had reached `main` unnoticed. All of it is fixed:

- `node115-risk-spot-keyed-refresh`: its vendored `cc` lacked `src/target/`, which `.gitignore` had excluded.
- `net-utils`: an integration test called `IpSemaphore::metric_name`, which had been removed on purpose.
- `node115-risk-question-template`: its lock needed crates.io packages that were already in the repository. Its
  byte-identical rebuild test was skipped without a registry cache and now always runs.

| Component | Crates | Build and pass | Tests passed | Pass with no tests |
| --- | ---: | ---: | ---: | ---: |
| `foundation` | 51 | 51 | 434 | 0 |
| `serialization` | 34 | 34 | 288 | 0 |
| `storage` | 13 | 10 | 187 | 0 |
| `transport` | 19 | 19 | 268 | 0 |
| `consensus` | 23 | 23 | 338 | 0 |
| `node-runtime` | 15 | 15 | 409 | 0 |
| `abci` | 9 | 9 | 273 | 0 |
| `action-wire` | 14 | 14 | 212 | 0 |
| `action-dispatch` | 11 | 11 | 353 | 0 |
| `exchange` | 15 | 15 | 231 | 0 |
| `orderbook` | 25 | 25 | 179 | 0 |
| `risk` | 43 | 43 | 301 | 4 |
| `assets` | 21 | 21 | 159 | 0 |
| `fees` | 10 | 10 | 152 | 0 |
| `vaults` | 8 | 8 | 88 | 0 |
| `bridge` | 7 | 7 | 116 | 0 |
| `evm` | 16 | 14 | 130 | 0 |
| `staking` | 11 | 11 | 166 | 0 |
| `dex-registry` | 3 | 3 | 40 | 0 |
| `l1-shared` | 7 | 7 | 85 | 0 |
| `info-api` | 4 | 4 | 78 | 0 |
| `evm-rpc` | 8 | 8 | 147 | 0 |
| `constants` | 4 | 4 | 80 | 0 |

Every registered path now has a manifest and a lock; on December 11, 37 had no manifest. Five crates do not
build, because their locks need crates.io packages that are not in the repository:

| Component | Crate | Packages needed |
| --- | --- | ---: |
| storage | `src/node115-db/archive-block` | 309 |
| storage | `src/node115-db/checkpoint-hash` | 251 |
| storage | `src/node115-db/rocksdb-checkpoint` | 40 |
| evm | `src/node115-l1-block-number-precompile` | 68 |
| evm | `src/node115-transient-rollback-branches/physical` | 2 |

## What this means for the 14 partial ratings

| Components | December 11 objection | Now |
| --- | --- | --- |
| foundation, consensus, node-runtime, exchange, risk, fees | Some registered paths had no manifest or lock, or did not build | Objection answered |
| storage | One path had no manifest | That path builds; three nested crates need crates.io |
| serialization, transport, orderbook, assets, info-api | Missing manifests, and the code covers only part of the scope | The manifest part is answered; the scope part stands |
| bridge, evm | The code covers only part of the scope | Stands; two evm crates also need crates.io |

The first row supports re-rating six `built` gates, which is a maintainer decision. It says nothing about
scope: the review noted the same limited coverage for several components it rated supported. Passing tests are
not evidence for the `mapped`, `behavior` or `identity` gates. Two of the exchange crates the review named,
`node115-exchange-freeze-prelude` and `node115-symbol-prefix`, are still not linked into `src/hl-node`.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-built-gate-recheck/recheck.py              # check the records
python3 research/work-items/RE-001-node115-built-gate-recheck/recheck.py --run TMPDIR # rebuild; rewrites builds.tsv
python3 -m unittest tests.test_built_gate_recheck_115
```

The check fails if a registered path loses its manifest or lock, or if a crate that passed here starts to
need the registry. It does not rebuild anything, so later compile errors need `--run`. Three negative
controls cover a changed result, a missing row and a path without a lock. Nothing here runs the captured node.
