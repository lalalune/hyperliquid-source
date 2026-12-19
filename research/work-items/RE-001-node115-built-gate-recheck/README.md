# RE-001: do the registered #115 crates build from their locks?

- Components: all 23. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Sources: commit `13d77f4c8` plus the changes of `d828ebc27`, with nothing else uncommitted. Later commits are not
  covered by the run.
- Claim status: observation for builds and tests; reviewer judgement for what they mean. No gate changes.

The [December 11 review](../RE-001-node115-progress-review-2026-12-11/README.md#gate-status-finding) rated 14 of
the 23 accepted `built` gates partially supported. This packet repeats the build part of that review.

## Result

[recheck.py](recheck.py) ran `cargo +1.95.0 test --offline --locked` on every first-party lock under a
registered path, with an empty `CARGO_HOME`. All 375 crates build and pass: 4,891 tests passed and none failed.
Seven of them have no tests, so for those the run only shows that they compile. Per-crate results are in
[builds.tsv](builds.tsv). Two crates belong to several components and appear once under each, so the rows add up
to 378 crates and 4,905 tests.

The previous run left five crates that needed crates.io packages. Their packages are now in the repository:
`archive-block`, `checkpoint-hash` and `rocksdb-checkpoint` under
[storage offline locks](../RE-009-node115-storage-offline-locks/README.md), and
`node115-l1-block-number-precompile` and `node115-transient-rollback-branches/physical` beside their crates.
No first-party lock names a registry package any more.

| Component | Crates | Build and pass | Tests passed | Pass with no tests |
| --- | ---: | ---: | ---: | ---: |
| `foundation` | 53 | 53 | 450 | 0 |
| `serialization` | 34 | 34 | 288 | 0 |
| `storage` | 13 | 13 | 221 | 0 |
| `transport` | 19 | 19 | 275 | 0 |
| `consensus` | 23 | 23 | 341 | 0 |
| `node-runtime` | 15 | 15 | 424 | 0 |
| `abci` | 9 | 9 | 278 | 0 |
| `action-wire` | 14 | 14 | 213 | 0 |
| `action-dispatch` | 11 | 11 | 358 | 0 |
| `exchange` | 15 | 15 | 245 | 0 |
| `orderbook` | 25 | 25 | 186 | 0 |
| `risk` | 48 | 48 | 311 | 7 |
| `assets` | 21 | 21 | 161 | 0 |
| `fees` | 10 | 10 | 157 | 0 |
| `vaults` | 8 | 8 | 92 | 0 |
| `bridge` | 7 | 7 | 136 | 0 |
| `evm` | 16 | 16 | 153 | 0 |
| `staking` | 11 | 11 | 172 | 0 |
| `dex-registry` | 3 | 3 | 42 | 0 |
| `l1-shared` | 7 | 7 | 85 | 0 |
| `info-api` | 4 | 4 | 81 | 0 |
| `evm-rpc` | 8 | 8 | 156 | 0 |
| `constants` | 4 | 4 | 80 | 0 |

At that snapshot every registered path had a manifest and a lock. On December 11, 37 had no manifest.

## Later direct Rust builds

At `c950e84a5cb88ed876bf0cb183f73429d1cd341d` the current-tree check stopped at
`src/node115-risk-spot-price-route` because it had no Cargo.lock. Two later Risk
paths used direct rustc commands. Their existing build scripts compile vendored
dependencies with Cargo 1.95.0, offline and locked, then pass the resulting
rlibs to rustc 1.95.0. Neither probe adds a row to the 375-crate snapshot.

Since 2d76f443e1 `src/node115-risk-spot-price-route` has its own Cargo.toml and
Cargo.lock, so the check now treats it like any other locked path newer than the
snapshot (counted, no build credit) and only spot-prune remains a direct probe.

| Later source | Locked provider | Repeated fixture results |
| --- | --- | --- |
| [spot-prune](../RE-007-risk-spot-prune/build.sh) | `src/node115-risk-spot-keyed-refresh`, including indexmap 2.7.1, rayon 1.10.0 and tikv-jemallocator 0.6.0 | 3 passed per build |

The check binds each path to its two tracked Rust files, the provider's main source,
manifest and lock, and the matching packet's build script, record and compiled body.
A missing lock on a registered Cargo path still fails. The direct checks authenticate
inputs only. To repeat the builds, run each linked script with bash and a fresh
output directory from the repository root. Only synthetic tests ran.

Both fresh objects matched their archived function bytes. The original packet
verifiers failed their final `records.json` equality check on this checkout.
A second checkout root reproduced changes confined to six relocation symbol
names per packet. The 836-byte route still has 13 differences outside the
19 recorded fields. Prune still has a 1,103-byte source and 1,061-byte target.
Neither qualifies. [Offline evidence](offline.log) retains both failures, the
target and source digests, and the input corruption controls. No gate change.

## What this means for the 14 partial ratings

| Components | December 11 objection | Now |
| --- | --- | --- |
| foundation, storage, consensus, node-runtime, exchange, risk, fees | Some registered paths had no manifest or lock, or did not build | Objection answered |
| serialization, transport, orderbook, assets, info-api | Missing manifests, and the code covers only part of the scope | The manifest part is answered; the scope part stands |
| bridge, evm | The code covers only part of the scope | Stands |

The first row supports re-rating seven `built` gates, which is a maintainer decision. It says nothing about
scope: the review noted the same limited coverage for several components it rated supported. Passing tests are
not evidence for the `mapped`, `behavior` or `identity` gates. Two of the exchange crates the review named,
`node115-exchange-freeze-prelude` and `node115-symbol-prefix`, are still not linked into `src/hl-node`.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-built-gate-recheck/recheck.py              # check the records
python3 research/work-items/RE-001-node115-built-gate-recheck/recheck.py --run TMPDIR # rebuild; rewrites builds.tsv
python3 -m unittest tests.test_built_gate_recheck_115
```

The check fails if a registered Cargo path loses its manifest or lock, or if a crate that passed here starts to
need the registry. It does not rebuild anything, so later compile errors need `--run`. Three negative
controls cover a changed result, a missing row and a path without a lock. Nothing here runs the captured node.
