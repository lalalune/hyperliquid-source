# RE-002 · Small-dependency versions and licences against the build records (#11390)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Scope: the native libraries and small crates of the small-dependencies lane (zstd, RocksDB, jemalloc, socket2, secp256k1, blst).
No windows are registered and no byte credit is claimed.

## Question

Which releases of these dependencies does #115 link, do the reconstruction lockfiles build the same releases, and what licences do
the #115 releases carry?

## Observations

All numbers come from [offline.log](offline.log); [results.json](results.json) holds the full output of [reconcile.py](reconcile.py).

- `ZSTD_versionNumber` at `0x620dd50` (registered window `node115-zstd-link-620dd50`) is `f3 0f 1e fa b8 0a 29 00 00 c3`:
  it returns 10506, so the linked Zstandard C library is **1.5.6**. On crates.io, zstd-sys 2.0.10 to 2.0.13 bundle 1.5.6.
- `.rodata` holds `rocksdb_build_git_tag:v8.1.1` and the jemalloc version `5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7`.
- Vendor directory names in panic locations: `socket2-0.4.10`, `socket2-0.5.7` and an unversioned `socket2`; `secp256k1-0.29.0`,
  `secp256k1-0.30.0` and an unversioned `secp256k1`; `secp256k1-sys-0.10.0` and an unversioned `secp256k1-sys`; unversioned `blst`
  and `rocksdb`. Unversioned directories are resolved with the release fits in
  [versions.tsv](../RE-002-node115-data-objects/versions.tsv), dropping releases that have their own versioned directory:
  `secp256k1` = 0.31.1, `secp256k1-sys` = 0.11.0, `blst` = 0.3.17, `rocksdb` = 0.21.0. The unversioned `socket2` still fits
  0.5.10, 0.6.5 and 0.6.7.
- The reconstruction builds native code in three workspaces (see
  [RE-002-i3929-native-source-licenses](../RE-002-i3929-native-source-licenses/README.md)): `src/hl-node`,
  `src/node115-db/rocksdb-checkpoint` and `src/node115-risk-spot-keyed-refresh`. Their lockfiles are compared below as
  "integrated"; `any_src_lock` in results.json counts every `Cargo.lock` under `src/`.

| Package | #115 links | Integrated lockfiles | Status |
| --- | --- | --- | --- |
| `zstd-sys` | zstd C 1.5.6 | `2.2.0+zstd.1.6.0` | **differs** |
| `librocksdb-sys` | RocksDB 8.1.1 | `0.11.0+8.1.1` | equal |
| `tikv-jemalloc-sys` | jemalloc `5.3.0-1-ge13ca99` | `0.6.1+5.3.0-1-ge13ca99` | equal (C version) |
| `rocksdb` | 0.21.0 | 0.21.0 | equal |
| `blst` | 0.3.17 | none | **absent** |
| `socket2` | 0.4.10, 0.5.7, one unversioned | 0.6.5 | **differs**: 0.4.10 and 0.5.7 missing |
| `secp256k1` | 0.29.0, 0.30.0, 0.31.1 | 0.29.0 | **differs**: 0.30.0 and 0.31.1 missing |
| `secp256k1-sys` | 0.10.0, 0.11.0 | 0.10.0 | **differs**: 0.11.0 missing |

`blst` occurs in no reconstruction build. Only the upstream lockfiles shipped inside the vendored `alloy-consensus-2.1.1` and
`alloy-eips-2.1.1` name it (0.3.16), and those are not builds.

Licences of the #115 releases, read from the published `.crate` archives. Each archive matched the `cksum` of the crates.io index:

| Release | `license` | Licence files (up to two directories deep) |
| --- | --- | --- |
| zstd-sys 2.0.13+zstd.1.5.6 | MIT/Apache-2.0 | LICENSE, LICENSE.Apache-2.0, LICENSE.BSD-3-Clause, LICENSE.Mit, zstd/COPYING, zstd/LICENSE |
| librocksdb-sys 0.11.0+8.1.1 | MIT/Apache-2.0/BSD-3-Clause | rocksdb/COPYING, rocksdb/LICENSE.Apache, rocksdb/LICENSE.leveldb, snappy/COPYING |
| rocksdb 0.21.0 | Apache-2.0 | LICENSE |
| tikv-jemalloc-sys 0.6.1 | MIT/Apache-2.0 | LICENSE-APACHE, LICENSE-MIT, jemalloc/COPYING |
| socket2 0.4.10, 0.5.7 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT |
| secp256k1 0.29.0, 0.30.0, 0.31.1 | CC0-1.0 | LICENSE |
| secp256k1-sys 0.10.0, 0.11.0 | CC0-1.0 | LICENSE, depend/secp256k1/COPYING |
| blst 0.3.17 | Apache-2.0 | **none** (no file in the archive matches licen or copying) |

All are permissive. zstd-sys 2.0.13 stands in for the 2.0.10 to 2.0.13 range.

## Inferences

- The reconstruction does not yet build the #115 Zstandard: `src/node115-db` vendors zstd-sys 2.2.0 (zstd 1.6.0), while
  [RE-002-node115-zstd-source-link](../RE-002-node115-zstd-source-link/README.md) places the #115 bodies with 2.0.13. An integrated
  build that should reproduce the zstd windows needs a 1.5.6 release.
- socket2 0.4.10 and 0.5.7 come from the hyper fork and hyper 0.14.29
  ([RE-002-node115-socket2-version-callers](../RE-002-node115-socket2-version-callers/README.md)); no integrated lockfile pins
  either release.
- Three secp256k1 crates (0.29.0, 0.30.0, 0.31.1) over two C blocks (sys 0.10.0 and 0.11.0) are linked; the reconstruction has one.
- A release that links blst 0.3.17 must take the Apache-2.0 text from outside the published archive.

## Unknowns

- Which zstd-sys release in 2.0.10 to 2.0.13, and tikv-jemalloc-sys 0.6.0 or 0.6.1: the version constants checked here do not
  separate them.
- The release of the unversioned `socket2` directory.
- Features. Window labels naming the legacy decoders `ZSTDv01` to `ZSTDv07` occur in the native shards (counts in
  the log), so #115 links zstd with legacy support. `cargo tree` on `src/node115-db/rocksdb-checkpoint` enables zstd-sys
  `default`, `legacy` and `zdict_builder`, the same set as the zstd source-link probe, so the zstd feature set agrees; only the
  release differs. Features of the other packages were not evaluated.
- lz4-sys, libz-sys and bzip2-sys are not bound by a version constant here.

## Reproduce

From the repository root, with the #115 binary in place:

    python3 research/work-items/RE-002-node115-small-deps-version-reconciliation/reconcile.py
    python3 research/work-items/RE-002-node115-small-deps-version-reconciliation/reconcile.py --crates DIR

`DIR` holds the twelve pinned `.crate` archives from `https://static.crates.io/crates/NAME/NAME-VERSION.crate`; the script refuses
an archive whose SHA-256 differs from its pin. `tests/test_node115_small_deps_version_reconciliation.py` checks the binary-derived part
against results.json. Lockfile fields are a snapshot of the commit named at the top of offline.log; `verify()` lists drift in
`lock_drift` instead of failing, so a later lockfile fix does not break the test.
