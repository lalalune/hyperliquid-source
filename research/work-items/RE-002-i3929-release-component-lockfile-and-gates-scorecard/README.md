# RE-002 · Node #115 92-Component-Gate, Offline Lockfile, & 11-Release-Requirement Scorecard

Issue #3929 (Node #115 acceptance audit — unified quantitative ledger for all 92 component gates, all 27 core workspace/component `Cargo.lock` files + 361 top-level `src/` crates, and all 11 release requirements).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

What is the current live acceptance posture across all 92 component gates (`research/progress.json`), offline `Cargo.lock` containment across all 27 core `hl-node` workspace/component crates and 361 top-level `src/` crates, and all 11 release requirements of #3929?

Measured directly from the repository by [scorecard_audit.py](scorecard_audit.py) and preserved in [scorecard.json](scorecard.json):

### Acceptance-status correction

RR-09 and RR-10 are **partial**, not approved. Their offline and loopback evidence remains valid, but the integrated node states that its local blocks and roots cannot synchronize with #115. RR-08 is open, so those checks do not satisfy synchronization from the chosen network or APIs served from #115-synchronized state. The scorecard now rejects either network-dependent requirement becoming `approved` while RR-08 is open. This correction changes no component gate or byte-comparison credit.

### 1. 92 Component Acceptance Gates (`research/progress.json` vs `research/components.json`)

| Gate | Passed | Open | Invariant verified |
| --- | ---: | ---: | --- |
| `mapped` | 23 / 23 | 0 | All 23 components listed in both registries |
| `built` | 23 / 23 | 0 | Zero missing evidence files referenced in `progress.json` |
| `behavior` | 23 / 23 | 0 | Target-grounded behavioral test packets on disk |
| `identity` | 2 / 23 | 21 | 5 / 23 still have `total_function_windows: null` (0 invalid gate flips) |
| **Total** | **71 / 92** | **21 / 92** | Registry count only; the [December 11 review](../RE-001-node115-progress-review-2026-12-11/README.md#gate-status-finding) rated 10 gates fully supported at that earlier snapshot |

### 2. Offline `Cargo.lock` Containment Audit (27 Core Crates & 361 Top-Level `src/` Crates)

- **Core `hl-node` workspace + 26 direct component crates (27 total):** 27 / 27 have a committed
  `Cargo.lock` with 0 external `crates.io` sources.
- **All top-level `src/*/Cargo.toml` crates (361 in this snapshot):** 361 / 361 have a committed `Cargo.lock`
  with 0 external sources.
- **Nested first-party crates with their own lock (42):** 42 / 42 have 0 external sources. Earlier versions of
  this scorecard scanned only top-level crates and did not report four that needed crates.io.

#### Closed

| Crate | Before | After |
| --- | --- | --- |
| `src/action-dispatch` | 19 / 115 external packages; `--offline --locked` fails with `no matching package named serde` when the registry is not cached | 0 / 115 external; 250 tests pass with an empty `CARGO_HOME` |
| `src/exchange` | 19 / 201 external packages; the same failure through `action-dispatch` | 0 / 201 external; 128 tests pass with an empty `CARGO_HOME` |
| `src/node115-host-ip-gates` | no committed `Cargo.lock` | committed; no dependencies |
| `src/node115-risk-spot-hold-release` | 3 external packages; its byte-identical rebuild test fails uncached | 0 external; the rebuild is byte-identical with an empty `CARGO_HOME` ([packet](../RE-007-node115-risk-spot-hold-release/README.md)) |
| `src/net-utils` | 46 external packages for its optional features; does not resolve uncached | 0 external; all 11 tested feature sets pass with an empty `CARGO_HOME` ([packet](../RE-012-node115-net-utils-offline-lock/README.md)) |
| `src/node115-risk-spot-hold-reserve` | 3 external packages; does not build uncached | 0 external; the rebuild is byte-identical with an empty `CARGO_HOME` ([packet](../RE-007-node115-risk-spot-hold-reserve/README.md)) |
| `src/node115-risk-spot-keyed-refresh` | 15 external packages; does not build uncached | 0 external; the rebuild is byte-identical with an empty `CARGO_HOME` ([packet](../RE-007-node115-risk-spot-keyed-refresh/README.md)) |
| `src/node115-risk-spot-value` | 3 external packages; does not build uncached | 0 external; the partial body is unchanged ([packet](../RE-007-node115-risk-spot-value-fold/README.md)) |
| `src/node115-fees/indexed-credit` | 5 external packages; does not build uncached | 0 external; both function bodies are unchanged ([packet](../RE-004-node115-indexed-fee-credit/README.md)) |
| `src/node115-risk-margin-table` | 15 external packages; its rebuild test was skipped uncached | 0 external; both bodies rebuild byte-identical with an empty `CARGO_HOME` ([packet](../RE-007-node115-risk-margin-table/README.md)) |
| `src/node115-l1-block-number-precompile` | 68 external packages; does not build uncached | 0 external; 429/429 placed and 7 tests pass with an empty `CARGO_HOME` ([packet](../RE-011-node115-l1-block-number-precompile/README.md)) |
| `src/node115-transient-rollback-branches/physical` | 2 external packages; does not build uncached | 0 external; all 28 replay scripts pass with an empty `CARGO_HOME` ([packet](../RE-011-node115-transient-rollback-branches/README.md)) |
| `src/node115-db/{rocksdb-checkpoint,checkpoint-hash,archive-block}` | 40, 251 and 309 external packages; do not build uncached | 0 external; 33 tests pass with an empty `CARGO_HOME` ([packet](../RE-009-node115-storage-offline-locks/README.md)) |
| `node115-base` and five newer crates | 20, 20, 17, 12, 6 and 6 external packages after a merge on December 17; do not build uncached | 0 external ([packet](../RE-002-node115-restored-offline-locks/README.md)) |

`action-dispatch` and `exchange` now use the `[patch.crates-io]` paths that `src/hl-node/Cargo.toml` already used. No
package was added to the repository for these two. The first-party dependency graph in each lock is unchanged. Seven
published packages moved to the vendored versions: `cc` 1.13.0 → 1.12.0, `find-msvc-tools` 0.1.17 →
0.1.16, `memchr` 2.8.4 → 2.8.3, `secp256k1-sys` 0.10.1 → 0.10.0, and `serde`, `serde_core` and
`serde_derive` 1.0.230 → 1.0.229. These are the versions the integrated node build already locks; they
are not claimed to be the versions in the captured binary.

### 3. 11 Release Requirements Unified Ledger

| ID | Release Requirement | Status | Grounded evidence / primary blocker |
| --- | --- | --- | --- |
| RR-01 | First-party implementation | open | 71/92 gates (`2/23` `identity`), 0 unlisted `src/` dirs |
| RR-02 | Private forks & unassigned code | open | 8/8 `z_forks` reconstructed in `src/`, 368/382 Location-FDEs matched ([audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md)); 13 in `hyper-fork` and 1 in `reth-rpc-eth-types` remain |
| RR-03 | Public dependencies & system libs | open | All `src/` locks are offline; `hl-node` needs the same 7/7 shared libraries as #115 ([packet](../RE-012-i3929-hl-node-integrated-executable/README.md)) |
| RR-04 | Data & executable integration | open | 100% `.got`/`.got.plt`/C++ CIE (`4,677/4,677`) audited ([RE-002-i3929-release-relro-vtable-unwind-audit](../RE-002-i3929-release-relro-vtable-unwind-audit/README.md)); Rust `rust_eh_personality` 42.48 MB & `hl-node` `.text` (21.3% of the target in size) remain |
| RR-05 | Source & license closure | approved | Approved by verifier (`e2f3def23c`+`3b97347786`, [RE-002-i3929-release-source-license-bom](../RE-002-i3929-release-source-license-bom/README.md)): 0 unlinked compatible `src/` libs, 430/430 first-party `MIT`, 224/224 permissive vendored, 1,132 compiled C/C++ files (0 GPL-only, [native](../RE-002-i3929-native-source-licenses/README.md)), 63/63 container notices, 8/8 permissive `z_forks` ([audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md)), 0 prod `include_bytes!` |
| RR-06 | Integrated executable | approved | Approved by verifier (`20fc48bec2`), [repeated](../RE-012-i3929-hl-node-integrated-executable/README.md) with native RocksDB and OpenSSL: 443 offline packages, 146 release test binaries (1,093 passed), 7/7 `DT_NEEDED`, 14/14 subcommands, restart, SIGKILL recovery, corrupt state refused (`4`) |
| RR-07 | Docker delivery | approved | Approved by verifier (`3eb5cd7ef7`), [repeated](../RE-012-i3929-hl-node-docker-delivery/README.md) with native RocksDB and OpenSSL: two offline builds give the same binary and notices (63 packages + MIT + 7 Rust files), UID 10000, live endpoints, SIGKILL recovery, sync between two containers |
| RR-08 | Network compatibility | open | Loopback TCP sync verified; live Mainnet/Testnet networking disabled & unauthorized |
| RR-09 | Synchronization & validation | partial | Offline checkpoint replay & BLAKE3 roots pass; live sync open |
| RR-10 | APIs & operations | partial | Localhost `/health`, `/info`, `/evm` pass; production load/ops open |
| RR-11 | Supervisor delivery | conditional | Direct container startup documented; `hl-visor` not currently required |

## Controls and limits

1. Duplicate-key-safe JSON parsing (`_unique_object` hook) and live verification of every `research/progress.json` evidence file path.
2. **Negative & corruption controls** (`scorecard_audit.py --self-test` and `tests/test_audit_i8595_component_gates_scorecard_115.py`): rejects missing progress evidence file, `identity=true` without a measured `total_function_windows` denominator, regressed `behavior` gate count, missing component in `progress.json`, external `source` in `src/hl-node/Cargo.lock`, missing release requirement entry, network-dependent delivery approved while RR-08 is open, and a crate that loses its offline lock (8/8 fail closed). New crates that lock registry packages are listed, not rejected.
3. **Limits:** This packet audits and enforces release-gate accounting invariants without claiming closure of any open `identity` gate or release requirement.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-component-lockfile-and-gates-scorecard
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/scorecard_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_component_gates_scorecard_115.py
```

Raw replay output is preserved in [offline.log](offline.log).

## Latest refresh (`92d195d997`)

- Regenerated `scorecard.json` and `offline.log` against live `main` (`71/92` gates, `19/23` declared `total_function_windows`, `445` locked packages in `src/hl-node/Cargo.lock`, `0` external sources), incorporating refreshed `RR-06` (`146` release test binaries / `1093` passed), `RR-07` (`ade514c595`, 64/64 notices, 3 RocksDB shards, 2 MiB 413), `RR-09` (`24` suites / `171` tests), `RR-10` (`27` suites / `96` tests), and 23-component owner/denominator reconciliation `RE-001-i3929-owner-denominator-reconciliation-w2` (`8b745b9bd4`).
