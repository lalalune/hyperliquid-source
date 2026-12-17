# RE-002 · Node #115 Source, Ownership & License Bill of Materials (SBOM)

Issue #3929 (Node #115 acceptance audit — Release Requirements #1, #3, and #5: first-party source ownership closure, public/vendored dependency pinning, and source/license bill of materials).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Baseline commit: `973d80ccc` plus the packages vendored with this refresh (first snapshot: `5554572ec84a6be06e4cc3ad5b7e0cf15863d7bf`).

## Bounded question and result

Does the current repository satisfy source ownership reconciliation, offline zero-external-source dependency pinning for `src/hl-node`, permissive SPDX + bundled license-file coverage across all first-party and vendored crates, and strict isolation from proprietary captured binaries — and what exact closure gaps remain for Release Requirements #1, #3, and #5?

Measured directly from the live tree by [audit.py](audit.py) and recorded in [bom.json](bom.json):

| Audit dimension | Measured result | Status / remaining gap |
| --- | ---: | --- |
| Top-level `src/` areas owned in `research/components.json` | **336 / 336** (23 components) | **Closed** (0 unlisted, 0 missing; down from 27/138 unlisted in Nov 6/12 audit) |
| Total Cargo manifests under `src/` | **498** (336 top-level, 41 nested, 121 vendored) | **Closed**: every `src/` directory has a `Cargo.toml` (24 did not at the last snapshot) |
| `src/hl-node/Cargo.lock` locked packages | **353** (313 top-level + 13 nested + 27 vendored) | **0** external registry/git `source` entries; **0** unresolved packages |
| Vendored third-party crates under `src/` | **121** (27 in `hl-node/Cargo.lock`, 27 for `net-utils` optional features, 13 for the `node115-risk-spot-*` and `node115-fees/indexed-credit` rebuilds, 54 for `node115-l1-block-number-precompile` and `node115-transient-rollback-branches/physical`) | **121 / 121** permissive SPDX + bundled license file (`LICENSE*`/`COPYING`/`UNLICENSE`) |
| First-party manifests with explicit `package.license` | **377 / 377** (`MIT`) | **Closed** (62 manifests gained the field; a missing field now fails the audit) |
| Top-level `Cargo.toml` crates outside `hl-node/Cargo.lock` | **23** | Registered in `components.json`, not yet linked into `hl-node` |
| External crates.io specifiers with no vendored patch | **9** of 58 | `node115-db/{archive-block,checkpoint-hash,rocksdb-checkpoint}` (`alloy-*`, `revm-bytecode`, `rocksdb`, `once_cell`, `base64`, `tokio`) |
| Production `include_bytes!` / `include_str!` or `artifacts/node\|visor` refs | **0 / 0** | Zero proprietary binary transplantation in production code (2 test reads of `node_metadata.json` only) |
| First-party `#![forbid(unsafe_code)]` vs prod `unsafe` files | **231** forbid / **19** prod `unsafe` files | Explicit unsafe leaf inventory recorded in `bom.json` |
| `src/hl-node/Dockerfile` base images | **2 / 2** `@sha256:` pinned | **0** forbidden download tokens (`curl`, `wget`, `binaries.hyperliquid`, `hyperliquid-dex`) |
| Pinned provenance imports & upstream submodules | **39** imports + **6** submodules | Authenticated by `tools/verify_imports.py` (`make verify`) |

### Vendored third-party SPDX license summary (121 / 121 permissive)

| SPDX expression | Count | Bundled license files verified |
| --- | ---: | --- |
| `MIT OR Apache-2.0` | 82 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE.txt`) |
| `MIT` | 18 | Yes (`LICENSE`, `LICENSE-MIT`, `LICENSE.txt`) |
| `Unlicense OR MIT` | 2 | Yes (`COPYING`, `LICENSE-MIT`, `UNLICENSE`) |
| `CC0-1.0` | 3 | Yes (`LICENSE`) |
| `Apache-2.0 OR MIT` | 11 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`) |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 1 | Yes (`LICENSE-APACHE`, `LICENSE-BSD`, `LICENSE-MIT`) |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-UNICODE`) |
| `BSD-3-Clause` | 1 | Yes (`COPYING`) |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 | Yes (`LICENSE`) |
| `Zlib` | 1 | Yes (`LICENSE`) |

Three of the `MIT OR Apache-2.0` packages use the older Cargo spelling `MIT/Apache-2.0`, which means the same.
Nine packages for `node115-l1-block-number-precompile` were published without a license file. Their upstream
MIT texts were added; the [packet](../RE-011-node115-l1-block-number-precompile/README.md) lists the commits.
`tikv-jemalloc-sys` also bundles jemalloc, which is BSD-2-Clause; its `COPYING` is retained. `audit.py` reads only
the package license, so it does not check bundled C sources.

## Controls and limits

1. **Duplicate-key-safe JSON parsing** (`_unique_object` hook) and SHA-256 authentication of `provenance/artifacts.json` against target #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and repo-root `LICENSE` (`3fd138dbb1142f2c6feed00884cd52ff337ba90f1ab88df69e5b37529056309e`).
2. **Negative & corruption controls** (`audit.py --self-test` and `tests/test_audit_i8595_source_license_bom_115.py`): rejects injected external `Cargo.lock` source, unlisted `src/` directory, missing vendored license file, non-permissive vendored license, first-party manifest without a license, production `include_bytes!` transplantation, and unpinned Dockerfile `FROM` image (7/7 fail closed). An eighth control checks that the filter which exempts `#[test]` functions still audits a production function that follows one.
3. **Limits:** This packet establishes the live SBOM and enumerates exact remaining source/dependency gaps (23 unlinked top-level crates and unvendored optional/sub-crate deps such as `rocksdb`, `alloy-*`, `revm-bytecode`). The license field states the project's own terms for project-authored source; a text scan of the 62 edited crates found no third-party notice, which does not prove authorship. The packet does not claim full-node network compatibility, component identity gate closure, or byte equivalence with `artifacts/node/115/hl-node`. No captured binary was executed.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-source-license-bom
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_source_license_bom_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
