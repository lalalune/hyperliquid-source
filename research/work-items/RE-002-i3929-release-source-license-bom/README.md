# RE-002 · Node #115 Source, Ownership & License Bill of Materials (SBOM)

Issue #3929 (Node #115 acceptance audit — Release Requirements #1, #3, and #5: first-party source ownership closure, public/vendored dependency pinning, and source/license bill of materials).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Refreshed snapshot: `3c97b53776` (first snapshot: `5554572ec84a6be06e4cc3ad5b7e0cf15863d7bf`).

## Bounded question and result

Does the current repository satisfy source ownership reconciliation, offline zero-external-source dependency pinning for `src/hl-node`, permissive SPDX + bundled license-file coverage across all first-party, vendored, and native C/C++ sources, shipped container license notices, and strict isolation from proprietary captured binaries — and what exact closure boundaries remain for Release Requirements #1, #2, #3, and #5?

Measured directly from the live tree by [audit.py](audit.py) and recorded in [bom.json](bom.json):

| Audit dimension | Measured result | Status / boundary |
| --- | ---: | --- |
| Top-level `src/` areas owned in `research/components.json` | **361 / 361** (23 components) | **Closed** (0 unlisted, 0 missing; down from 27/138 unlisted in Nov 6/12 audit) |
| Total Cargo manifests under `src/` | **662** (361 top-level, 77 nested, 224 vendored) | **Closed**: every `src/` directory has a `Cargo.toml` (0 bare `.rs` dirs) |
| `src/hl-node/Cargo.lock` locked packages | **385** (321 top-level + 17 nested + 47 vendored) | **0** external registry/git `source` entries; **0** unresolved packages |
| Unlinked compatible top-level library crates | **0** (`unlinked_compatible_library_crates: []`) | **Closed**: 100% of compatible `src/` libraries linked into `hl-node` (40 unlinked = 37 `binary_only_probe`, 2 `incompatible_pinned_probe`, 1 `symbol_name_collision_probe`) |
| Vendored third-party crates under `src/` | **224** (47 in `hl-node/Cargo.lock`; others for optional features, nested crates, and rebuild harnesses) | **224 / 224** permissive SPDX + bundled license file (`LICENSE*`/`COPYING`/`UNLICENSE`) |
| First-party manifests with explicit `package.license` | **430 / 430** (`MIT`) | **Closed** (a missing field fails the audit; 8 additional manifests are workspace roots without a `[package]`) |
| External `Cargo.lock` sources across all `src/` | **0** locks with registry/git sources | **Closed**: every top-level and nested `Cargo.lock` is 100% offline (104/109 external dep specifiers patched directly in `hl-node`/manifest; 5 nested workspace-member specs inherit parent workspace `[patch.crates-io]`) |
| Bundled native C/C++ compiled sources | **1,132** compiled files across 7 `-sys` crates | **Closed**: **0** GPL-only compiled files; 27 uncompiled GPL source files disclosed ([RE-002-i3929-native-source-licenses](../RE-002-i3929-native-source-licenses/README.md)) |
| Runtime container notices (`/usr/share/doc/hl-node`) | **37 / 37** linked vendored notices + MIT + 6 stdlib | **Closed**: verified in offline Linux/amd64 container via `src/hl-node/collect-notices.sh` (`missing=0`, [RE-012-i3929-hl-node-docker-delivery](../RE-012-i3929-hl-node-docker-delivery/README.md)) |
| Private `z_forks` license & boundary closure (`RR-02`) | **8 / 8** permissive upstream bases (`1/8` reconstructed, `7/8` bounded open) | **License compliance closed; `RR-02` fork reconstruction honestly open** ([RE-002-i3929-zforks-closure-and-license-audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md)) |
| Production `include_bytes!` / `include_str!` or `artifacts/node\|visor` refs | **0 / 0** | Zero proprietary binary transplantation in production code (2 test reads of `node_metadata.json` only; modules declared under `#[cfg(test)]` count as tests) |
| First-party `#![forbid(unsafe_code)]` vs prod `unsafe` files | **277** forbid / **20** prod `unsafe` files | Explicit unsafe leaf inventory recorded in `bom.json` |
| `src/hl-node/Dockerfile` base images | **2 / 2** `@sha256:` pinned | **0** forbidden download tokens (`curl`, `wget`, `binaries.hyperliquid`, `hyperliquid-dex`) |
| Pinned provenance imports & upstream submodules | **39** imports + **6** submodules | Authenticated by `tools/verify_imports.py` (`make verify`) |

### Vendored third-party SPDX license summary (224 / 224 permissive)

| SPDX expression | Count | Bundled license files verified |
| --- | ---: | --- |
| `MIT OR Apache-2.0` | 140 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE.txt`, `LICENSES/`) |
| `MIT` | 47 | Yes (`LICENSE`, `LICENSE-MIT`, `LICENSE.txt`) |
| `Apache-2.0 OR MIT` | 18 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`) |
| `Unlicense OR MIT` | 5 | Yes (`COPYING`, `LICENSE-MIT`, `UNLICENSE`) |
| `CC0-1.0` | 3 | Yes (`LICENSE`) |
| `BSD-3-Clause` | 2 | Yes (`COPYING`, `LICENSE`) |
| `Apache-2.0` | 2 | Yes (`LICENSE`, `LICENSE.txt`) |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 1 | Yes (`LICENSE-APACHE`, `LICENSE-BSD`, `LICENSE-MIT`) |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-UNICODE`) |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 | Yes (`LICENSE`) |
| `MIT/Apache-2.0/BSD-3-Clause` | 1 | Yes (`LICENSE`) |
| `BSD-3-Clause AND BSD-2-Clause` | 1 | Yes (`LICENSE`) |
| `ISC` | 1 | Yes (`LICENSE`) |
| `Zlib` | 1 | Yes (`LICENSE`) |

The `MIT OR Apache-2.0` row includes 10 packages using the older Cargo spelling `MIT/Apache-2.0`, and `Apache-2.0 OR MIT` includes 3 using `Apache-2.0/MIT`.
Nine packages for `node115-l1-block-number-precompile` were published without a license file; their upstream MIT texts were added ([packet](../RE-011-node115-l1-block-number-precompile/README.md)), and the same was done for 13 [storage packages](../RE-009-node115-storage-offline-locks/README.md).
Bundled C and C++ sources (`secp256k1-sys`, `librocksdb-sys`, `zstd-sys`, `lz4-sys`, `libz-sys`, `bzip2-sys`, `tikv-jemalloc-sys`) are audited at the compiled-file level in [RE-002-i3929-native-source-licenses](../RE-002-i3929-native-source-licenses/README.md) (1,132 compiled files, 0 GPL-only).
Shipped runtime container notices in `/usr/share/doc/hl-node` (root MIT `LICENSE`, 6 Rust 1.95.0 stdlib/backtrace notices, and 37/37 linked vendored notices) are verified inside the offline Linux/amd64 container image in [RE-012-i3929-hl-node-docker-delivery](../RE-012-i3929-hl-node-docker-delivery/README.md).
All 8/8 private `z_forks/*` observed in #115 are audited for permissive upstream licenses (`MIT` / `MIT OR Apache-2.0`) and reconstruction status in [RE-002-i3929-zforks-closure-and-license-audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md).

## Controls and limits

1. **Duplicate-key-safe JSON parsing** (`_unique_object` hook) and SHA-256 authentication of `provenance/artifacts.json` against target #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and repo-root `LICENSE` (`3fd138dbb1142f2c6feed00884cd52ff337ba90f1ab88df69e5b37529056309e`).
2. **Negative & corruption controls** (`audit.py --self-test` and `tests/test_audit_i8595_source_license_bom_115.py`): rejects injected external `Cargo.lock` source, unlisted `src/` directory, missing vendored license file, non-permissive vendored license, first-party manifest without a license, production `include_bytes!` transplantation, unpinned Dockerfile `FROM` image, and production `include_bytes!` following a `#[test]` function (`8/8` fail closed).
3. **Limits:** This packet establishes the live SBOM, native C/C++ license closure, shipped container notice closure, and permissive `z_forks` license audit. Reconstruction of the 7 remaining open `z_forks` (`RR-02`), linking the remaining 104/131 target `z_vendor` crates (`RR-03`), full-node executable parity (`RR-06`), component `identity` gates, and live network compatibility (`RR-08`) remain open. No captured binary was executed.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-source-license-bom
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_source_license_bom_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
