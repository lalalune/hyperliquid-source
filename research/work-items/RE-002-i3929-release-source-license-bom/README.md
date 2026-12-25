# RE-002 · Node #115 Source, Ownership & License Bill of Materials (SBOM)

Issue #3929 (Node #115 acceptance audit — Release Requirements #1, #3, and #5: first-party source ownership closure, public/vendored dependency pinning, and source/license bill of materials).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Refreshed snapshot: `0062563185` (earlier snapshots: `77f62e5459`, `3c97b53776`, first `5554572ec84a6be06e4cc3ad5b7e0cf15863d7bf`).

## Bounded question and result

Does the current repository satisfy source ownership reconciliation, offline zero-external-source dependency pinning for `src/hl-node`, permissive SPDX + bundled license-file coverage across all first-party, vendored, and native C/C++ sources, shipped container license notices, and strict isolation from proprietary captured binaries — and what exact closure boundaries remain for Release Requirements #1, #2, #3, and #5?

Measured directly from the live tree by [audit.py](audit.py) and recorded in [bom.json](bom.json):

| Audit dimension | Measured result | Status / boundary |
| --- | ---: | --- |
| Top-level `src/` areas owned in `research/components.json` | **405 / 405** (23 components) | **Closed** (0 unlisted, 0 missing; down from 27/138 unlisted in Nov 6/12 audit) |
| Total Cargo manifests under `src/` | **782** (404 top-level, 131 nested, 247 vendored) | **Open, 1 dir**: `src/node115-risk-spot-prune` (risk, 50418dca9c) holds `main.rs` and `ext.rs` but no `Cargo.toml`; it was 0 bare dirs at `3c97b53776`. The audit records it but does not fail on it |
| `src/hl-node/Cargo.lock` locked packages | **443** (329 top-level + 19 nested + 95 vendored) | **0** external registry/git `source` entries; **0** unresolved packages |
| Unlinked compatible top-level library crates | **13** (`unlinked_compatible_library_crates`) | **Open** (was 0 at `3c97b53776`): 13 library crates listed in `bom.json` are not in `hl-node`'s lock. 75 unlinked in all: 59 `binary_only_probe`, 13 compatible libraries, 2 `incompatible_pinned_probe`, 1 `symbol_name_collision_probe`. The audit does not fail on this, and "compatible" is a manifest heuristic, not a build result |
| Vendored third-party crates under `src/` | **247** (96 directories match a package in `hl-node/Cargo.lock`; others for optional features, nested crates, and rebuild harnesses) | **247 / 247** permissive SPDX + bundled license file (`LICENSE*`/`COPYING`/`UNLICENSE`) |
| First-party manifests with explicit `package.license` | **513 / 513** (508 `MIT`, 5 `MIT OR Apache-2.0`) | **Closed** (a missing field fails the audit; 22 additional manifests are workspace roots without a `[package]`) |
| External `Cargo.lock` sources across all `src/` | **0 / 463** first-party locks with registry/git sources | **Closed, now checked**: `audit.py` scans every first-party `Cargo.lock` (before the `77f62e5459` refresh it checked only `hl-node`'s, and 2 locks resolved `impl-serde 0.4.0` from crates.io; see below). 218/242 external dep specifiers are patched in `hl-node` or their own manifest; the remaining 24 are nested workspace members whose parent workspace patches the crate and locks it to a path |
| Bundled native C/C++ compiled sources | **1,141** compiled files across 8 vendored `-sys` directories (7 native libraries) | **Closed**: **0** GPL-only compiled files; 27 uncompiled GPL source files disclosed; `openssl-sys-0.9.109/build/expando.c` audited as `not compiled` ([RE-002-i3929-native-source-licenses](../RE-002-i3929-native-source-licenses/README.md)) |
| Runtime container notices (`/usr/share/doc/hl-node`) | **64 / 64** linked vendored notices + MIT + 6 stdlib | **Closed**: verified via `src/hl-node/collect-notices.sh` (`missing=0`, including all 9 TLS/OpenSSL crates, RocksDB + compression, and `secp256k1-sys`; container verification in [RE-012-i3929-hl-node-docker-delivery](../RE-012-i3929-hl-node-docker-delivery/README.md)) |
| Private `z_forks` license & boundary closure (`RR-02`) | **8 / 8** permissive upstream bases (`8/8` reconstructed and wired in `src/hl-node`) | **License compliance closed** ([RE-002-i3929-zforks-closure-and-license-audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md)) |
| Production `include_bytes!` / `include_str!` or `artifacts/node\|visor` refs | **0 / 0** | Zero proprietary binary transplantation in production code (2 test reads of `node_metadata.json` only; modules declared directly or via an ancestor under `#[cfg(test)]` count as tests) |
| First-party `#![forbid(unsafe_code)]` vs prod `unsafe` files | **426** forbid / **30** prod `unsafe` files | Explicit unsafe leaf inventory recorded in `bom.json` |
| `src/hl-node/Dockerfile` base images | **2 / 2** `@sha256:` pinned | **0** forbidden download tokens (`curl`, `wget`, `binaries.hyperliquid`, `hyperliquid-dex`) |
| Pinned provenance imports & upstream submodules | **39** imports + **6** submodules | Authenticated by `tools/verify_imports.py` (`make verify`) |

### Vendored third-party SPDX license summary (231 / 231 permissive)

| SPDX expression | Count | Bundled license files verified |
| --- | ---: | --- |
| `MIT OR Apache-2.0` | 146 | Yes (`LICENSE-APACHE`, `LICENSE-APACHE2`, `LICENSE-MIT`, `LICENSE.txt`, `LICENSES/`) |
| `MIT` | 47 | Yes (`LICENSE`, `LICENSE-MIT`, `LICENSE.txt`) |
| `Apache-2.0 OR MIT` | 19 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`) |
| `Unlicense OR MIT` | 5 | Yes (`COPYING`, `LICENSE-MIT`, `UNLICENSE`) |
| `CC0-1.0` | 3 | Yes (`LICENSE`) |
| `BSD-3-Clause` | 2 | Yes (`COPYING`, `LICENSE`) |
| `Apache-2.0` | 2 | Yes (`LICENSE`, `LICENSE.txt`) |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 1 | Yes (`LICENSE-APACHE`, `LICENSE-BSD`, `LICENSE-MIT`) |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-UNICODE`) |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 | Yes (`LICENSE`) |
| `MIT/Apache-2.0/BSD-3-Clause` | 1 | Yes (`LICENSE`) |
| `BSD-3-Clause AND BSD-2-Clause` | 1 | Yes (`LICENSE`, `LICENSE.BSD-2-Clause`, `LICENSE.BSD-3-Clause`) |
| `ISC` | 1 | Yes (`LICENSE`) |
| `Zlib` | 1 | Yes (`LICENSE`) |

The `MIT OR Apache-2.0` row includes 10 packages using the older Cargo spelling `MIT/Apache-2.0`, and `Apache-2.0 OR MIT` includes 3 using `Apache-2.0/MIT`.
The four parity-common crates under `src/node115-risk-outcome-rmp/vendor` (`LICENSE-APACHE2`) got their licence texts in [RE-002-i3929-source-license-rerun](../RE-002-i3929-source-license-rerun/README.md).
Nine packages for `node115-l1-block-number-precompile` were published without a license file; their upstream MIT texts were added ([packet](../RE-011-node115-l1-block-number-precompile/README.md)), and the same was done for 13 [storage packages](../RE-009-node115-storage-offline-locks/README.md).
Bundled C and C++ sources (`secp256k1-sys`, `librocksdb-sys`, `zstd-sys`, `lz4-sys`, `libz-sys`, `bzip2-sys`, `tikv-jemalloc-sys`) are audited at the compiled-file level in [RE-002-i3929-native-source-licenses](../RE-002-i3929-native-source-licenses/README.md) (1,132 compiled files, 0 GPL-only).
Shipped runtime container notices in `/usr/share/doc/hl-node` (root MIT `LICENSE`, 6 Rust 1.95.0 stdlib/backtrace notices, and 37/37 linked vendored notices) are verified inside the offline Linux/amd64 container image in [RE-012-i3929-hl-node-docker-delivery](../RE-012-i3929-hl-node-docker-delivery/README.md).
All 8/8 private `z_forks/*` observed in #115 are audited for permissive upstream licenses (`MIT` / `MIT OR Apache-2.0`) and reconstruction status in [RE-002-i3929-zforks-closure-and-license-audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md).

## Controls and limits

1. **Duplicate-key-safe JSON parsing** (`_unique_object` hook) and SHA-256 authentication of `provenance/artifacts.json` against target #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and repo-root `LICENSE` (`3fd138dbb1142f2c6feed00884cd52ff337ba90f1ab88df69e5b37529056309e`).
2. **Negative & corruption controls** (`audit.py --self-test` and `tests/test_audit_i8595_source_license_bom_115.py`): rejects injected external `Cargo.lock` source in `hl-node`'s lock and in any other first-party lock, unlisted `src/` directory, missing vendored license file, non-permissive vendored license, first-party manifest without a license, production `include_bytes!` transplantation, unpinned Dockerfile `FROM` image, and production `include_bytes!` following a `#[test]` function (`9/9` fail closed).
3. **Limits:** This packet establishes the live SBOM, native C/C++ license closure, shipped container notice closure, and permissive `z_forks` license audit. Reconstruction of the 7 remaining open `z_forks` (`RR-02`), linking the remaining 104/131 target `z_vendor` crates (`RR-03`), full-node executable parity (`RR-06`), component `identity` gates, and live network compatibility (`RR-08`) remain open. No captured binary was executed.

## Refresh at `77f62e5459`: two locks were not offline

`audit.py` checked only `src/hl-node/Cargo.lock`, while this README claimed every `src/` lock was offline. A scan of all 437
first-party locks found two with a crates.io source, both for `impl-serde 0.4.0`: `src/node115-risk-outcome-pairs/Cargo.lock` and
`src/node115-risk-settled-rmp/Cargo.lock` (risk, fafd0b65c6). The same crate is vendored at
`src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0`. Apart from the two licence files added in RE-002-i3929-source-license-rerun,
it is byte-identical to the registry `.crate` (recursive `diff`). Each manifest now patches `impl-serde` to that path, and
`cargo +1.95.0 update --offline -p impl-serde` removed the `source` and `checksum` lines and changed nothing else.

The audit now scans every first-party lock and fails on any `source` entry (control `external_source_in_any_src_lock`). With the
old locks restored it fails, naming both locks (`offline.log`).

#115 check of the change: both crates' packets were rebuilt with their own recipes (rustc 1.95.0, `--offline --locked`, the
`prepare.py` inline hints), once with the old lock and once with the patched lock, and `check.py` was run on each build:

| Packet | Old lock | Patched lock |
| --- | --- | --- |
| `RE-007-risk-outcome-pairs` (`0x413f570`, `0x415b170`, 1,976 B each) | body, CFI, relocation and nested checks pass; `bodies.bin` `6b4039e9...` equal | same; `bodies.bin` equal |
| `RE-007-risk-settled-rmp` (4 nested serializers) | body and relocation checks pass; `bodies.bin` `9cb5624a...` equal | same; `bodies.bin` equal |

`check.py` ends by requiring `records.json` to equal the committed copy byte for byte. Run with `--write` into a scratch copy of each packet, `records.json` differs from the committed copy only in mangled-symbol hashes (`17h...E`), for both locks. Path dependencies hash
their absolute path, so the old lock already gives different hashes in this clone. The patched lock changes the hashes again and
leaves every address, byte count, relocation and offset the same. The two crates' tests pass with the patched locks (3 and 5
tests). The packets' MANIFEST rows for the changed `Cargo.toml` and `Cargo.lock` were updated. Their evidence files are unchanged.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-source-license-bom
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_source_license_bom_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
