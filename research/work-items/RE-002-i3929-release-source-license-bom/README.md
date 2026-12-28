# RE-002 · Node #115 Source, Ownership & License Bill of Materials (SBOM)

Issue #3929 (Node #115 acceptance audit — Release Requirements #1, #3, and #5: first-party source ownership closure, public/vendored dependency pinning, and source/license bill of materials).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Refreshed on `7bcf21c3e8100310f6e1158aaeb699a1450a820b`. Earlier snapshots include `0062563185`, `77f62e5459`, `3c97b53776` and `5554572ec84a6be06e4cc3ad5b7e0cf15863d7bf`.

## Bounded question and result

Does the current repository satisfy source ownership reconciliation, offline zero-external-source dependency pinning for `src/hl-node`, permissive SPDX + bundled license-file coverage across all first-party, vendored, and native C/C++ sources, shipped container license notices, and strict isolation from proprietary captured binaries — and what exact closure boundaries remain for Release Requirements #1, #2, #3, and #5?

[audit.py](audit.py) measured the source tree in [bom.json](bom.json). The [runtime comparison](runtime.tsv) checks a smaller set of paths selected for the Linux notice bundle.

| Audit dimension | Measured result | Status / boundary |
| --- | ---: | --- |
| Top-level `src/` areas owned in `research/components.json` | **405 / 405** (23 components) | **Closed** (0 unlisted, 0 missing; down from 27/138 unlisted in Nov 6/12 audit) |
| Total Cargo manifests under `src/` | **802** (404 top-level, 131 nested, 267 vendored) | **Open, 1 dir**: `src/node115-risk-spot-prune` (risk, 50418dca9c) holds `main.rs` and `ext.rs` but no `Cargo.toml`; it was 0 bare dirs at `3c97b53776`. The audit records it but does not fail on it |
| `src/hl-node/Cargo.lock` locked packages | **504** (329 top-level + 20 nested + 155 vendored) | **0** external registry/git `source` entries; **0** unresolved packages |
| Unlinked compatible top-level library crates | **13** (`unlinked_compatible_library_crates`) | **Open** (was 0 at `3c97b53776`): 13 library crates listed in `bom.json` are not in `hl-node`'s lock. 75 unlinked in all: 59 `binary_only_probe`, 13 compatible libraries, 2 `incompatible_pinned_probe`, 1 `symbol_name_collision_probe`. The audit does not fail on this, and "compatible" is a manifest heuristic, not a build result |
| Vendored third-party crates under `src/` | **267** directories, 158 matching a name and version in the node lockfile | All 267 have declared SPDX expressions and bundled license files. More than one path can match a lock entry. |
| First-party manifests with explicit `package.license` | **513 / 513** (508 `MIT`, 5 `MIT OR Apache-2.0`) | **Closed** (a missing field fails the audit; 22 additional manifests are workspace roots without a `[package]`) |
| External `Cargo.lock` sources across all `src/` | **0 / 463** first-party locks with registry/git sources | **Closed, now checked**: `audit.py` scans every first-party `Cargo.lock` (before the `77f62e5459` refresh it checked only `hl-node`'s, and 2 locks resolved `impl-serde 0.4.0` from crates.io; see below). 244/246 external dep specifiers are patched in `hl-node` or their own manifest; the remaining two are nested workspace members whose parent workspace patches the crate and locks it to a path |
| Bundled native C/C++ compiled sources | **1,141** compiled files across 8 vendored `-sys` directories (7 native libraries) | **Closed**: **0** GPL-only compiled files; 27 uncompiled GPL source files disclosed; `openssl-sys-0.9.107/build/expando.c` audited as `not compiled` ([RE-002-i3929-native-source-licenses](../RE-002-i3929-native-source-licenses/README.md)) |
| Runtime notice collector | **100** vendored paths plus root and Rust notices | Six notice tests passed offline with Rust 1.95.0. Verification inside a newly built container remains open. |
| Private `z_forks` license & boundary closure (`RR-02`) | **8 / 8** permissive upstream bases (`8/8` reconstructed and wired in `src/hl-node`) | **License compliance closed** ([RE-002-i3929-zforks-closure-and-license-audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md)) |
| Production `include_bytes!` / `include_str!` or `artifacts/node\|visor` refs | **0 / 0** | The scanner found nine test references and zero production references. |
| First-party `#![forbid(unsafe_code)]` vs prod `unsafe` files | **433** forbid / **30** prod `unsafe` files | Explicit unsafe leaf inventory recorded in `bom.json` |
| `src/hl-node/Dockerfile` base images | **2 / 2** `@sha256:` pinned | **0** forbidden download tokens (`curl`, `wget`, `binaries.hyperliquid`, `hyperliquid-dex`) |
| Pinned provenance imports & upstream submodules | **39** imports + **6** submodules | Authenticated by `tools/verify_imports.py` (`make verify`) |

### Vendored manifest expressions across 267 directories

| SPDX expression | Count | Bundled license files verified |
| --- | ---: | --- |
| `MIT OR Apache-2.0` | 172 | Yes (`LICENSE-APACHE`, `LICENSE-APACHE2`, `LICENSE-MIT`, `LICENSE.txt`, `LICENSES/`) |
| `MIT` | 52 | Yes (`LICENSE`, `LICENSE-MIT`, `LICENSE.txt`) |
| `Apache-2.0 OR MIT` | 22 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`) |
| `Unlicense OR MIT` | 6 | Yes (`COPYING`, `LICENSE-MIT`, `UNLICENSE`) |
| `CC0-1.0` | 3 | Yes (`LICENSE`) |
| `BSD-3-Clause` | 2 | Yes (`COPYING`, `LICENSE`) |
| `Apache-2.0` | 3 | Yes (`LICENSE`, `LICENSE.txt`) |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 1 | Yes (`LICENSE-APACHE`, `LICENSE-BSD`, `LICENSE-MIT`) |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 | Yes (`LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-UNICODE`) |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 | Yes (`LICENSE`) |
| `MIT/Apache-2.0/BSD-3-Clause` | 1 | Yes (`LICENSE`) |
| `BSD-3-Clause AND BSD-2-Clause` | 1 | Yes (`LICENSE`, `LICENSE.BSD-2-Clause`, `LICENSE.BSD-3-Clause`) |
| `ISC` | 1 | Yes (`LICENSE`) |
| `Zlib` | 1 | Yes (`LICENSE`) |

The `MIT OR Apache-2.0` row includes 15 packages using the older Cargo spelling `MIT/Apache-2.0`, and `Apache-2.0 OR MIT` includes 3 using `Apache-2.0/MIT`.
The four parity-common crates under `src/node115-risk-outcome-rmp/vendor` (`LICENSE-APACHE2`) got their licence texts in [RE-002-i3929-source-license-rerun](../RE-002-i3929-source-license-rerun/README.md).
Nine packages for `node115-l1-block-number-precompile` were published without a license file; their upstream MIT texts were added ([packet](../RE-011-node115-l1-block-number-precompile/README.md)), and the same was done for 13 [storage packages](../RE-009-node115-storage-offline-locks/README.md).
Bundled C and C++ sources (`secp256k1-sys`, `librocksdb-sys`, `zstd-sys`, `lz4-sys`, `libz-sys`, `bzip2-sys`, `tikv-jemalloc-sys`) are audited at the compiled-file level in [RE-002-i3929-native-source-licenses](../RE-002-i3929-native-source-licenses/README.md) (1,141 compiled files, 0 GPL-only).
[The earlier container check](../RE-012-i3929-hl-node-docker-delivery/README.md) applies to that image. The count of 100 here comes from running the collector against the current lockfile.
All 8/8 private `z_forks/*` observed in #115 are audited for permissive upstream licenses (`MIT` / `MIT OR Apache-2.0`) and reconstruction status in [RE-002-i3929-zforks-closure-and-license-audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md).

## Controls and limits

1. **Duplicate-key-safe JSON parsing** (`_unique_object` hook) and SHA-256 authentication of `provenance/artifacts.json` against target #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and repo-root `LICENSE` (`3fd138dbb1142f2c6feed00884cd52ff337ba90f1ab88df69e5b37529056309e`).
2. **Negative & corruption controls** (`audit.py --self-test` and `tests/test_audit_i8595_source_license_bom_115.py`): rejects injected external `Cargo.lock` source in `hl-node`'s lock and in any other first-party lock, unlisted `src/` directory, missing vendored license file, non-permissive vendored license, first-party manifest without a license, production `include_bytes!` transplantation, unpinned Dockerfile `FROM` image, and production `include_bytes!` following a `#[test]` function (`9/9` fail closed).
3. **Limits.** The source checks cover declared dependencies and the notice collector. The native audit reuses its recorded compiled-file list. None of these checks establishes the exact code linked into #115, validates a new runtime image or closes identity and network requirements. The captured node was only read as data.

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

## Linux notice inventory against #115 at 7bcf21c3e

The exact snapshot check failed while the live invariants still passed.
The lock grew from 443 to 504 packages. Compared with the previous
inventory, 23 vendor paths were added and three disappeared. The
collector's `PACKAGES` file names 100 distinct paths, each with a
distinct output directory. This is the Cargo normal dependency tree
for x86-64 Linux excluding procedural macros. It cannot tell which
functions survived linking.

[runtime_paths.py](runtime_paths.py) checks those paths against the
lock membership and manifest hashes in the refreshed inventory. It
also scans the pinned node for `z_vendor/<directory>/` references.
[runtime.tsv](runtime.tsv) records the first file offset and count
for each matching directory spelling. A row may have several markers.
The first applicable observation wins.

| Observation | Package paths |
| --- | ---: |
| Same literal name and version | 7 |
| Unversioned name, no exact version marker | 41 |
| Only other version spellings | 3 |
| No corresponding directory marker | 49 |

For example, the local graph contains block-buffer 0.10.4 and 0.12.1.
The only such marker in #115 is block-buffer-0.9.0 at file offset
0x43c1c0. The local hashbrown 0.17.2 row has markers for 0.15.2 and
0.16.1. Conversely, the socket2 row has both an unversioned spelling
and older version spellings. A path can survive in diagnostics or be
absent from compiled code. Neither observation resolves the upstream
revision. No dependency was replaced on this evidence.

The replay detects a missing, duplicate or unlisted package and checks
the original live invariants and controls. The two remaining dependency
specifiers without local or hl-node patches are rayon in the deficit
rows crate and impl-serde in the user-state book crate. Both are
patched to local paths by their parent workspaces.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-source-license-bom
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/audit.py" --verify --self-test --exact-snapshot
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
out=$(mktemp -d)
src/hl-node/collect-notices.sh "$out/shipped"
python3 -B "$p/runtime_paths.py" "$out/shipped/PACKAGES"
python3 -B -m unittest -v tests/test_audit_i8595_source_license_bom_115.py tests/test_i3929_native_source_licenses_115.py tests/test_hl_node_notices_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
