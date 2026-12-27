# Licensing and provenance

The root MIT license covers new project-authored code and documentation only.
It does not relicense imported source, binaries, signatures, documentation, or
third-party dependencies.

| Path | Origin | License / status |
| --- | --- | --- |
| `upstream/node` | https://github.com/hyperliquid-dex/node | Apache-2.0; retain its LICENSE and notices. |
| Other `upstream/*` submodules | hyperliquid-dex public repositories | Use each repository's terms. Several do not declare a license; no MIT grant is asserted. |
| `artifacts/` | Hyperliquid published binaries, signatures and public signing key | Original upstream material; no new license grant. |
| `src/node115-base/vendor/chrono-0.4.38` | Published Chrono 0.4.38 Cargo package, archive SHA-256 `a21f936df1771bf62b77f047b726c4625ff2e8aa607c01ec06e5a05bd8463401` | MIT OR Apache-2.0. See [Chrono's license](src/node115-base/vendor/chrono-0.4.38/LICENSE.txt). |
| `src/node115-base/vendor/anyhow-1.0.86` | Published anyhow 1.0.86 Cargo package, archive SHA-256 `b3d1d046238990b9cf5bcde22a3fb3584ee5cf65fb2765f454ed428c7a0063da` | [MIT](src/node115-base/vendor/anyhow-1.0.86/LICENSE-MIT) OR [Apache-2.0](src/node115-base/vendor/anyhow-1.0.86/LICENSE-APACHE). |
| `src/node115-consensus/vendor/` | [Pinned Cargo sources for offline signature recovery](research/work-items/RE-008-node115-consensus-signing/packages.tsv) and [action recovery](research/work-items/RE-010-node115-action-public-recovery/packages.tsv) | secp256k1 and secp256k1-sys bindings are CC0-1.0. [libsecp256k1](src/node115-consensus/vendor/secp256k1-sys-0.10.0/depend/secp256k1/COPYING) is MIT. Build dependencies retain MIT OR Apache-2.0 licenses. |
| `src/hl-node/vendor/` | Published Cargo packages rust_decimal 1.36.0 and arrayvec 0.7.9 for the offline node build | rust_decimal is MIT. Arrayvec is MIT OR Apache-2.0. Each package retains its upstream licenses. |
| `src/node-runtime/vendor/` | Published Cargo packages used by the gossip configuration reader, including Serde, serde_json and rmp-serde | Each package retains its upstream license files. The [package inventory](research/work-items/RE-012-node115-gossip-config-decoder/packages.tsv) records the individual SPDX expressions and published archive checksums. |
| `research/work-items/RE-007-node115-dex-registry-identity-batch-6/harness/vendor/` | Published serde_json 1.0.151 sources used by the comparison harness | MIT or Apache-2.0; the upstream license files are retained. Archive SHA-256 `c841b55ecdae098c80dcae9cf767f6f8a0c2cdb3416bbef72181df4d0fe73f14`. |
| `src/net-utils/vendor/` | Published Cargo packages used by the optional transport features, including Tokio, rand and rayon-core | Each package retains its upstream license files. The [package inventory](research/work-items/RE-012-node115-net-utils-offline-lock/packages.tsv) records the individual SPDX expressions, published archive checksums and the six manifests with non-Linux dependency tables removed. |
| `src/node115-risk-spot-hold-release/vendor/` | Published indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2 for the [offline spot hold release rebuild](research/work-items/RE-007-node115-risk-spot-hold-release/README.md) | MIT OR Apache-2.0. Upstream license files retained. |
| `src/node115-risk-spot-hold-reserve/vendor/` | Published indexmap 2.7.1, hashbrown 0.15.2 and equivalent 1.0.3 for the [offline spot hold reserve rebuild](research/work-items/RE-007-node115-risk-spot-hold-reserve/README.md) | MIT OR Apache-2.0 (equivalent: Apache-2.0 OR MIT). Upstream license files retained. |
| `src/node115-risk-spot-keyed-refresh/vendor/` | Published rayon 1.10.0, either 1.19.0, cc 1.14.0, find-msvc-tools 0.1.18, tikv-jemallocator 0.6.0 and tikv-jemalloc-sys 0.6.1 for the [offline spot keyed refresh rebuild](research/work-items/RE-007-node115-risk-spot-keyed-refresh/README.md) | MIT OR Apache-2.0. The bundled [jemalloc](src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7/jemalloc/COPYING) is BSD-2-Clause. Upstream license files retained. |
| `src/node115-fees/indexed-credit/vendor/` | Published autocfg 1.5.0 for the [offline indexed fee credit rebuild](research/work-items/RE-004-node115-indexed-fee-credit/README.md) | Apache-2.0 OR MIT. Upstream license files retained. |
| `src/node115-l1-block-number-precompile/vendor/` | Published Cargo packages for the [offline read precompile rebuild](research/work-items/RE-011-node115-l1-block-number-precompile/README.md), including alloy-primitives, alloy-sol-types, ruint and bytes | Each package retains its upstream license files; nine published without one carry the upstream MIT text. The [package inventory](research/work-items/RE-011-node115-l1-block-number-precompile/packages.tsv) records the individual SPDX expressions and published archive checksums. |
| `src/node115-transient-rollback-branches/physical/vendor/` | Published hashbrown 0.17.2 and foldhash 0.2.0 for the [offline transient rollback rebuilds](research/work-items/RE-011-node115-transient-rollback-branches/README.md) | hashbrown is MIT OR Apache-2.0. foldhash is [Zlib](src/node115-transient-rollback-branches/physical/vendor/foldhash-0.2.0/LICENSE). The [package inventory](research/work-items/RE-011-node115-transient-rollback-branches/packages.tsv) records the published archive checksums. |
| `src/node115-db/vendor/` | Published Cargo packages for the [offline storage crates](research/work-items/RE-009-node115-storage-offline-locks/README.md), including rocksdb, alloy-consensus and revm-bytecode | Each package retains its upstream license files; 13 published without one carry the upstream text. The [package inventory](research/work-items/RE-009-node115-storage-offline-locks/packages.tsv) records the individual SPDX expressions, published archive checksums and trimmed manifests. Bundled RocksDB, zstd, bzip2, zlib and LZ4 sources keep their own licenses. |
| `src/node115-db/vendor/twox-hash-2.1.5/` | Published Cargo package for the offline SSTable reader | MIT; retains upstream license and source. The [evidence packet](research/work-items/RE-009-sst-block-trailer-115/README.md) records the published archive checksum. |
| `src/node115-db/vendor/snap-1.1.1/` | Published Cargo package for the offline SSTable reader | BSD-3-Clause; retains upstream license and source. The [evidence packet](research/work-items/RE-009-sst-snappy-block-reader-115/README.md) records the published archive checksum. |
| `research/work-items/RE-002-node115-genesis-header/harness/`, `research/work-items/RE-002-i11388-chainspec-builder/harness/` | Parts adapted from [reth](https://github.com/paradigmxyz/reth), [alloy](https://github.com/alloy-rs/alloy) and [alloy-hardforks](https://github.com/alloy-rs/hardforks); the packet READMEs name the files | MIT OR Apache-2.0. The MIT license texts are in each harness folder. |
| `research/upstream-docs/` | Existing collected Hyperliquid documentation and repository inventories | Upstream documentation; retain original attribution and terms. |
| `research/imported/`, `tools/legacy/` | User-supplied research copied from hlproject | Preserved research; external excerpts remain subject to their original rights. |

Git submodules preserve the original repositories, history and terms without
copying their code into the project's MIT implementation. The absence of a
license is not a license grant. Consult the upstream owner before redistributing
or adapting unlicensed reference code. `provenance/sources.json` pins imports.

REA is pinned as an npm development dependency (`rea-agents` 7.2.0), from
[the MIT-licensed morluto/rea project](https://github.com/morluto/rea). Installed
packages under ignored node_modules/ retain their own upstream licenses.
