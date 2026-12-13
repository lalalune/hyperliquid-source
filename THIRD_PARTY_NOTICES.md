# Licensing and provenance

The root MIT license covers new project-authored code and documentation only.
It does not relicense imported source, binaries, signatures, documentation, or
third-party dependencies.

| Path | Origin | License / status |
| --- | --- | --- |
| `upstream/node` | https://github.com/hyperliquid-dex/node | Apache-2.0; retain its LICENSE and notices. |
| Other `upstream/*` submodules | hyperliquid-dex public repositories | Use each repository's terms. Several do not declare a license; no MIT grant is asserted. |
| `artifacts/` | Hyperliquid published binaries, signatures and public signing key | Original upstream material; no new license grant. |
| `src/node115-consensus/vendor/` | [Pinned Cargo sources for offline signature recovery](research/work-items/RE-010-node115-dispatch-integration/packages.tsv) | secp256k1 and secp256k1-sys bindings are CC0-1.0. [libsecp256k1](src/node115-consensus/vendor/secp256k1-sys-0.10.0/depend/secp256k1/COPYING) is MIT. Build dependencies retain MIT OR Apache-2.0 licenses. |
| `src/hl-node/vendor/` | Published Cargo packages rust_decimal 1.36.0 and arrayvec 0.7.9 for the offline node build | rust_decimal is MIT. Arrayvec is MIT OR Apache-2.0. Each package retains its upstream licenses. |
| `src/node-runtime/vendor/` | Published Cargo packages used by the gossip configuration reader, including Serde, serde_json and rmp-serde | Each package retains its upstream license files. The [package inventory](research/work-items/RE-012-node115-gossip-config-decoder/packages.tsv) records the individual SPDX expressions and published archive checksums. |
| `src/node115-db/vendor/twox-hash-2.1.5/` | Published Cargo package for the offline SSTable reader | MIT; retains upstream license and source. The [evidence packet](research/work-items/RE-009-sst-block-trailer-115/README.md) records the published archive checksum. |
| `src/node115-db/vendor/snap-1.1.1/` | Published Cargo package for the offline SSTable reader | BSD-3-Clause; retains upstream license and source. The [evidence packet](research/work-items/RE-009-sst-snappy-block-reader-115/README.md) records the published archive checksum. |
| `research/upstream-docs/` | Existing collected Hyperliquid documentation and repository inventories | Upstream documentation; retain original attribution and terms. |
| `research/imported/`, `tools/legacy/` | User-supplied research copied from hlproject | Preserved research; external excerpts remain subject to their original rights. |

Git submodules preserve the original repositories, history and terms without
copying their code into the project's MIT implementation. The absence of a
license is not a license grant. Consult the upstream owner before redistributing
or adapting unlicensed reference code. `provenance/sources.json` pins imports.

REA is pinned as an npm development dependency (`rea-agents` 6.8.0), from
[the MIT-licensed morluto/rea project](https://github.com/morluto/rea). Installed
packages under ignored node_modules/ retain their own upstream licenses.
