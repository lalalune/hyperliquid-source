# RE-012-i3929-hl-node-docker-delivery

Offline reproducible Linux/amd64 Docker build, full 100%-permissive SBOM license closure, and container acceptance evidence for Issue `#3929` targeting Linux x86-64 node `#115`.

- **Target artifact:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Dockerfile:** `src/hl-node/Dockerfile` (SHA-256 `2ff133c1a21b199ae63aca66b88f226e429e6e02320f28d5195fff739d16c4d7`)
- **Cargo workspace lock:** `src/hl-node/Cargo.lock` (SHA-256 `7c440e410cb8f398eb67151714186826c2278298dfc9598536695202b79ca95f`)

## Verified Supply-Chain & License Closure (`sbom.json`)

- **Total locked Cargo packages:** `352`
- **Linked top-level `src/*` directories:** `313` (100% of all offline-buildable library crates in `src/*`)
- **Remote source packages (`source != null`):** `0`
- **Vendored crates missing permissive license:** `0`
- **First-party crates missing permissive license:** `0` (100% permissive license closure across all `352` locked packages)
- **License errors:** `0`
- **Unsafe code audit:** `#![forbid(unsafe_code)]` enforced in `src/hl-node/src/{lib,main}.rs`

## Verified Reproducible Linux/amd64 Docker Build & Acceptance (`container-acceptance.log`)

Two independent `--no-cache --network=none --platform=linux/amd64` builds (`SOURCE_DATE_EPOCH=1704067200`, Docker `29.7.0`, pinned `rust:1.95.0-bookworm@sha256:...` + `ubuntu:24.04@sha256:...`, zero proprietary `hl-visor`/`hl-node` downloads):

- **Trial 1 image ID:** `sha256:6d26733085b8a12019ff7be34409e5eb14c4c6341523ea0af379c7b0250c4de8`
- **Trial 2 image ID:** `sha256:d108b45f3e0bc4df99d8974872a7f6534250c773b279b0d8180421de3064fcc7`
- **Byte-identical `/usr/local/bin/hl-node` SHA-256 (both trials):** `9463d87b02c4456abb55df69d692eb51b0c58aee1ab8659b0b4b0966b6545a39`
- **Unprivileged runtime identity:** `uid=10000(hluser) gid=10000(hluser)`
- **Boot #1 (`--network=none` + persistent volume):**
  - `GET /health` -> HTTP `200 OK`
  - `POST /info` (`exchangeStatus`) -> HTTP `200 OK`
  - `POST /evm` (`eth_chainId`) -> HTTP `200 OK` (`0x3e6`)
  - `POST /evm` (JSON-RPC 2.0 batch `[eth_chainId, eth_blockNumber]`) -> HTTP `200 OK`
  - `POST /evm` (oversized `Content-Length: 1048577 > 1 MiB`) -> HTTP `413 Payload Too Large`
  - `POST /shutdown` -> HTTP `200 OK`, clean checkpoint flush, container exit code `0`
- **Boot #2 (restart recovery from persistent volume):**
  - `check-reachability` -> exit `0`
  - `translate-abci-state` -> exit `0`
- **Negative control (corrupted `lt_hashes.json`):**
  - `check-reachability` -> fail-closed exit code `4`

## Honest Remaining Scope Boundaries (`docs/SCOPE.md`)

- Live Hyperliquid Mainnet/Testnet peer sync requires explicit operator authorization and is intentionally NOT performed in offline acceptance.
- Component-level whole-ELF `identity` gates in `research/progress.json` remain governed by `make catalogue` and full-scope binary-equivalence evidence; this packet proves offline source-built integration, license closure, and reproducible container delivery only.
