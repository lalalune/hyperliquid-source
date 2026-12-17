# RE-012-i3929-hl-node-docker-delivery

Offline reproducible Linux/amd64 Docker build, full 100%-permissive SBOM license closure, bundled third-party notice verification, and container acceptance evidence for Issue `#3929` targeting Linux x86-64 node `#115`.

- **Target artifact:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Dockerfile:** `src/hl-node/Dockerfile` (SHA-256 `fef5232d6aded603edd721907496455c181b17d385a3ba8b715fdd6760fb58eb`)
- **Cargo workspace lock:** `src/hl-node/Cargo.lock` (SHA-256 `2ee55e113c8977f3c71b8ae883e3c4ef9152a9197394cbd809edeef8e95b798c`)

## Verified Supply-Chain & License Closure (`sbom.json`)

- **Total locked Cargo packages:** `385`
- **Linked top-level `src/*` directories:** `323` (**100% of compatible first-party library crates in `src/*`**; `unlinked_compatible_library_crates = 0`; remaining `40` unlinked top-level `src/*` crates are classified in `bom.json`: `{'binary_only_probe': 37, 'incompatible_pinned_probe': 2, 'symbol_name_collision_probe': 1}`)
- **Remote source packages (`source != null`):** `0`
- **Vendored crates missing permissive license:** `0`
- **First-party crates missing permissive license:** `0` (100% permissive license closure across all `385` locked packages)
- **License errors:** `0`
- **Bundled runtime image notices (`/usr/share/doc/hl-node`):** root MIT `LICENSE` + 6 Rust 1.95.0 stdlib/backtrace HTML notices + non-empty license notices for all **37/37** linked vendored crates (`missing=0`)
- **Unsafe code audit:** `#![forbid(unsafe_code)]` enforced in `src/hl-node/src/{lib,main}.rs`

## Verified Reproducible Linux/amd64 Docker Build & Acceptance (`container-acceptance.log`)

Two independent `--no-cache --network=none --platform=linux/amd64` builds (`SOURCE_DATE_EPOCH=1704067200`, Docker `29.7.0`, pinned `rust:1.95.0-bookworm@sha256:...` + `ubuntu:24.04@sha256:...`, zero proprietary `hl-visor`/`hl-node` downloads):

- **Trial 1 image ID:** `sha256:24456df63c29323f1b01cae59da07041d0d8e82c068c8bebda17feacb2ff595b`
- **Trial 2 image ID:** `sha256:2f6a77482f0373b7217b8765d69d8bfa2b64fc83ebadb35baccd107f86f2ba68`
- **Byte-identical `/usr/local/bin/hl-node` SHA-256 (both trials):** `05c035bf7fe0dc9c5a29087d70c191997593b8b659a4f3ba21505a0ff63730fe`
- **Unprivileged runtime identity:** `uid=10000(hluser) gid=10000(hluser)`
- **Dynamic linkage (`ldd /usr/local/bin/hl-node`):** `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2`
- **Third-party notices (`/usr/share/doc/hl-node`):** `notices_root_license=OK`, `rust_stdlib_notices=6`, `vendored_packages=37`, `missing=0`
- **Boot #1 (`--network=none` + persistent volume):**
  - `GET /health` -> HTTP `200 OK`
  - `POST /info` (`exchangeStatus`, `spotMeta`, `extraAgents`, `openOrders`) -> HTTP `200 OK` (`clearinghouseState` fail-closed HTTP `500` when state unloaded)
  - `POST /evm` (`eth_chainId`) -> HTTP `200 OK` (`0x3e6`)
  - `POST /evm` (JSON-RPC 2.0 batch `[eth_chainId, eth_blockNumber]`) -> HTTP `200 OK`
  - `POST /evm` (oversized `Content-Length: 1048577 > 1 MiB`) -> HTTP `413 Payload Too Large`
  - `POST /shutdown` -> HTTP `200 OK`, clean checkpoint flush (`checkpoint/0/*`), container exit code `0`
- **Boot #2 (clean restart recovery from persistent volume):**
  - `GET /health` -> HTTP `200 OK`, `POST /shutdown` -> exit `0`
- **Boot #3 (`SIGKILL` crash-restart recovery, matching `STOPSIGNAL SIGKILL`):**
  - `docker kill -s SIGKILL` -> exit `137`, subsequent restart `GET /health` -> HTTP `200 OK`, `POST /shutdown` -> exit `0`
- **Negative control (corrupted `lt_hashes.json`):**
  - Fail-closed startup rejection -> exit code `4`

## Honest Remaining Scope Boundaries (`docs/SCOPE.md`)

- Live Hyperliquid Mainnet/Testnet peer sync requires explicit operator authorization and is intentionally NOT performed in offline acceptance.
- `RR-06` full executable parity (real `librocksdb` storage linkage and TLS/live peer networking matching `#115` `DT_NEEDED` system libraries `libstdc++`, `libssl`, `libcrypto`, `libm`) remains open and is recorded honestly in `ldd` output above.
- Component-level whole-ELF `identity` gates in `research/progress.json` remain governed by `make catalogue` and full-scope binary-equivalence evidence; this packet proves offline source-built integration, license/notice closure, and reproducible container delivery only.
