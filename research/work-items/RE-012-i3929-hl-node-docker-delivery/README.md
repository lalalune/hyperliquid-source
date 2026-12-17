# RE-012-i3929-hl-node-docker-delivery

- **Component / Issue**: `node-runtime` / Release Acceptance Audit `#3929` (Delivery Areas #5, #6, #7, #9, #10, #11)
- **Target artifact**: Linux x86-64 **hl-node #115**, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`)
- **Claim status**:
  - **Observation**: Reproducible offline Linux/amd64 multi-stage Docker source build (`rustc 1.95.0`, `--offline --locked --release`, `--network=none`), unprivileged `hluser` (`10000:10000`) execution, live loopback `/health` + `/info` + `/evm` serving, clean `/shutdown` checkpoint flush, persistent volume restart recovery (`check-reachability` + `translate-abci-state`), corrupt checkpoint fail-closed rejection (exit `4`), and 319-package local offline SBOM audit (`283 / 313` top-level `src/*` directories linked).
  - **Unresolved / Excluded**: Live Mainnet/Testnet P2P network compatibility (#8), complete whole-ELF binary equivalence across all 23 component `identity` gates, and remaining first-party `package.license` / unmanifested crate packaging items tracked outside `src/hl-node`. No captured `hl-node` or `visor` binary was executed.

## Reproduce

```bash
# 1. Verify offline Cargo build, tests, SBOM, Dockerfile policy, and acceptance log
CARGO_TARGET_DIR=work/hl-node-target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3929-hl-node-docker-delivery/verify.py
(cd research/work-items/RE-012-i3929-hl-node-docker-delivery && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_i3929_hl_node_docker_delivery_115.py

# 2. Reproducible Linux/amd64 offline Docker source build (two --no-cache --network=none trials)
git ls-files -z -- src | tar -cf work/hl-node-ctx.tar --null -T -
docker build --platform linux/amd64 --network=none --no-cache --build-arg SOURCE_DATE_EPOCH=1704067200 \
  -t hl-node115:repro -f src/hl-node/Dockerfile - < work/hl-node-ctx.tar
```

## Evidence & Results

- **Reproducible source build**: Two independent `--no-cache --network=none` builds on Docker `29.7.0` (`rust:1.95.0-bookworm@sha256:6258907a...` -> `ubuntu:24.04@sha256:562111b8...`, `Dockerfile` SHA-256 `2ff133c1a21b199ae63aca66b88f226e429e6e02320f28d5195fff739d16c4d7`) emitted byte-identical `/usr/local/bin/hl-node` (`dd3802bb16789bfb684a3acd39ffd3750c6acfb668a0064efe626e38874783e7`, image `sha256:d16bc93868cd14a49fa53a2ca0a9b03b1275b1bd60fc510bc73a22ff6da2b83c`).
- **Offline container runtime & restart proof** ([container-acceptance.log](container-acceptance.log)):
  - Runs as unprivileged `uid=10000(hluser) gid=10000(hluser)` inside `--network none` with persistent volume `/home/hluser/hl/data` (direct container startup without proprietary `visor`).
  - Serves `GET /health`, `POST /info` (`exchangeStatus`), and `POST /evm` (`eth_chainId` -> `0x3e6`, `eth_blockNumber` -> `0x0`) over loopback TCP on `--http-bind 127.0.0.1:3001 --serve-info --serve-evm-rpc`.
  - Clean `POST /shutdown` flushes `checkpoint/0/{checkpoint.bin,lt_hashes.json,abci_state_meta.json,domain_state.json,CHECKPOINT_COMPLETE}` and exits `0`.
  - Second container boot recovers checkpoint cleanly via `check-reachability` (exit `0`) and exports deterministic state summary via `translate-abci-state` (exit `0`).
  - **Negative control**: Corrupting `checkpoint/0/lt_hashes.json` causes fail-closed restore rejection with exit code `4`.
- **SBOM & source closure** ([sbom.json](sbom.json), [offline.log](offline.log)):
  - `319` locked Cargo packages (`283 / 313` top-level `src/*` directories linked directly/transitively), `0` remote crates.io downloads, `0` vendored crates missing permissive licenses, `0` copyleft licenses, `#![forbid(unsafe_code)]` enforced across `src/hl-node/src/**`.
  - **Honest open gaps**: Remaining first-party crates missing `package.license` in `sbom.json` and unlinked bare crates are tracked for closure once packaging fixes complete; no component gate flip is requested here.
