# RE-012-i3929-supervisor-delivery

Binary-grounded supervisor-boundary audit and direct container startup closure for GitHub Issue `#3929` (`RR-11`, `docs/SCOPE.md` Row 11: *"Supply an open-source lifecycle/update mechanism if needed; document direct container startup when the captured visor is unnecessary"*).

## Target & Captured Artifacts (Static Analysis Only — Never Executed)

| Artifact | Size | SHA-256 | Role |
| --- | ---: | --- | --- |
| `artifacts/node/115/hl-node` | `105,896,032` | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` | Sole Linux x86-64 node target (`#115`) |
| `artifacts/visor/captured/hl-visor` | `8,305,392` | `89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31` | Captured proprietary external downloader/launcher (read-only static audit) |
| `artifacts/visor/captured/hl-visor.asc` | `228` | `21c92eebdb66307ad4a41e4d38b78c7534ac21e2c1c62f6075bfb2645deb91ce` | Captured detached GPG signature for `hl-visor` |

All three artifacts match `provenance/artifacts.json` by size and SHA-256. Neither captured binary is executed.

## 1. Static `#115` Visor-Dependency Audit (`0` Runtime Startup Blockers)

Scanning `artifacts/node/115/hl-node` directly for all ASCII slices containing `visor` (case-insensitive) yields **37 distinct strings**, 100% of which classify into non-blocking categories (`unclassified = 0`, `runtime_startup_blockers = 0`):

| Category | Count | Binary Evidence & Reconstruction Status |
| --- | ---: | --- |
| Passive state publication | `2` | `node save visor_abci_state` (`0x5a39630`, `node/src/node.rs:914:42`), `visor_abci_states`, `get_visor_state` — writes passive JSON/hourly status files on a 5-second cadence. Already byte-matched (`424/424` bytes in `RE-012-node115-visor-state-save-thread`) and implemented in `src/node-runtime/src/stream_msg/visor.rs`. |
| Optional time-lock alerter | `8` | `node/src/visor_time_lock.rs`, `hyperliquid_data/spawn_visor_time_lock_alerter`, `/tmp/hl-visor-monitoring`, `/tmp/publisher-visor-monitoring`, `VisorTimeLock` (`socially_verified`, `quorum_verified`) — opt-in validator/operator binary-upgrade monitoring, not required for direct node startup. |
| Proprietary distribution schema | `26` | `HlVisor`, `PublisherVisor`, `VisorMetadata`, `visor_metadata.json`, `visor_remote`, `visor_staging_NOT_READY_FOR_USE`, `publisher-visor`, `/hl-visor` — metadata types for proprietary prebuilt binary distribution. |
| Benign non-visor substring | `1` | `divisor` (`attempt to calculate the remainder with a divisor of zero`). |
| Unclassified / IPC / parent-visor requirement | `0` | None. `#115` requires no supervisor IPC socket or parent `hl-visor` process to start or run. |

Additionally, `RE-012-node115-process-signal-census` proves `#115` installs no `SIGTERM` or `SIGINT` handler (only `SIGPIPE`, `SIGSEGV`, `SIGBUS`, and Tokio `SIGCHLD`), confirming atomic crash-safe checkpoint directories (`RE-009-atomic-write-115`) rather than supervisor signal choreography are the real lifecycle contract.

## 2. Static Role of Captured `hl-visor` vs. `upstream/node/Dockerfile`

Static inspection of `artifacts/visor/captured/hl-visor` confirms all 8 external downloader/launcher markers (`visor.json`, `https://binaries.hyperliquid.xyz`, `https://binaries.hyperliquid-testnet.xyz`, `gpg --verify `, `visor spawn child`, `load_visor_abci_state`, `visor_abci_state`, `/hl-node`). `upstream/node/Dockerfile` installs `curl` + `gnupg` solely to fetch and GPG-verify proprietary `hl-visor`, which in turn fetches proprietary `hl-node` binaries. That proprietary auto-download workflow is prohibited by `RR-05` and unnecessary for a source-built container image.

## 3. Direct Container Startup & Open-Source Update Lifecycle (`src/hl-node/Dockerfile`)

- **Direct entrypoint (zero visor):** `ENTRYPOINT ["/usr/local/bin/hl-node"]`, `USER hluser` (`UID 10000` / `GID 10000`), persistent `VOLUME ["/home/hluser/hl/data"]`, `STOPSIGNAL SIGKILL` (matching `#115`), `HEALTHCHECK` probing `GET /health`. Zero `hl-visor`, `visor.json`, `binaries.hyperliquid`, `curl`, or `gpg` directives.
- **Documented operator contract:** `src/hl-node/README.md` documents direct startup, `STOPSIGNAL SIGKILL`, atomic checkpoint directories, `GET /health`, loopback `POST /shutdown`, and explicitly states *"No supervisor is needed for this direct startup."*
- **Open-source update mechanism:** Rebuild the pinned reproducible multi-stage Linux/amd64 image from Git source (`src/hl-node/Dockerfile`, verified byte-identical in `RE-012-i3929-hl-node-docker-delivery`) and redeploy the container against the persistent `/home/hluser/hl/data` volume.
- **Verified lifecycle acceptance:** Cross-checked against `RE-012-i3929-hl-node-docker-delivery/container-acceptance.log` and `RE-012-node115-process-signal-census/container.log` (clean `POST /shutdown` exit `0`, clean restart, `SIGKILL` exit `137` crash-restart recovery, corrupt `lt_hashes.json` fail-closed exit `4`).

## Reproduce

```sh
python3 research/work-items/RE-012-i3929-supervisor-delivery/verify.py
python3 -m unittest -v tests/test_supervisor_delivery_115.py
```

## Limits

- Live Mainnet/Testnet networking (`RR-08`) and operator validator auto-upgrade tooling (`visor_time_lock`) remain outside offline delivery scope.
- `hl-visor` is intentionally not reconstructed because no `#115` delivery blocker requires it (`docs/SCOPE.md`, `AGENTS.md`).
