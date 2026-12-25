# RE-012 · Node #115 Local Synchronized-State APIs, Persistence & Resource-Limit Acceptance (`RR-10`)

Issue `#3929` (Node #115 acceptance audit — Release Requirement RR-10: *APIs and operations*).
Target: Linux x86-64 **hl-node #115**, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Source commit verified: `92d195d997e0719b45816af9b8021d23ece8d392` (`445` locked packages, `0` remote sources, `#115` thin-LTO + `strip = "symbols"` + `overflow-checks = true`, all 3 native RocksDB shards + OpenSSL `native-tls`).

## Bounded question and result

Does the integrated `src/hl-node` release binary serve `/health`, `/info` (spot, perp, orderbook, staking, builder, vault, bridge, `exchangeStatus`), and all 29/29 `/evm` JSON-RPC methods from synchronized persistent state across restarts, enforce HTTP connection/body/disk resource limits (`MAX_CONNECTIONS=128`, `2 MiB` body cap, `RLIMIT_FSIZE`/`EFBIG`), validate startup/config/shutdown/visor-state behavior, and expose clean observable failure behavior?

Verified from an empty `CARGO_HOME` via `cargo +1.95.0 test --offline --locked --release --manifest-path src/hl-node/Cargo.toml` (isolated loopback-only network namespaces via `run_tests.sh`) across **27** dedicated release integration test binaries (**96 passed, 0 failed, 0 ignored**, preserved in [acceptance.json](acceptance.json) and [acceptance.log](acceptance.log)):

| Integration suite | Tests | Scope verified |
| --- | ---: | --- |
| `http_load` | 4 / 4 | HTTP connection cap (`MAX_CONNECTIONS=128`, 503), oversized request refusal (413), idle connection isolation, concurrent coherent block reads |
| `ops_resilience` | 9 / 9 | Operational resilience, graceful degradation, and observable failure behavior |
| `evm_rpc_synchronized_ops_w2` | 3 / 3 | All 29/29 `#115` EVM JSON-RPC methods on synchronized/restarted state, 120-block RSS/disk telemetry, and Linux `RLIMIT_FSIZE`/`EFBIG` full-disk control |
| `offline_server_and_state_api` | 2 / 2 | Compiled `hl-node` live HTTP server, clean shutdown, domain persistence across restart, `/info` and `/evm` RPC |
| `orderbook_and_spot_api` | 1 / 1 | Orderbook L2, `allMids`, `openOrders`, trigger persistence, and spot guards |
| `info_request` | 4 / 4 | `#115` `/info` request parser, required fields, and error status/text parity |
| `info_state` | 4 / 4 | `#115` `/info` state responses and fail-closed missing-state handling |
| `http_info_endpoints` | 4 / 4 | HTTP `/info` endpoint routing and response serialization |
| `wired_info_routes` | 4 / 4 | Wired `#115` `/info` routes on live node engine |
| `core_info_replies` | 2 / 2 | Core perp/spot/account `/info` reply formatting |
| `exchange_status_checkpoint` | 8 / 8 | `exchangeStatus` checkpoint persistence and reporting |
| `s7_bridge_evm_rpc_integration` | 3 / 3 | Integrated `/info`, Bridge2 quorum deposits/withdrawals/pruning, EVM fork bounds, precompiles, and batch RPC |
| `evm_executor` | 1 / 1 | Small and big EVM block execution and L1 effect extraction |
| `evm_blocks_and_rpc` | 3 / 3 | Stored EVM blocks, receipts, system transactions, and JSON-RPC queries |
| `evm_call_and_estimate_gas` | 8 / 8 | `eth_call` and `eth_estimateGas` on synchronized block state |
| `evm_request_limits` | 1 / 1 | EVM RPC request size (`2 MiB` / `0x20_0000`), batch, and parameter limits |
| `evm_rpc_malformed_json` | 1 / 1 | Fail-closed rejection of malformed EVM JSON-RPC payloads |
| `evm_rpc_batch_duplicate_keys` | 1 / 1 | EVM RPC batch and duplicate-key handling |
| `evm_restart` | 3 / 3 | EVM code/storage persistence across restarts and altered-adapter rejection |
| `ledger_restart` | 4 / 4 | Account/ledger root monotonicity, restart continuation, and altered-ledger rejection |
| `market_restart` | 3 / 3 | Market state root transitions, trading continuation after restart, and corruption refusal |
| `bridge_restart` | 4 / 4 | Bridge vote/event persistence across restarts and altered-state refusal |
| `dry_run_data_dir_readonly` | 1 / 1 | Startup `--dry-run` on read-only data directory without mutating state |
| `nonvalidator_startup` | 11 / 11 | `run-non-validator` startup flags, config parsing, and clean initialization |
| `validator_node_config` | 3 / 3 | Validator node configuration parsing and validation |
| `visor_state_file` | 1 / 1 | `hyperliquid_data/visor_abci_state.json` state-file persistence and reporting |
| `state_file_cli_115` | 3 / 3 | `#115` state-file CLI commands (`translate-abci-state`, `inspect`, etc.) and fail-closed errors |

## Honest limits outside `RR-10` offline/loopback scope

- **Live public Mainnet/Testnet P2P sync (`RR-08`):** Public network discovery, handshake, and live validator peering remain disabled and unauthorized (`public_mainnet_testnet_p2p_sync: false`). Local/synthetic state and roots do not establish synchronization with a live `#115` node.
- **Whole-ELF equivalence:** Not claimed (`whole_elf_equivalence: false`).
- **Captured binary execution:** None (`captured_binary_execution: false`).

## Offline replay

```bash
p=research/work-items/RE-012-i3929-hl-node-apis-and-operations
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --self-test
python3 -m unittest -v tests/test_i3929_hl_node_apis_and_operations_115.py
```
