# RE-012 · Node #115 Local Synchronized-State APIs, Persistence & Resource-Limit Acceptance (`RR-10`)

Issue #3929 (Node #115 acceptance audit — Release Requirement #10: *APIs and operations* — serve the required APIs from synchronized state; verify persistence, resource limits and observable failure behavior).
Target: Linux x86-64 **hl-node #115**, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Does the integrated `src/hl-node` release binary serve `/health`, `/info` (spot, perp, orderbook, staking, builder, vault, bridge, exchangeStatus), and `/evm` (storage slots, bytecode, block digests, EVM execution, `eth_chainId`, batch RPC) from synchronized persistent state across restarts, enforce HTTP connection/body resource limits, and expose clean observable failure behavior?

Verified from an empty `CARGO_HOME` via `cargo +1.95.0 test --offline --locked --release --manifest-path src/hl-node/Cargo.toml` across **11** dedicated release integration test binaries (**30 passed, 0 failed, 0 ignored**, preserved in [acceptance.json](acceptance.json) and [acceptance.log](acceptance.log)):

| Integration suite | Tests | Scope verified |
| --- | ---: | --- |
| `http_load` | 4 / 4 | Slow/idle connection isolation (`/health` <1s), `MAX_CONNECTIONS` cap returning `503` + capacity recovery, oversized `413` and incomplete/half-closed request rejection |
| `offline_server_and_state_api` | 2 / 2 | Full synchronized domain state (spot tokens, balances, nonces, staking, builder fee, EVM code/storage, blocks) persisted across restart & served via `/info` + `/evm` |
| `orderbook_and_spot_api` | 1 / 1 | Live orderbook & spot API responses from persisted state |
| `info_request` / `info_state` | 6 / 6 | Wire `/info` request decoding & synchronized state queries + error controls |
| `s7_bridge_evm_rpc_integration` | 3 / 3 | Bridge + HyperEVM RPC end-to-end integration |
| `evm_executor` / `evm_restart` | 3 / 3 | Clean-room EVM execution + persistence across restart |
| `ledger_restart` / `market_restart` / `bridge_restart` | 11 / 11 | Multi-domain ledger, perp/spot market, and bridge persistence across restart |

## Honest limits outside local/offline `RR-10` scope

- **Live public network / production load ops (`RR-08`):** Public Mainnet/Testnet traffic and production multi-host load remain disabled and unauthorized (`public_mainnet_testnet_p2p_sync: false`, `production_public_load_ops: false`).
- **Whole-ELF equivalence:** Not claimed (`whole_elf_equivalence: false`).

## Offline replay

```bash
p=research/work-items/RE-012-i3929-hl-node-apis-and-operations
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --self-test
python3 -m unittest -v tests/test_i3929_hl_node_apis_and_operations_115.py
```
