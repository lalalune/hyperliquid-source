# RE-012-i11361-evm-ops-w2: Node #115 Synchronized EVM JSON-RPC (29/29) & Operations Evidence

- **Issue:** `#11361` (Slice 2 — EVM JSON-RPC serving on synchronized state & operational resilience)
- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64 node `#115`)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Base commit verified:** `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07` (includes Slice 2 implementation commit `e2504dff2f3c960c54372f78c9d75e751d5f24e6`)

## 1. All 29/29 `#115` EVM JSON-RPC Methods on Synchronized & Restarted State

Verified byte-for-byte against `evm_rpc::EvmRpcServer` on a peer-synced (20 blocks via `run_loopback_peer_sync`), EVM-executed (heights 21, 23, 24, 25 with intentional missing-height gap at 22 and system transaction on height 21), checkpointed, and disk-restarted follower in `src/hl-node/tests/evm_rpc_synchronized_ops_w2.rs`:

- **26 `eth_*` read/query methods:** `eth_blockNumber`, `eth_call`, `eth_chainId`, `eth_estimateGas`, `eth_feeHistory`, `eth_gasPrice`, `eth_getBalance`, `eth_getBlockByHash`, `eth_getBlockByNumber`, `eth_getBlockReceipts`, `eth_getBlockTransactionCountByHash`, `eth_getBlockTransactionCountByNumber`, `eth_getCode`, `eth_getLogs`, `eth_getStorageAt`, `eth_getTransactionByBlockHashAndIndex`, `eth_getTransactionByBlockNumberAndIndex`, `eth_getTransactionByHash`, `eth_getTransactionCount`, `eth_getTransactionReceipt`, `eth_maxPriorityFeePerGas`, `eth_syncing`, `eth_bigBlockGasPrice`, `eth_getSystemTxsByBlockHash`, `eth_getSystemTxsByBlockNumber`, `eth_usingBigBlocks`.
- **2 extra methods:** `net_version`, `web3_clientVersion`.
- **1 write-forward method:** `eth_sendRawTransaction` (deterministic offline refusal `-32000`, matching `EvmRpcServer`; public forwarding requires explicit authorization).

### `#115` Parity Fixes Landed in `e2504dff2f`

| Area | `#115` Binary Evidence | `hl-node` Implementation |
| --- | --- | --- |
| `eth_feeHistory` missing block | `0x2a205d0` returns `-32602 "invalid block range"` | `src/hl-node/src/http_server/evm_rpc_views.rs` |
| `eth_usingBigBlocks` params | `0x1f2ab10..0x1f2b1c0` positional `[address]` + named `{"address": ...}` | `parse_single_address` in `evm_rpc_views.rs` & `http_server.rs` |
| `eth_getSystemTxsByBlockNumber` / `Hash` | `0x2a288e0->0x2a0b970->0x2a0bf50`, `0x2a28c80`, row layout `0x232dff0->0x255bc60` | `StoredEvmBlock::system_transactions` in `evm_blocks.rs`, `engine.rs`, `evm_rpc_views.rs`, `http_server.rs` |
| `eth_call` / `eth_estimateGas` block context | Synchronized `BASEFEE`, `TIMESTAMP`, `NUMBER`, `GASLIMIT`, `BLOCKHASH` | `ParsedSimulation::prepare` in `src/hl-node/src/http_server/evm_call.rs` (read-only; `abci_state_root` unchanged) |
| HTTP `listen` backlog | `0x5ca48cf` (file offset `0x5ca38cf`): `be 80 00 00 00` (`mov esi, 0x80` = `128`) in `listen(fd, 128)`. Corrected: this is not a limit of open connections, and #115 has none ([RE-012-i11361-evm-request-limits](../RE-012-i11361-evm-request-limits/README.md)) | `MAX_CONNECTIONS: usize = 128` in `src/hl-node/src/http_server.rs` is a rule of `hl-node` |
| Atomic checkpoint staging cleanup | Full-disk resilience on `checkpoint_dir::publish()` | Immediate `.staging-<name>` removal on write/sync failure in `src/hl-node/src/checkpoint_dir.rs` |

## 2. Synchronized 120-Block Memory & Disk Telemetry

Recorded from `synchronized_node_records_bounded_memory_and_disk_growth_over_120_blocks` (Linux `/proc/self/status` `VmRSS`/`VmHWM` + recursive checkpoint directory bytes on `dc3762c37f`):

| Height | `VmRSS` (KiB) | `VmHWM` (KiB) | Checkpoint Dir (bytes) |
| ---: | ---: | ---: | ---: |
| 0 | 27,596 | 27,596 | 25,915 |
| 25 | 30,848 | 30,848 | 35,988 |
| 50 | 31,676 | 31,676 | 48,575 |
| 75 | 31,384 | 31,384 | 63,658 |
| 100 | 31,444 | 31,444 | 81,248 |
| 120 | 31,496 | 31,496 | 100,411 |

Net RSS delta over 120 synchronized blocks: `+3,900 KiB` (bounded plateau after height 50). Net disk growth: `+74,496 bytes`.

## 3. Operational Resilience & Target Emulation Verification

All runs recorded verbatim in [`offline.log`](offline.log) on `dc3762c37f`:

- **Kernel `EFBIG` full-disk control:** `full_disk_rlimit_fsize_preserves_prior_checkpoint_and_cleans_staging` enforces Linux `RLIMIT_FSIZE` (`ulimit -f 16` = 8 KiB) to trigger genuine `EFBIG` inside both `checkpoint_dir::publish()` (`ledgers.bin`) and RocksDB `EvmState` WAL (`apply_block`), verifying zero leftover `.staging-*` files, intact height-1 restore, and successful height-2 persistence once lifted.
- **Connection limits, slow clients, corruption & pruning:** `src/hl-node/tests/ops_resilience.rs` (`9/9` passed) covers 128-connection saturation/503/recovery, slowloris/408/413/431/400, corrupt checkpoints/blobs/sidecars/RocksDB manifests, read-only directory failures, 120-block checkpoint pruning, and P2P per-IP cap (`2`, `#115` `0x29f7280`/`0x2af96d5`).
- **Target `#115` emulation packets:**
  - `RE-011-node115-evm-rpc-behavior-emulation`: 153 vectors / 18 FDEs / 6 subsystems, 8/8 controls rejected.
  - `RE-011-evm-block-projection-115/system-rows`: `0x232dff0 -> 0x255bc60`, 3/3 mutations rejected.
  - `RE-011-i3922-block-number-siblings`: 90 + 56 static checks, 5 converter vectors, 10/10 negative controls rejected.
  - `RE-012-node115-i11361-b`: 1,001/1,001 spans matched, 2/2 controls rejected.
- **Offline Rust test suites (empty `CARGO_HOME`, `--offline --locked`, `rustc 1.95.0`):**
  - `src/evm-rpc`: `127 passed; 0 failed; 0 ignored`
  - `src/hl-node` (13 suites): `292 passed; 0 failed; 0 ignored`

## 4. Reproduce

```bash
(cd research/work-items/RE-012-i11361-evm-ops-w2 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-012-i11361-evm-ops-w2/verify.py --self-test
python3 -m unittest -v tests/test_i11361_evm_ops_w2_115.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --test evm_rpc_synchronized_ops_w2 --test ops_resilience --test evm_blocks_and_rpc --test http_load
```

## 5. Honest Non-Claims

- `public_mainnet_testnet_p2p_sync = false` (offline loopback sync only; public chain networking requires authorization).
- `public_raw_tx_forwarding = false` (`eth_sendRawTransaction` deterministically refused offline).
- `whole_elf_equivalence = false` (no full-node binary equivalence claim).
- `info_api_55_request_closure = false` (Slice 1 `/info` 55-request parity is tracked independently; `#11361` closes only when both slices are verified).
