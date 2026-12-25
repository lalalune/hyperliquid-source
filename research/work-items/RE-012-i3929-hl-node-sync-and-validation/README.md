# RE-012 · Node #115 Offline/Loopback Synchronization & Validation Acceptance (`RR-09`)

Issue `#3929` (Node #115 acceptance audit — Release Requirement RR-09: *Synchronization and validation*).
Target: Linux x86-64 **hl-node #115**, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Source commit verified: `92d195d997e0719b45816af9b8021d23ece8d392` (`445` locked packages, `0` remote sources, `#115` thin-LTO + `strip = "symbols"` + `overflow-checks = true`, all 3 native RocksDB shards + OpenSSL `native-tls`).

## Bounded question and result

Does the integrated `src/hl-node` release binary bootstrap cleanly from documented genesis/checkpoint/state-file inputs, verify blocks, `secp256k1` signatures, quorum votes, and BLAKE3 ABCI state roots (`LtHash`) across all 3 native RocksDB shards, reject corrupt/unlisted/foreign/fork/malformed/hostile peer inputs fail-closed, catch up lagging separate `hl-node` processes over loopback TCP, and resume cleanly after `SIGKILL` crash and restart?

Verified from an empty `CARGO_HOME` via `cargo +1.95.0 test --offline --locked --release --manifest-path src/hl-node/Cargo.toml` (isolated loopback-only network namespaces via `run_tests.sh`) across **24** dedicated release integration test binaries (**171 passed, 0 failed, 0 ignored**, preserved in [acceptance.json](acceptance.json) and [acceptance.log](acceptance.log)):

| Integration suite | Tests | Scope verified |
| --- | ---: | --- |
| `loopback_processes` | 5 / 5 | Multi-process `hl-node` loopback TCP relay, foreign/fork/hostile peer rejection, signed cancel propagation & `SIGKILL` recovery |
| `loopback_peer_limits_and_failover` | 4 / 4 | Loopback peer connection limits, failover, and reconnect isolation |
| `i11360_slice2_compat` | 3 / 3 | `#115` 4001/4002 malformed-frame rejection, `override_gossip_config.json` peer limits/live reload, refusal tags, and 3-node multi-peer failover |
| `client_blocks_qc_sync` | 15 / 15 | Quorum-certificate block sync and follower verification |
| `sync_gossip` | 7 / 7 | Gossip synchronization protocol replay and peer catch-up |
| `sync_metadata` | 4 / 4 | Sync metadata admission and consistency checks |
| `verify_gossip` | 13 / 13 | Gossip block/vote signature, clock, and replay verification |
| `gossip_checkpoint` | 9 / 9 | Map quorum precedes first checkpoint page, unlisted signer rejected, corrupt page cleanup, restore validation |
| `native_gossip_checkpoint` | 5 / 5 | Native RocksDB-backed gossip checkpoint bootstrap and verification |
| `gossip_execution` | 4 / 4 | Consensus execution snapshot admission and verification |
| `gossip_batch` | 6 / 6 | Batched gossip block and quorum verification |
| `gossip_ring_validation` | 1 / 1 | Gossip peer ring validation and malformed ring rejection |
| `consensus_batch_height_overflow` | 1 / 1 | Fail-closed handling of consensus batch height overflow |
| `checkpoint_kill` | 6 / 6 | Crash-safe atomic checkpoint publication and `SIGKILL` restart recovery |
| `checkpoint_commit_watermark` | 2 / 2 | Commit watermark monotonicity and durability across restarts |
| `checkpoint_write_bound` | 1 / 1 | Bounded checkpoint write enforcement |
| `checkpoint_root` | 57 / 57 | `#115` BLAKE3 compact state-root verification and corruption controls |
| `checkpoint_evm_rocksdb_root_115` | 3 / 3 | Native RocksDB `EvmState` checkpoint root parity and corruption rejection |
| `checkpoint_inspect_interrupted` | 2 / 2 | Inspection and recovery of interrupted checkpoint replacements |
| `checkpoint_vote_keys` | 8 / 8 | Checkpoint vote-key persistence and validation |
| `checkpoint_spot_books_orders` | 2 / 2 | `#115` compact `spot_books`/`perp_dexs` order-record roots |
| `checkpoint_tree_maps_batch3` | 2 / 2 | `#115` `SmallMap` B-tree state-root parity and slot-isolating corruption controls |
| `native_rocksdb_store` | 6 / 6 | Native RocksDB storage across all 3 shards (`EvmState`, `Exchange`, `Rpc`) |
| `state_file_start` | 5 / 5 | Node startup and state bootstrap from `#115`-layout state files |

## Honest limits outside `RR-09` offline/loopback scope

- **Live public Mainnet/Testnet P2P sync (`RR-08`):** Public network discovery, handshake, and live validator peering remain disabled and unauthorized (`public_mainnet_testnet_p2p_sync: false`). Local/synthetic state and roots do not establish synchronization with a live `#115` node.
- **Whole-ELF equivalence:** Not claimed (`whole_elf_equivalence: false`).
- **Captured binary execution:** None (`captured_binary_execution: false`).

## Offline replay

```bash
p=research/work-items/RE-012-i3929-hl-node-sync-and-validation
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --self-test
python3 -m unittest -v tests/test_i3929_hl_node_sync_and_validation_115.py
```
