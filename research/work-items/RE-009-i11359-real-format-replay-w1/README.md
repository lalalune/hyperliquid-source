# RE-009 · Node #115 Real-Format Checkpoint-to-Root Replay & 5-Control Validation (`#11359`, Slice 1)

Target: Linux x86-64 **hl-node #115**, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Does `src/hl-node` bootstrap cleanly from a documented real-format `#115` 59/59 Exchange + 16/16 Locus `abci_state.rmp` checkpoint paired with native RocksDB 8.1.1 `EvmState` (`Ea`/`Ec`/`Es` + `lt_hashes.json`), verify following `#115` `ClientBlocks` quorum certificates against historical voter sets before executing real `secp256k1`-signed `SignedActionBundle` attachments (with zero local `HLNACT01` prefix), reproduce and compare all 59/59 Exchange slots and 16/16 Locus children across block advances and persisted restarts (including loopback TCP relay from the restarted node), and reject all five corruption classes fail-closed without advancing the last durable height?

Verified offline (`rustc +1.95.0`, `--offline --locked`) across **4** integration suites (**22 passed, 0 failed** in [offline.log](offline.log)):

- `node115_real_format_replay_11359` (**2/2**):
  - `bootstrap_verify_historical_qc_execute_to_59_slot_root_restart_and_relay`: bootstraps from full 59/59 `#115` `abci_state.rmp` + native RocksDB `EvmState` at `H=30`, verifies Epoch-0 historical voter QC (`3/4` threshold), executes real `SignedActionBundle` `SetDisplayName` + `Cancel`, verifies 59/59 slot root at `H=32` (`diff_59_slots == [(0, "locus"), (19, "user_to_display_name"), (31, "hyper_evm")]`), persists durable checkpoint (`checkpoint.bin`, `verified_clients.bin`, `lt_hashes.json`), restarts from disk, relays persisted `#115` `ClientBlocks` over loopback TCP (`ClientBlocksServer` -> `QcFollower`, `"in sync"`), and continues through `H=34` with rotated quorum subset `[V1, V2, V3]`.
  - `negative_controls_wrong_sig_missing_voter_changed_tx_skipped_height_and_truncated_state`: replays all 5 mandatory corruption categories (**11 controls**: `1a`/`1b` wrong QC & broadcaster signatures `v=29`, `2a`/`2b` unlisted voter & 2/4 sub-quorum, `3a`/`3b` tampered attachment byte & altered payload 59-slot root mismatch pinpointing slot `19: user_to_display_name`, `4` skipped height/non-contiguous round, `5a`–`5d` truncated/trailing `abci_state.rmp`, truncated `verified_clients.bin`, corrupt `lt_hashes.json` rebuild), verifying exact rejection points and preserved `last_durable_height = 1`.
- `client_blocks_qc_sync` (**15/15**): `#115` `ClientBlocks` + `SignedActionBundle` (MessagePack, compact order, packed MultiSig) wire decode, pre-execution QC verification, `verified_clients.bin` persistence, and loopback TCP relay (Increment 1 landed in `a4ff1a4f44`).
- `checkpoint_evm_rocksdb_root_115` (**3/3**): native RocksDB 8.1.1 `EvmState` `LtHashes` + 59/59 state root & corrupt `lt_hashes.json` rebuild.
- `checkpoint_state_file_inputs` (**2/2**): fail-closed refusal on incomplete state files.

## Honest limits

- Captured `#115` binary execution and live mainnet/testnet checkpoint capture remain unauthorized per `AGENTS.md` (`captured_binary_executed: false`, `live_mainnet_or_testnet_capture_root_compared: false`). Issue `#11359` therefore stays open for maintainer-authorized live-capture root comparison while all offline real-format synchronization, 59/59 root verification, restart/relay, and negative-control gates are implemented and verified.

## Offline replay

```bash
p=research/work-items/RE-009-i11359-real-format-replay-w1
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --self-test
python3 -m unittest -v tests/test_i11359_real_format_replay_w1_115.py
```
