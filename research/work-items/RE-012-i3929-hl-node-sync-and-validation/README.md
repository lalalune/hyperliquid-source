# RE-012 · Node #115 Offline/Loopback Synchronization & Validation Acceptance (`RR-09`)

Issue #3929 (Node #115 acceptance audit — Release Requirement #9: *Synchronization and validation* — bootstrap from documented genesis/checkpoint inputs; verify blocks, consensus and state roots, reject corrupt inputs, catch up and resume after restart).
Target: Linux x86-64 **hl-node #115**, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Does the integrated `src/hl-node` release binary bootstrap cleanly from documented genesis/checkpoint inputs, verify blocks, `secp256k1` signatures, quorum votes, and BLAKE3 ABCI state roots (`LtHash`), reject corrupt/unlisted/foreign/fork/hostile peer inputs fail-closed, catch up lagging separate `hl-node` processes over loopback TCP, and resume cleanly after `SIGKILL` crash and restart?

Verified from an empty `CARGO_HOME` via `cargo +1.95.0 test --offline --locked --release --manifest-path src/hl-node/Cargo.toml` across **8** dedicated release integration test binaries (**41 passed, 0 failed, 0 ignored**, preserved in [acceptance.json](acceptance.json) and [acceptance.log](acceptance.log)):

| Integration suite | Tests | Scope verified |
| --- | ---: | --- |
| `loopback_processes` | 4 / 4 | 3 separate live `hl-node` binaries syncing over loopback TCP: multi-hop relay & `SIGKILL` recovery, refusing foreign/fork peers while catching up from honest peer, hostile peer rejection, real `secp256k1` signed cancel propagated & surviving `SIGKILL` |
| `gossip_checkpoint` | 9 / 9 | Map quorum precedes first checkpoint page, unlisted public signer rejected, corrupt/rejected second page removes incomplete height, restore checks decoding/height/chain/root, rejected cache leaves bootstrap empty |
| `gossip_execution` | 4 / 4 | Consensus execution snapshot admission & verification |
| `gossip_batch` | 6 / 6 | Batched gossip block/quorum verification |
| `checkpoint_kill` | 6 / 6 | Crash-safe atomic checkpoint publication & `SIGKILL` restart recovery |
| `checkpoint_commit_watermark` | 2 / 2 | Commit watermark monotonicity & durability |
| `checkpoint_write_bound` | 1 / 1 | Bounded checkpoint write enforcement |
| `root_chain` | 9 / 9 | Genesis/chain root validation & rejection of cross-chain/corrupt roots |

## Honest limits outside `RR-09` offline/loopback scope

- **Live public Mainnet/Testnet P2P sync (`RR-08`):** Public network discovery, handshake, and live validator peering remain disabled and unauthorized (`public_mainnet_testnet_p2p_sync: false`).
- **Whole-ELF equivalence:** Not claimed (`whole_elf_equivalence: false`).

## Offline replay

```bash
p=research/work-items/RE-012-i3929-hl-node-sync-and-validation
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --self-test
python3 -m unittest -v tests/test_i3929_hl_node_sync_and_validation_115.py
```
