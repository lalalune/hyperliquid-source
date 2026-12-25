# RE-002 · #11388 · Written-Reason Ledger for the 14 Remaining Uncompared `z_forks` Location-FDEs

- **Issue:** #11388 (Delivery area 2 of #3929 — Private forks under `z_forks/`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim Status:** Observation for all ELF FDE extents, `.text` SHA-256 digests, `.rela.dyn` vtable slots, direct callsite counts, `Location` xrefs, and live registry coverage; function roles are inferred from `Location` xrefs and linked prior packets. **No byte match or progress gate change is claimed.**

## Scope & Result

Across all 8 private `z_forks/*` crates in node `#115`, **368 / 382** Location-referencing FDEs (`459,297 / 611,166 B`) are already fully covered in the node `#115` byte-window registry (including 100% of `bincode-fork` `100/100`, `revm-precompile` `23/23`, `hyper-tls-fork` `6/6`, `reth-chainspec` `1/1`, `reth-ethereum-forks` `1/1`, and `reth-rpc-server-types` `1/1`).

This packet authenticates and records the exact binary-backed technical reason why each of the **14 remaining uncompared Location-FDEs** (`151,869 B`: **13** in `hyper-fork`, **1** in `reth-rpc-eth-types`) cannot yet be relocation-qualified by isolated crate builds:

| Fork | Family | FDE Range | Size (B) | Direct Callsites | `.rela.dyn` Slot | Locs | Prior Diagnostic Packets |
| --- | --- | --- | ---: | ---: | --- | ---: | --- |
| `hyper-fork` | `pool_drop_and_insert` | `0x2a9a390..0x2a9a9d0` | 1,600 | 23 | — | 1 | `RE-002-node115-i11388-pair-a`, `RE-002-node115-part-vendored-crates-13-hyper-client-map` |
| `hyper-fork` | `pool_drop_and_insert` | `0x1723760..0x1724012` | 2,226 | 1 | `0x640e100` | 3 | `RE-002-node115-i11388-pair-a` |
| `hyper-fork` | `h2_and_conn_handshake` | `0x173be30..0x173d39c` | 5,484 | 1 | — | 7 | `RE-001-node115-h2-writer-poll`, `RE-001-node115-http-client-units` |
| `hyper-fork` | `pool_drop_and_insert` | `0x2b0b1c0..0x2b0cc49` | 6,793 | 2 | — | 9 | `RE-002-node115-i11388-pair-a` |
| `hyper-fork` | `h2_and_conn_handshake` | `0x2b73c20..0x2b7652d` | 10,509 | 3 | — | 11 | `RE-002-node115-part-vendored-crates-13-hyper-conn-map`, `RE-002-node115-dep-vendored-crates-futures-channel-proof` |
| `hyper-fork` | `client_connect_to_triple` | `0x15b1340..0x15b3f79` | 11,321 | 1 | — | 9 | `RE-002-node115-hyper-client-objects`, `RE-002-node115-hyper-fork-unit-sweep` |
| `hyper-fork` | `client_connect_to_triple` | `0x16f7ec0..0x16fab12` | 11,346 | 1 | — | 10 | `RE-002-node115-hyper-client-objects` |
| `hyper-fork` | `client_send_request_triple` | `0x15c5390..0x15c8142` | 11,698 | 0 | `0x64008b0` | 7 | `RE-002-i3929-hyper-fork-tls-tracing-log-census`, `RE-012-node115-vault-summaries-cache-writers` |
| `hyper-fork` | `client_send_request_triple` | `0x1737fc0..0x173b204` | 12,868 | 0 | `0x640e010` | 8 | `RE-002-i3929-hyper-fork-tls-tracing-log-census`, `RE-012-node115-vault-summaries-cache-writers` |
| `hyper-fork` | `client_connect_to_triple` | `0x2b43290..0x2b47456` | 16,838 | 1 | — | 12 | `RE-002-futures-conn-drop`, `RE-002-hyper-dispatch-channel` |
| `hyper-fork` | `h1_dispatcher_twin` | `0x2b05410..0x2b09711` | 17,153 | 1 | — | 26 | `RE-002-i3929-elf-body-switches`, `RE-002-i3929-hyper-fork-tls-tracing-log-census` |
| `hyper-fork` | `h1_dispatcher_twin` | `0x14ddb10..0x14e1e42` | 17,202 | 1 | — | 26 | `RE-002-h1-poll-catch`, `RE-002-i3929-elf-body-switches` |
| `hyper-fork` | `client_send_request_triple` | `0x2b0cc50..0x2b115d2` | 18,818 | 0 | `0x6449070` | 12 | `RE-002-i3929-hyper-fork-tls-tracing-log-census`, `RE-012-node115-vault-summaries-cache-writers` |
| `reth-rpc-eth-types` | `eth_fee_history_poll` | `0x2a1fd20..0x2a21c6d` | 8,013 | 0 | `0x64455a8` | 2 | `RE-002-i11388-fee-history-drop-inlining`, `RE-001-node115-fee-history-reward-construction` |

Full per-FDE technical reasons, `.text` body SHA-256 digests, and complete `Location` lists are stored in [records.json](records.json).

## Technical Summary by Family

1. **Pool drop & insertion (`0x2a9a390`, `0x1723760`, `0x2b0b1c0`):** Whole-node ThinLTO fuses the already-matched `Drop::drop` (`0x171f2a0`) into the already-matched drop glue (`0x16b6980`) at `0x2a9a390` with a shared 21-row LSDA, and inlines cross-crate boxed-executor / lock-guard / `tracing` branches in `0x1723760` and `0x2b0b1c0`.
2. **H2 & connection handshake (`0x173be30`, `0x2b73c20`):** Concrete node IO stream + boxed executor + cross-crate `h2`/`futures-channel`/`tokio` ThinLTO inlining.
3. **`Client::connect_to` triple (`0x15b1340`, `0x16f7ec0`, `0x2b43290`):** Randomized CGU/driver sweeps (`RE-002-node115-hyper-client-objects`) reached within -122 B (`11,199/11,321 B`) and -103 B (`11,243/11,346 B`); exact codegen requires the full node's ThinLTO partition and caller connector/executor graph.
4. **`Client::retryably_send_request` triple (`0x15c5390`, `0x1737fc0`, `0x2b0cc50`):** Vtable-dispatched `Future::poll` coroutines (`0x64008b0`, `0x640e010`, `0x6449070`) fusing concrete `Connector`/`Body`/`Exec` types with `tracing`+`log` instrumentation.
5. **HTTP/1 dispatcher twins (`0x14ddb10`, `0x2b05410`):** Twin stream specializations with identical 26 `Location` xrefs fusing `tokio`/`native-tls`/`h1::Conn` IO loops under whole-node ThinLTO.
6. **`eth_feeHistory` outer coroutine (`0x2a1fd20`):** 9-configuration negative study (`RE-002-i11388-fee-history-drop-inlining`) reached `7,862/8,013 B` (`0.7481` skeleton ratio) because `#115` outlines 7 drop/helper callees (`0x29e4c10`, `0x29eaf30`, `0x29e7380`, `0x29ef330`, `0x230e6e0`, `0x2310540`, `0x14258d0`) that isolated harnesses inline; the core synchronous fee-history reward construction and ordered percentile selection are independently verified in `RE-011-node115-fee-history-reward-source` and integrated in `src/reth-rpc-eth-types`.

## Controls & Offline Replay

Pure Python stdlib (no third-party dependencies). Rejects 7/7 negative controls (tampered target SHA-256, dropped FDE, wrong FDE extent, malformed body SHA-256, empty reason, missing prior packet, fabricated match status). No captured binary is executed.

```bash
p=research/work-items/RE-002-i11388-remaining-14-fdes
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/verify.py" --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_i11388_remaining_14_fdes_115.py
```
