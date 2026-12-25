# RE-002 · #11388 · Written-Reason Ledger for the 9 Remaining Uncompared `z_forks` Location-FDEs

- **Issue:** #11388 (Delivery area 2 of #3929 — Private forks under `z_forks/`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim Status:** Observation for all ELF FDE extents, `.text` SHA-256 digests, `.rela.dyn` vtable slots, direct callsite counts, `Location` xrefs, and live registry coverage; function roles are inferred from `Location` xrefs and linked prior packets. **No byte match or progress gate change is claimed.**

## Scope & Result

Across all 8 private `z_forks/*` crates in node `#115`, **373 / 382** Location-referencing FDEs (`514,543 / 611,166 B`) are already fully covered in the node `#115` byte-window registry (including 100% of `bincode-fork` `100/100`, `revm-precompile` `23/23`, `hyper-tls-fork` `6/6`, `reth-chainspec` `1/1`, `reth-ethereum-forks` `1/1`, and `reth-rpc-server-types` `1/1`).

This packet authenticates and records the exact binary-backed technical reason why each of the **9 remaining uncompared Location-FDEs** (`96,623 B`: **9** in `hyper-fork`) is not yet relocation-qualified. The packet name keeps the original count: `0x15b1340`, `0x15c5390`, `0x16f7ec0` and `0x1737fc0` (47,233 B) were matched in [RE-002-i11388-hyper-unit-grouping](../RE-002-i11388-hyper-unit-grouping/README.md) and left this ledger. `0x2a1fd20` (8,013 B, `reth-rpc-eth-types`) was matched in [RE-011-node115-evm-rpc-identity-batch-19](../RE-011-node115-evm-rpc-identity-batch-19/README.md).

| Fork | Family | FDE Range | Size (B) | Direct Callsites | `.rela.dyn` Slot | Locs | Prior Diagnostic Packets |
| --- | --- | --- | ---: | ---: | --- | ---: | --- |
| `hyper-fork` | `pool_drop_and_insert` | `0x2a9a390..0x2a9a9d0` | 1,600 | 23 | — | 1 | `RE-002-node115-i11388-pair-a`, `RE-002-node115-part-vendored-crates-13-hyper-client-map` |
| `hyper-fork` | `pool_drop_and_insert` | `0x1723760..0x1724012` | 2,226 | 1 | `0x640e100` | 3 | `RE-002-node115-i11388-pair-a`, `RE-002-i11388-hyper-unit-grouping` |
| `hyper-fork` | `h2_and_conn_handshake` | `0x173be30..0x173d39c` | 5,484 | 1 | — | 7 | `RE-001-node115-h2-writer-poll`, `RE-001-node115-http-client-units`, `RE-002-i11388-hyper-unit-grouping` |
| `hyper-fork` | `pool_drop_and_insert` | `0x2b0b1c0..0x2b0cc49` | 6,793 | 2 | — | 9 | `RE-002-node115-i11388-pair-a` |
| `hyper-fork` | `h2_and_conn_handshake` | `0x2b73c20..0x2b7652d` | 10,509 | 3 | — | 11 | `RE-002-node115-part-vendored-crates-13-hyper-conn-map`, `RE-002-node115-dep-vendored-crates-futures-channel-proof` |
| `hyper-fork` | `client_connect_to_triple` | `0x2b43290..0x2b47456` | 16,838 | 1 | — | 12 | `RE-002-futures-conn-drop`, `RE-002-hyper-dispatch-channel` |
| `hyper-fork` | `h1_dispatcher_twin` | `0x2b05410..0x2b09711` | 17,153 | 1 | — | 26 | `RE-002-i3929-elf-body-switches`, `RE-002-i3929-hyper-fork-tls-tracing-log-census` |
| `hyper-fork` | `h1_dispatcher_twin` | `0x14ddb10..0x14e1e42` | 17,202 | 1 | — | 26 | `RE-002-h1-poll-catch`, `RE-002-i3929-elf-body-switches` |
| `hyper-fork` | `client_send_request_triple` | `0x2b0cc50..0x2b115d2` | 18,818 | 0 | `0x6449070` | 12 | `RE-002-i3929-hyper-fork-tls-tracing-log-census`, `RE-012-node115-vault-summaries-cache-writers` |

Full per-FDE technical reasons, `.text` body SHA-256 digests, and complete `Location` lists are stored in [records.json](records.json).

## Technical Summary by Family

1. **Pool drop & insertion (`0x2a9a390`, `0x1723760`, `0x2b0b1c0`):** Whole-node ThinLTO fuses the already-matched `Drop::drop` (`0x171f2a0`) into the already-matched drop glue (`0x16b6980`) at `0x2a9a390` with a shared 21-row LSDA, and inlines cross-crate boxed-executor / lock-guard / `tracing` branches in `0x2b0b1c0`. `0x1723760` is `IdleTask::poll`; the closest rebuild has 2,469 B against 2,226 B.
2. **H2 client task & connection handshake (`0x173be30`, `0x2b73c20`):** `0x173be30` is `ClientTask::poll`; the closest rebuild has 5,522 B against 5,484 B, and #115 inlines one `Map::poll` that the rebuilds call. `0x2b73c20` belongs to the third consumer unit.
3. **`Client::connect_to` (`0x2b43290`):** the two sibling instances match once the codegen unit is grouped as in #115; the third consumer is one large unit with other hyper code and was not tried.
4. **`Client::retryably_send_request` (`0x2b0cc50`):** as in 3, both siblings match; the third consumer was not tried.
5. **HTTP/1 dispatcher twins (`0x14ddb10`, `0x2b05410`):** Twin stream specializations with identical 26 `Location` xrefs fusing `tokio`/`native-tls`/`h1::Conn` IO loops under whole-node ThinLTO.

## Controls & Offline Replay

Pure Python stdlib (no third-party dependencies). Rejects 7/7 negative controls (tampered target SHA-256, dropped FDE, wrong FDE extent, malformed body SHA-256, empty reason, missing prior packet, fabricated match status). No captured binary is executed.

```bash
p=research/work-items/RE-002-i11388-remaining-14-fdes
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/verify.py" --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_i11388_remaining_14_fdes_115.py
```
