# RE-011 (`#3922` Batch 1): Node #115 `evm-rpc` First-Party Async Handler `Future::poll` Byte Matches

- **Issue**: `#3922` (`Node #115 acceptance: EVM JSON-RPC (evm-rpc)`)
- **Component**: `evm-rpc` (`evm_rpc/src/evm_rpc.rs`, `evm_rpc/src/evm_store.rs`)
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler & profile**: `rustc 1.95.0 (59807616e 2026-04-14)`, Cargo `--release --offline --locked` (`opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `tikv-jemallocator = 0.6.0`), zero byte transplantation, `#![forbid(unsafe_code)]` across all Rust sources.
- **Captured code executed**: `false` (static ELF/FDE disassembly + clean-room MIT Rust compilation only).
- **Progress gate**: `identity` remains `false` (this batch closes 6 of the remaining first-party `evm_rpc/src/evm_rpc.rs` async handler FDEs).

## Summary (6 Strictly Disjoint First-Party `evm-rpc` FDEs = 7,536 B)

| Start VA | End VA | Size (B) | Raw-Equal B | Reloc-Qualified | `.data.rel.ro` `Location` Anchors | Recovered Semantics |
| --- | --- | ---: | ---: | --- | --- | --- |
| `0x2a23350` | `0x2a238da` | 1,418 | 1,302 (91.82%) | Yes (`0` non-reloc diffs) | `0x6445620` (`evm_rpc.rs:322:108`), `0x6444ef0` (`evm_store.rs:245:38`), `0x642dc48` (`evm_store.rs:452:61`) | `eth_getBlockByHash`: permit acquire -> handle lookup -> inlined `BlockId::Hash` resolution (`resolve_block_number`) -> `0x2a0b330` `.await` (`960 B` `Result<RpcOk3, RpcErr952>`) |
| `0x2a28300` | `0x2a288dd` | 1,501 | 1,393 (92.80%) | Yes (`0` non-reloc diffs) | `0x6445738` (`evm_rpc.rs:245:49`), `0x6444f98` (`evm_store.rs:309:49`), `0x642dc48` (`evm_store.rs:452:61`) | Block-hash `Option<Vec<_>>` RPC handler: permit acquire -> handle lookup -> inlined `resolve_block_number` -> `0x2a0b970` `.await` (`56 B` `Result<Option<VecPayload24>, RpcErr56>`) |
| `0x2a288e0` | `0x2a28c72` | 914 | 842 (92.12%) | Yes (`0` non-reloc diffs) | `0x6445770` (`evm_rpc.rs:254:49`) | Block-number `Option<Vec<_>>` RPC handler: permit acquire -> handle lookup -> `0x2a0b970` `.await` (`56 B` `Result<Option<VecPayload24>, RpcErr56>`) |
| `0x2a28c80` | `0x2a29310` | 1,680 | 1,572 (93.57%) | Yes (`0` non-reloc diffs) | `0x64457a8` (`evm_rpc.rs:308:110`), `0x6445010` (`evm_store.rs:213:31`), `0x642dc48` (`evm_store.rs:452:61`) | Block-hash `Option<U256>` RPC handler: permit acquire -> handle lookup -> inlined `resolve_block_number` -> `0x2a0c2d0` `.await.map_err(Into::into)` (`40`-variant `StoreErr96` -> `RpcErr56`) |
| `0x2a29310` | `0x2a29754` | 1,092 | 1,016 (93.04%) | Yes (`0` non-reloc diffs) | `0x64457e0` (`evm_rpc.rs:317:34`) | Block-number `Option<U256>` RPC handler: permit acquire -> handle lookup -> `0x2a0c2d0` `.await.map_err(Into::into)` (`40`-variant `StoreErr96` -> `RpcErr56`) |
| `0x2a29d30` | `0x2a2a0d3` | 931 | 847 (90.98%) | Yes (`0` non-reloc diffs) | `0x6445850` (`evm_rpc.rs:357:44`) | `eth_getTransactionByBlockNumberAndIndex`: permit acquire -> handle lookup -> `0x2a0c920` `.await` (`560 B` `Result<RpcOk560, RpcErr544>`) |
| **Total** | | **7,536** | **6,972 (92.52%)** | **6/6 (`0` diffs, `0` relaxations)** | **10/10 verified `.data.rel.ro` `Location` records** | |

## Key Binary Findings

1. **Inlined `resolve_block_number` (`evm_store.rs:452:61`) explains 4+2+16+8+2 hash-copy splitting**: All three hash-keyed RPC handlers (`0x2a23350`, `0x2a28300`, `0x2a28c80`) wrap the 32-byte block hash into a temporary `Some(BlockId::Hash(RpcBlockHash { require_canonical: None, block_hash }))` (dropped before `.await`) and invoke `resolve_block_number`, causing LLVM SROA to split the 32-byte copy at offset `+6` across the 8-byte-aligned `BlockId` boundary.
2. **Exact response niche & error-conversion layouts**:
   - `0x2a28300` / `0x2a288e0` return `Result<Option<Vec<_>>, RpcErr56>` (`56 B`): `Vec`'s `cap <= isize::MAX` niche encodes `None` as `0x8000_0000_0000_0000` inside the `24 B` `Ok` payload, leaving a `24 B` `Err`-only tail.
   - `0x2a28c80` / `0x2a29310` await an inner `Result<Option<[u64; 4]>, StoreErr96>` (`40` error variants `0x00..=0x27`, `Ok = 0x28`, `Poll::Pending = 0x29`) and convert errors via `.map_err(Into::into)` into `Result<Option<[u64; 4]>, RpcErr56>`.
3. **Non-claims**: Relocation targets, inner `evm_store` poll bodies (`0x2a0b330`, `0x2a0b970`, `0x2a0c2d0`, `0x2a0c920`), and remaining `evm-rpc` FDEs are out of scope for this batch and remain tracked for subsequent `#3922` batches.

## Verification

```bash
(cd research/work-items/RE-011-i3922-async-rpc-polls && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3922-async-rpc-polls/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_evm_rpc_i3922_async_rpc_polls_115.py
```
