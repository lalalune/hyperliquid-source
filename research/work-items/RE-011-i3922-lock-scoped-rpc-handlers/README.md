# RE-011 | Node #115 `evm_rpc/src/evm_rpc.rs` Lock-Scoped RPC Handlers (Issue #3922)

- **Target binary**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component**: `evm-rpc` (first-party `evm_rpc/src/evm_rpc.rs` logic only; `identity` gate remains `false`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2024 -C opt-level=3 -C overflow-checks=yes -C lto=thin`)
- **Safety / License**: Clean-room MIT Rust (`#![forbid(unsafe_code)]`), zero byte transplantation, static offline analysis only. No captured binary code is executed.

## Scope and Measured Results

This packet reconstructs and byte-verifies **9 unmatched first-party `evm_rpc/src/evm_rpc.rs` lock-scoped RPC handler FDEs** (**21,432 bytes total**), all sharing the inlined `LockId::worker_scope(..., false, || rayon_core::current_thread_index().is_some())` guard at `evm_rpc/src/evm_rpc.rs` line `454` (`0x1c6`, `.rodata` path literal at `0x4349eb`, length 22):

| Window ID | Start..End | Size (B) | Raw-Equal (B) | Relocs (TLS Relaxed) | RPC Method (`.rodata` VA) | Callback FDE |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `node115-i3922-evm-rpc-lock-2a06710` | `0x2a06710..0x2a07039` | 2,345 | 2,007 | 80 (8) | `eth_latestBlockNumber` (`0x6025ec`) | `0x2a3eb60` |
| `node115-i3922-evm-rpc-lock-2a1f3b0` | `0x2a1f3b0..0x2a1fd1d` | 2,413 | 2,075 | 80 (8) | `eth_getStorageAt` (`0x450c50`) | `0x2a39b80` |
| `node115-i3922-evm-rpc-lock-2a21c70` | `0x2a21c70..0x2a225bd` | 2,381 | 2,048 | 80 (8) | `eth_blockNumber` (`0x6023d3`) | `0x2a3eb60` |
| `node115-i3922-evm-rpc-lock-2a24be0` | `0x2a24be0..0x2a254f7` | 2,327 | 1,990 | 80 (8) | `eth_usingBigBlocks` (`0x6025bd`) | `0x2a38440` |
| `node115-i3922-evm-rpc-lock-2a25500` | `0x2a25500..0x2a25e4a` | 2,378 | 2,040 | 80 (8) | `eth_transactionCount` (`0x602cca`) | `0x2a47710` |
| `node115-i3922-evm-rpc-lock-2a25e50` | `0x2a25e50..0x2a2679d` | 2,381 | 2,047 | 80 (8) | `eth_bigBlockGasPrice` (`0x602571`) | `0x2a4bed0` |
| `node115-i3922-evm-rpc-lock-2a2b890` | `0x2a2b890..0x2a2c1fd` | 2,413 | 2,075 | 80 (8) | `eth_balance` (`0x602cde`) | `0x2a3e430` |
| `node115-i3922-evm-rpc-lock-2a2c200` | `0x2a2c200..0x2a2cb6d` | 2,413 | 2,075 | 80 (8) | `eth_getCode` (`0x6024a4`) | `0x2a4c480` |
| `node115-i3922-evm-rpc-lock-2a2f0d0` | `0x2a2f0d0..0x2a2fa1d` | 2,381 | 2,047 | 80 (8) | `eth_gasPrice` (`0x60240a`) | `0x2a53630` |
| **Total** | **9 exact `.text` FDEs** | **21,432** | **18,404 (85.87%)** | **720 (72)** | **9 unique RPC methods** | **8 callback FDEs** |

- **Non-relocation differences**: `0 / 21,432` bytes outside the 720 ELF relocation fields and 72 checked x86-64 `R_X86_64_GOTTPOFF` initial-exec to local-exec (`gottpoff-ie-le`) TLS relaxations (`7x HELD @ -0x1180` + `1x WORKER_THREAD_STATE @ -0x488` per handler).
- **Anchors verified per FDE**: exact `.rodata` RPC method literal, two `.rodata` references to `"evm_rpc/src/evm_rpc.rs"` (`0x4349eb`, len 22) paired with line `454`, matching fast-path and tracked-path callback call targets, and all four `base/src/lock_id.rs` `.data.rel.ro` `core::panic::Location` borrow sites (`0x6443da0`, `0x6443db8`, `0x6443dd0`, `0x6443de8`).
- **Negative / corruption controls**: 9/9 opcode bit flips rejected, 9/9 FDE truncations rejected, 9/9 corrupted `gottpoff-ie-le` relaxations rejected, 9/9 redirected method literals rejected, and 9/9 broken fast/tracked payload call pairs rejected.

## Established Semantics & Key Findings

1. All 9 handlers share an `#[inline(always)]` lock helper at `evm_rpc/src/evm_rpc.rs:454` calling `LockId::worker_scope(..., false, || rayon_core::current_thread_index().is_some())`, forbidding lock acquisition from Rayon worker threads and emitting `"unexpected rayon thread index"` diagnostics keyed by `("evm_rpc/src/evm_rpc.rs", 454)`.
2. Each handler constructs a 24-byte `ReadSite::Named(method_name)` (`#[repr(u64)]` discriminant `0` at `+0x00`, `&'static str` at `+0x08..+0x18`) on the stack before entering the lock scope and captures `(&holder.inner, [args...], &read_site)` into a non-inlined closure passed to `worker_scope`.
3. `LockLocation` is non-generic (`struct LockLocation { id: LockIdentity, call_location: CodeLocation }`) so `#[derive(Clone, Copy)]` qualifies for `TrivialClone` in `alloc::vec::Vec::clone`, lowering both held-stack snapshot clones to `_rjem_malloc` + `memcpy`.
4. The inner callback bodies (`0x2a3eb60`, `0x2a39b80`, `0x2a38440`, `0x2a47710`, `0x2a4bed0`, `0x2a3e430`, `0x2a4c480`, `0x2a53630`), remaining unmatched `evm-rpc` FDEs, and full relocation placement remain open; `evm-rpc` `identity` gate remains `false`.

## Offline Replay

```sh
# 1. Verify committed packet, anchors, and all 45 negative controls
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3922-lock-scoped-rpc-handlers/verify.py --self-test

# 2. Full offline double-build determinism replay using pinned RE-001 dependency lockfiles
for pair in rate:occurrences rayon:pool; do
  CARGO_TARGET_DIR="$PWD/work/i3922/replay_${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
    --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
done
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3922-lock-scoped-rpc-handlers/verify.py \
  --double-build --self-test \
  --rate-deps work/i3922/replay_rate/release/deps \
  --rayon-deps work/i3922/replay_rayon/release/deps

# 3. Manifest & unit test suite
(cd research/work-items/RE-011-i3922-lock-scoped-rpc-handlers && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_evm_rpc_i3922_lock_scoped_rpc_handlers_115.py
```
