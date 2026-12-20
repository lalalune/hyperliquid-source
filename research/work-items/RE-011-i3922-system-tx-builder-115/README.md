# RE-011 · #3922 · HyperEVM System Transaction Builder (`0x232dff0`)

- Component ID: `evm-rpc`
- Target release and full SHA-256: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`,
  `105,896,032` B),
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none. Clean-room reconstruction directly from pinned `#115` ELF
  bytes; no captured binary is ever executed and no unlicensed third-party code is copied.
- Claim status: observation for all FDE extents, instruction/`.rodata`/relocation/jump-table/Location
  pins, call edges, offline-interpreted vectors, and mutation controls; inference for Rust field
  names matching the observed memory layouts.
- Scope included and excluded:
  - Included: system transaction builder `0x232dff0..0x232e7c5` (`2,005 B`,
    `evm_rpc/src/evm_store.rs:627:32`), caller call-edge `0x2a0bdc8` in `block_system_txs`
    (`0x2a0b970..0x2a0bf44`), profiled `RwLock` wrapper `0x29ba3d0..0x29bad38`, `SpotMeta.token_infos`
    sender resolver `0x2a35640..0x2a35dde`, zero-signature envelope construction and RLP+Keccak-256
    hashing `0x176d6c0..0x176ec94` / `0x22da790..0x22da87b` / `0x14326a0` / `0x29886c0` /
    `0x2988bb0` / `0x2987e90` / `0x29890a0` / `0x633a380`, RPC transaction projection
    `0x16ef450..0x16ef624`, `RawVec::grow_one` `0x16e0b70..0x16e0bd4`, `IntoIter` drop
    `0x2828870..0x2828933`, and JSON-RPC array serialization `0x255bc60..0x255bd35` ->
    `0x22e0590..0x22e084c` -> `0x299df00..0x299e067` -> `0x22d9da0..0x22da78f` across all five
    EIP-2718 transaction types (Legacy `0x0`, EIP-2930 `0x1`, EIP-1559 `0x2`, EIP-4844 `0x3`,
    EIP-7702 `0x4`).
  - Excluded: unwind/panic cleanup paths, contended `RwLock` slow-path sleeping inside `0x29ba3d0`,
    `Header::hash_slow` (`0x43ccd70`, hooked as a deterministic lazy initializer), receipt drop body
    (`0x2310540`, hooked to count drops), and `SealedBlock` tail drop (`0x23046c0`). This packet
    proves behavioural and byte-for-byte JSON-RPC parity; it claims no compiled byte-window match
    and does not alter repository gate or progress files.

## Reproduce

Verified offline with Python 3.14.6 and `rustc` / `cargo` 1.95.0 (`--offline --locked`). No
captured binary is executed; `tools/x86_115.py` decodes and interprets the pinned ELF bytes.

```sh
d=research/work-items/RE-011-i3922-system-tx-builder-115
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
python3 -Bu "$d/verify.py" --check | diff -u "$d/offline.log" -
cargo test --manifest-path src/evm-rpc/Cargo.toml --offline --locked --test system_tx_builder_115
cargo test --manifest-path src/evm-rpc/Cargo.toml --offline --locked --release --test system_tx_builder_115
```

Both `verify.py` and `emulate.py` refuse to run with `-O` (`if not __debug__: raise SystemExit(...)`)
so assertions cannot be silently stripped.

## Observed `#115` Semantics

### 1. Exact `.eh_frame` FDE extents (19 functions)

| Address range | Size | Role |
|---|---:|---|
| `0x232dff0..0x232e7c5` | 2,005 B | System transaction builder (`evm_rpc/src/evm_store.rs:627:32`) |
| `0x2a0b970..0x2a0bf44` | 1,492 B | `block_system_txs` caller (`call 0x232dff0` at `0x2a0bdc8`) |
| `0x29ba3d0..0x29bad38` | 2,408 B | Profiled `RwLock` wrapper (`"system_txs_by_block"` at `0x5eb259`) |
| `0x2a35640..0x2a35dde` | 1,950 B | `SpotMeta.token_infos` linear scanner & sender derivation |
| `0x176d6c0..0x176ec94` | 5,588 B | `(TransactionWire, ZeroSignature) -> EthereumTxEnvelope` |
| `0x22da790..0x22da87b` | 235 B | `TxEnvelope::tx_hash` `OnceLock` reader |
| `0x14326a0..0x14328b3` | 531 B | Legacy signed transaction RLP + Keccak-256 hash |
| `0x29886c0..0x2988ba5` | 1,253 B | EIP-2930 signed transaction RLP + Keccak-256 hash |
| `0x2988bb0..0x2989095` | 1,253 B | EIP-1559 signed transaction RLP + Keccak-256 hash |
| `0x2987e90..0x29883fa` | 1,386 B | EIP-4844 signed transaction RLP + Keccak-256 hash |
| `0x29890a0..0x298960d` | 1,389 B | EIP-7702 signed transaction RLP + Keccak-256 hash |
| `0x16ef450..0x16ef624` | 468 B | `alloy_rpc_types_eth::Transaction::from_transaction` |
| `0x16e0b70..0x16e0bd4` | 100 B | `RawVec::grow_one` (560-byte `0x230` output stride) |
| `0x43ccd70..0x43ccdb7` | 71 B | Lazy `Header` `OnceCell<B256>` hash initializer |
| `0x2828870..0x2828933` | 195 B | `vec::IntoIter<SystemTxWire>` drop |
| `0x255bc60..0x255bd35` | 213 B | `Vec<Transaction>` JSON array writer |
| `0x22e0590..0x22e084c` | 700 B | `Transaction` serde adapter (`gasPrice` suppression rule) |
| `0x299df00..0x299e067` | 359 B | `Transaction` outer JSON object writer |
| `0x22d9da0..0x22da78f` | 2,543 B | `TxEnvelope` inner JSON object writer (all 5 tx types) |

### 2. Control flow, sender precedence, and serialization rules

1. **Unconditional lazy block hash (`0x232e00d..0x232e09f`)**: checks `QWORD [block+0x300] == 2`;
   otherwise calls `0x43ccd70` before testing whether the input `Vec<SystemTxWire>` is empty. Copies
   the 32-byte `block_hash` (`+0x309..+0x329`) and `block_number` (`+0x220`).
2. **Early-stop sentinel (`0x232e113..0x232e12c`)**: compares the first 16 bytes of each 288-byte
   (`0x120`) `SystemTxWire` row against `.rodata` `0x4507f0` = `(5u64, 0u64)` via `pcmpeqb`. An
   exact 16-byte match breaks immediately, returning only the preceding prefix and dropping any
   remaining rows via `0x2828870`.
3. **Zero signature synthesis & hashing (`0x232e1c8..0x232e1f1`, `0x232e3e3`)**: zeroes 65 trailing
   bytes `(r=0, s=0, odd_y_parity=false)` and calls `0x176d6c0` (through RELATIVE slot `0x64e22b8`).
   Legacy computes `v = chain_id * 2 + 35` in 128-bit arithmetic when `chain_id: Some` (e.g.,
   `u64::MAX -> 0x20000000000000021`), or `v = 27` (`0x1b`) when `chain_id: None`. Typed
   envelopes (`0x01..=0x04`) encode `y_parity = 0, r = 0, s = 0`.
4. **Strict sender (`from`) precedence (`0x232e1f7..0x232e3e0` + `0x29ba3d0` -> `0x2a35640`)**:
   - **Explicit `from`**: if `row[+0x108] & 1 != 0` (`0x232e2bc: test bpl, 1` — even bytes such as
     `2` are absent; odd bytes such as `3` are present), copies `row[+0x109..+0x11d]`.
   - **Contract creation (`to == None`)**: returns `[0x00; 20]` (Legacy, EIP-2930, EIP-1559).
   - **Empty calldata (`input.is_empty()`)**: returns `[0x22; 20]` (`.rodata` `0x450f20` +
     `0x232e3ca` imm32 `0x22222222`) without acquiring the state lock or calling `0x29ba3d0`.
   - **Spot token contract lookup (`0x29ba3d0` -> `0x2a35640`, label `"system_txs_by_block"` at
     `0x5eb259`, Location `0x642dc60` `evm_rpc/src/evm_store.rs:627:32`)**: linearly scans
     `SpotMeta.token_infos` (stride `0x158`, `evm_contract` option at `+0x12c/+0x12d`). The first
     matching `idx` returns `[0x22; 20]` if `SpotMeta.native_token == Some(idx)` (`[spot+0x80] == 1`
     and `[spot+0x88] == idx`), else `[0x20, 0x00*11, idx.to_be_bytes()]` (`bswap r12` at
     `0x2a35ab2`, `mov bl, 0x20` at `0x2a35ac6`). Unmatched contracts return `[0x00; 20]`.
5. **`TransactionInfo` & JSON projection (`0x232e456..0x232e5e3`, `0x16ef450`, `0x255bc60`)**:
   - Sets `base_fee = None` (`0x232e456`) and `block_timestamp = None` (`0x232e462`), so
     `effective_gas_price` is always `fee_cap()` (`gas_price` on Legacy/EIP-2930; `max_fee_per_gas`
     on EIP-1559/EIP-4844/EIP-7702) and `blockTimestamp` is never emitted.
   - `0x22e0590` suppresses trailing outer `gasPrice` for Legacy and EIP-2930 and emits trailing
     `"gasPrice"` after `"from"` for EIP-1559, EIP-4844, and EIP-7702. Legacy omits `chainId` when
     `None` and omits `yParity`; typed envelopes always emit `"yParity":"0x0","v":"0x0"`.

## Evidence Summary

- `offline.log`: deterministic output of `python3 -Bu verify.py --check`:
  - 51 static ELF checks (19 exact FDEs, 18 byte/`.rodata` pins, 5 RELATIVE/JT/Location pins, 9
    direct/indirect call edges).
  - 6 of 6 head (`[0]`) + tail (`[-1]`) 32-byte hash-pin mutation controls rejected (covering the
    target binary SHA-256 and two projected tx hashes).
  - 25 offline-interpreted vectors in `vectors.jsonl` equal byte-for-byte (312 unique instructions
    executed in `0x232dff0`, 177 in `0x2a35640`, 53 in `0x255bc60`, 122 in `0x22e0590`, 68 in
    `0x299df00`, 280 in `0x22d9da0`).
  - 11 of 11 target binary `.text`/`.rodata` mutations change between 1 and 23 of 25 rows.
- Pure-Rust implementation in `src/evm-rpc/src/system_tx.rs`, wired into
  `src/evm-rpc/src/handlers.rs` (`eth_getSystemTxsByBlockNumber` / `eth_getSystemTxsByBlockHash`)
  and `block_query::SystemTransactions` (`SystemTxBuilderClient`), verified byte-for-byte across all
  25 vectors in `src/evm-rpc/tests/system_tx_builder_115.rs` (both debug and `--release`).
