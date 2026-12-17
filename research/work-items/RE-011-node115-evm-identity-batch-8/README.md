# RE-011: Node #115 EVM identity batch 8 (6 FDEs, 1,342 bytes)

## Target

- Binary: `artifacts/node/115/hl-node`
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Scope: 6 previously unmatched `evm_owned` `.eh_frame` FDEs from
  `RE-011-node115-evm-mapped-inventory/inventory.tsv`:
  1. `0x42131e0..0x4213225` (69 B): `ActionFeeParent::next_base_fee` (EIP-1559
     next base fee clamped to `100_000_000` wei).
  2. `0x43c8ec0..0x43c8f71` (177 B): `EvmDb::code_by_hash_ref` (contract table
     lookup `0x3d48830`, `DbErr` drop, `OnceLock<Arc<BytecodeInner>>`
     `EMPTY_BYTECODE` fallback at `0x64e6c78 -> 0x64fdfc0`).
  3. `0x433c5d0..0x433c6f3` (291 B): `AccountInfo::load_code` twin A
     (`KECCAK_EMPTY` rodata comparison `0x4537f0`/`0x452020`, `0x3d48830`
     contract load, `EMPTY_BYTECODE` fallback, `Arc::drop_slow` at
     `0x64e4fa8 -> 0x5bde820`).
  4. `0x433c700..0x433c823` (291 B): `AccountInfo::load_code` twin B (identical
     revm instantiation outside RIP-relative displacements).
  5. `0x43c8f80..0x43c90c5` (325 B): `EvmDb::basic_ref` (`AccountsTable::get`
     at `0x3d48970`, `DbErr` drop, `Result<Option<AccountInfo>, Infallible>`).
  6. `0x5be3340..0x5be33fd` (189 B): `CacheState::storage` (`foldhash`
     `FoldHasher::finish` + account/slot map lookups `0x5be2460`/`0x5be2d40`/`0x5be1140`).

## Build and verification

- Compiler: `rustc +1.95.0`, `opt-level = 3`, `overflow-checks = true`,
  `lto = "thin"`, `RUSTFLAGS="-C save-temps -A warnings"`, empty `CARGO_HOME`,
  `--offline --locked`.
- Dependencies: pure `std` (`0` external crates, `0` `crates.io` registry
  entries in `harness/Cargo.lock`).
- Total matched: **6/6 FDEs**, **1,342 bytes**, **1,221 raw-equal bytes**,
  **31 relocations**, **0 non-relocation byte differences**, **7/7 negative
  controls rejected**.

```bash
python3 research/work-items/RE-011-node115-evm-identity-batch-8/verify.py --rebuild
python3 -m unittest tests.test_evm_identity_batch_8_115
```
