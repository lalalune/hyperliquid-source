# `evm` (Node #115)

Independently authored Rust reconstruction of the `evm` component
(`l1/src/evm/{evm_db,evm_state,hash,hyper_evm}.rs` and HyperEVM `revm` /
`revm-precompile` routing) targeted strictly at Linux x86-64 node #115
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope Implemented

- **EVM State & `revm`-Shaped Database Adapter (`fork_state.rs`, `db_adapter.rs`, `journal.rs`, `lt_hash.rs`)**:
  - Three-keyspace (`0x1a` `"Ea"` accounts, `0x1b` `"Ec"` contracts, `0x1c` `"Es"` storage)
    state store (`EvmStateAdapter`) plus the `BLOCKHASH` hashes of the last 257 blocks (`0x38c2690`).
  - Dependency-free `EvmDatabase` (`basic`, `code_by_hash`, `storage`, `block_hash`) and
    atomic `EvmDatabaseCommit` (`commit`) traits mirroring `revm::Database` /
    `revm::DatabaseCommit`, implemented on `EvmStateAdapter`.
  - Transaction-scoped reversible `Journal` supporting nested subcall checkpoints/reverts,
    EIP-2929 warm/cold sets, EIP-2200/3529 `SSTORE` original/present tracking, EIP-1153
    transient storage (`TLOAD`/`TSTORE`), and EIP-6780 `CREATE`/`SELFDESTRUCT`.
  - Checkpoint `LtHash` (`0x810` bytes, 1024 wrapping big-endian `u16` lanes + saturating
    `n_elements`/`n_bytes`) and `lt_hashes.json` serialization (`0x38c2580`, `0x38c2690`, `0x3915d30`).
    `EvmStateAdapter` keeps the three hashes up to date with every change; they equal those of #115's own commit
    `0x38c3240` (`state_hashes_match_115`).
- **EVM Bytecode Interpreter & Dual-Block Executor (`u256.rs`, `field256.rs`, `ecrecover.rs`, `bn254.rs`, `bn254_pairing.rs`, `bls12_381/`, `p256.rs`, `sha256.rs`, `ripemd160.rs`, `modexp.rs`, `blake2f.rs`, `interpreter.rs`, `executor.rs`, `system_contracts.rs`)**:
  - Independently authored Cancun/Prague/Osaka EVM bytecode interpreter (`Machine`) with
    63/64 gas forwarding, memory expansion, `CALL`/`CALLCODE`/`DELEGATECALL`/`STATICCALL`,
    `CREATE`/`CREATE2`, `LOG0..LOG4`, `TLOAD`/`TSTORE`, `MCOPY`, `PUSH0`, `SSTORE` gas/refunds,
    and EIP-3860/170/3541 deployment checks.
  - Dual-block transaction/block executor (`BlockExecutor`, `build_evm_block_and_apply_l1_effects`,
    `build_small_evm_block_and_apply_l1_effects`, `build_big_evm_block_and_apply_l1_effects`)
    enforcing node #115 small (`3,000,000` gas, `(0.03, 0.07)`) and big (`30,000,000` gas,
    `(0.05, 0.05)`) block limits, Osaka EIP-7825 `16,777,216` per-tx gas cap, `0.1 gwei`
    base-fee floor (`0x433dc40`), mode-13 EIP-7623 intrinsic/floor gas (`0x5be2560`, `0x2b93030`),
    and L1 effect extraction (`RawAction(address,bytes)` via `0x38bf120`, `Received(address,uint256)`
    via `0x3897560`).
  - Independently authored clean-room EVM runtime bytecodes (`system_contracts.rs`, zero
    extracted binary bytes / zero `include_bytes!`) for `CoreWriter` (`0x33..33`),
    `HypeSystem` (`0x22..22`), and `WHype` (`0x55..55`), executed end-to-end through
    `Machine` and `NodeEngine` (`src/hl-node/tests/evm_executor.rs`).
    Outcome, gas, output, logs and slots equal #115 in 708 calls (`tests/system_contract_gas_115.rs`);
    size, hash and bytes of the code differ.
  - `build_evm_block_from_pools`: a whole block from the pools of both lanes, equal to the builder `0x29a6b90`
    up to the block hash in 74 chains, and in 175 chains with system transactions, which it runs first
    (`system_transactions.rs`; `src/hl-node/tests/evm_whole_blocks.rs`).
- **Precompiles, Gas, Address Reads & Micro-Crates (`precompiles.rs`, `address_reads.rs`, `gas.rs`, `deposit_logs.rs`, `system.rs`, `archive.rs`)**:
  - All 21 HyperEVM read precompiles (`0x0800..=0x0814`) with exact node #115 gas formula
    (`input.len() <= 2000`, `1000 + 33 * (in + out)`), `0x0809` (`L1BlockNumber`, `0x38e3b40`),
    spot/lending/position snapshot readers, and all 18 Ethereum standard precompiles:
    `0x01` (`ecrecover`, `0x5c3b530` / `0x5bed5e0` / `0x5c1e640`), `0x02` (SHA-256), `0x03`
    (RIPEMD-160, `0x5c3b150`), `0x04` (Identity), `0x05` (MODEXP — EIP-2565 `0x5c09890`
    pre-Osaka, EIP-7823+EIP-7883 `0x5c0b080` on Osaka+ and when scaled), `0x06` (BN254
    `ecAdd`, `0x46e8790 -> 0x5c15e20 -> 0x5beb3d0`), `0x07` (BN254 `ecMul`,
    `0x46e7fe0 -> 0x5c16080 -> 0x5beb600`), `0x08` (BN254 `ecPairing`,
    `0x46e87a0 -> 0x5c162b0 -> 0x5bec910`), `0x09` (BLAKE2F, EIP-152
    `0x5c16650` / `0x5c38870`), Cancun+ `0x0a` (`KZG_POINT_EVALUATION`, EIP-4844
    `0x5c3ae10` / `0x5c3afb0` / `0x5bebb30`, `50_000` gas, `0x9423b0` `G2_TAU`, `0x943deb`
    output), Prague+ BLS12-381 `0x0b` (`BLS12_G1ADD`, `0x5c0fd10` / `0x5c1b5e0`, 375 gas),
    `0x0c` (`BLS12_G1MSM`, `0x5c10150` / `0x5c1b980`, table `0x942e9e`), `0x0d`
    (`BLS12_G2ADD`, `0x5c10710` / `0x5c1c200`, 600 gas), `0x0e` (`BLS12_G2MSM`, `0x5c10c20` /
    `0x5c1c5d0`, table `0x942f9e`), `0x0f` (`BLS12_PAIRING_CHECK`, `0x5c1afd0` / `0x5c1b070` /
    `0x5c1d370`, `37_700 + 32_600 * k` gas), `0x10` (`BLS12_MAP_FP_TO_G1`, `0x5c0f4a0` /
    `0x5c1cea0`, 5500 gas), `0x11` (`BLS12_MAP_FP2_TO_G2`, `0x5c0f810` / `0x5c1d0c0`, 23800
    gas, all BLS12-381 unscaled), and Osaka/Amsterdam `0x0100` (`P256VERIFY`, EIP-7951
    `0x5c1ede0` / `0x5c1eae0`, fixed `6900` gas, unscaled).
  - All 7/7 scaled standard Ethereum precompile divisors (`0x01 /5`, `0x05..=0x09 /10`,
    `0x0a /40`, `0x46a0eb0`) with saturating output scaling (`0x2a6b6e6`), activation
    predicate (`0x433dc40`), and live scaled dispatch across all 7 entries via
    `ScaledHyperEvmPrecompiles`.
  - Links six verified node #115 EVM micro-crates (`node115-evm-precompile-outcome-names`,
    `node115-evm-tx-type-names`, `node115-read-precompile-result`, `node115-child-reserve-fold`,
    `node115-sstore-warm`, `node115-transient-rollback-branches`) plus `node115-token-id`
    with **0** `crates.io` registry dependencies.

## Ownership of `node115-bole-reserve-reply`, `node115-bole-user-reply`, and `node115-child-reserve-fold`

All three crates listed under `evm.implementation_paths` in `research/components.json`
belong in `evm` by binary entrypoint and call-site provenance in node #115:

| Crate | Node #115 VA / Anchor | Why Owned by `evm` | Cross-Component Boundary |
|---|---|---|---|
| `src/node115-bole-user-reply` | `0x38e5d00` (read precompile `0x0000...0811`) | Implements the HyperEVM read precompile `0x0811` gas charge (`1000 + 33 * in`, `first + 33 * 128`, `<= 2000` input cap) and 4-word (128 B) ABI reply encoding in `l1/evm/hyper_evm.rs`. | Reads BOLE lending user state maintained by `exchange`/`clearinghouse` (`l1/bole`); lending mutations stay outside `evm`. |
| `src/node115-bole-reserve-reply` | `0x38e64b0` (read precompile `0x0000...0812`) | Implements the HyperEVM read precompile `0x0812` gas charge (`1000 + 33 * (in + out)`) and 8-word (256 B) ABI reply encoding in `l1/evm/hyper_evm.rs`, including the utilization/slope projections called from `0x38e64b0` (`0x36a08b0`/`0x36a09f0`/`0x36a0b30`). | Reads BOLE reserve records maintained by `exchange`/`clearinghouse` (`l1/bole`); lending pool state mutations stay outside `evm`. |
| `src/node115-child-reserve-fold` | `0x2962aa0` / `0x2965342..0x2965733` | **Not BOLE lending.** Reconstructs the `revm` interpreter child-call gas/refund reserve-word fold (`result +0x58/+0x60/+0x70` into parent frame `+0x190/+0x198`, with `SpecialStatus54` guard), linked directly in `src/evm` as `fold_child_reserve`. | Pure EVM interpreter frame settlement (`l1/evm` / `revm`). |

## Explicit Non-Claims & Remaining Unknowns

- All 18 Ethereum standard precompiles (`0x01..=0x11` and `0x0100`, plus all 7/7 scaled
  entries) and all 21 HyperEVM read precompiles (`0x0800..=0x0814`) are implemented inline.
- EIP-7702 authorization-list execution, and persisted RocksDB `Ea`/`Ec`/`Es` value wire encoding
  remain open.
- See `research/work-items/RE-012-node115-evm-built-closure/README.md` and
  `research/work-items/RE-011-node115-evm-closure/README.md` for full verification evidence.
