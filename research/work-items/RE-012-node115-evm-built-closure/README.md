# RE-012 Node #115 HyperEVM (`evm`) Built-Gate Scope Closure

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Host / Toolchain:** `Linux 7.0.0-44-generic x86_64` / `rustc 1.95.0 (59807616e 2026-04-14)`
- **Component:** `evm` (Issue #3918 — `l1/evm/{evm_db,evm_state,hash,hyper_evm}.rs`)

## Summary of Offline Verification

All **15/15** Rust crates listed under `evm.implementation_paths` in `research/components.json`
(plus nested `src/node115-transient-rollback-branches/physical`) and `src/hl-node` build and
pass `CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked` with **0** `crates.io`
registry entries across every `Cargo.lock`:

- **15/15 `evm` crates + nested `physical`:** **211 passed, 0 failed** (`src/evm` alone: **108 passed**, `7,017 LOC`, `#![forbid(unsafe_code)]`, 0 `todo!`/`unimplemented!`, 0 `include_bytes!`/`include_str!`)
- **`src/hl-node`:** **302 passed, 0 failed** (including new `tests/evm_executor.rs` exercising `NodeEngine::build_small_evm_block_and_apply_l1_effects` and `NodeEngine::build_big_evm_block_and_apply_l1_effects`)

Verbatim Linux x86-64 output is recorded in `offline-linux-check.log` and structured in `summary.json`.

## Scope Closure (`@verifier` `#326` / Dec 11 `review.json` Checklist)

1. **EVM Transaction/Block Executor & `revm`-Shaped DB Adapter (`src/evm/src/` + `src/hl-node`):**
   - `u256.rs` & `sha256.rs`: dependency-free 256-bit EVM arithmetic and FIPS 180-4 SHA-256.
   - `db_adapter.rs`: `EvmDatabase` (`basic`, `code_by_hash`, `storage`, `block_hash`) and
     atomic `EvmDatabaseCommit` (`commit`) traits mirroring `revm::Database` / `DatabaseCommit`,
     implemented on `EvmStateAdapter` (`Ea` `0x1a`, `Ec` `0x1b`, `Es` `0x1c` + 256-block
     `BLOCKHASH` ring).
   - `journal.rs`: transaction-scoped reversible `Journal` (checkpoints/reverts, EIP-2929
     warm sets, EIP-2200/3529 `SSTORE` original/present tracking, EIP-1153 `TLOAD`/`TSTORE`,
     EIP-6780 `CREATE`/`SELFDESTRUCT`, logs, refunds).
   - `interpreter.rs`: full Cancun/Prague/Osaka EVM bytecode interpreter (`Machine`: arithmetic,
     bitwise, shifts, keccak, env, block, memory, storage, transient, `LOG0..LOG4`, `MCOPY`,
     `PUSH0`, `CALL`/`CALLCODE`/`DELEGATECALL`/`STATICCALL`, `CREATE`/`CREATE2`, `SELFDESTRUCT`,
     63/64 gas forwarding, EIP-3860/170/3541 deployment rules).
   - `system_contracts.rs`: independently authored clean-room EVM bytecode (zero extracted
     binary bytes, zero production `include_bytes!`/`include_str!`) for `CoreWriter`
     (`0x33..33`), `HypeSystem` (`0x22..22`), and `WHype` (`0x55..55`), executed end-to-end.
   - `executor.rs`: `BlockExecutor`, `HyperEvmPrecompiles` (21 HyperEVM read precompiles
     `0x0800..=0x0814` + `0x02` SHA-256 + `0x04` Identity), `build_evm_block_and_apply_l1_effects`,
     `build_small_evm_block_and_apply_l1_effects` (`3,000,000` gas, `(0.03, 0.07)`), and
     `build_big_evm_block_and_apply_l1_effects` (`30,000,000` gas, `(0.05, 0.05)`), wired into
     `NodeEngine` (`src/hl-node/src/engine.rs`) with `src/hl-node/tests/evm_executor.rs`.
2. **Ownership Clarification of the 3 BOLE/Reserve Crates (`src/evm/README.md` + crate READMEs):**
   - `src/node115-bole-user-reply`: owned by `evm` — HyperEVM read precompile `0x0811` (`0x38e5d00`, 128 B ABI reply + `1000 + 33 * (in + out)` gas).
   - `src/node115-bole-reserve-reply`: owned by `evm` — HyperEVM read precompile `0x0812` (`0x38e64b0`, 256 B ABI reply + utilization/slope projections called from `0x38e64b0`).
   - `src/node115-child-reserve-fold`: **not BOLE lending** — pure EVM interpreter child-call gas/refund reserve-word fold (`0x2962aa0` / `0x2965342..0x2965733`), linked in `src/evm` as `fold_child_reserve`.

## Explicit Non-Claims

- Cryptographic curve/hash precompiles (`0x01`, `0x03`, `0x05..=0x11`) are not implemented
  inline and abort cleanly with `Fatal::UnimplementedPrecompile` (rolling back the block)
  rather than returning fabricated values.
- This packet closes the honest **`built`** gate only (`mapped`, `behavior`, and `identity`
  remain separate work items).

## Reproduction

```bash
python3 research/work-items/RE-012-node115-evm-built-closure/verify.py
python3 -m unittest tests/test_evm_built_closure_115.py -v
```
