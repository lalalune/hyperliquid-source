# RE-011-i3918: Node #115 HyperEVM `revm` Hardfork, `EvmDb` State Adapter, and Precompile Dispatch Boundaries

- **Component ID:** `evm` (Issue `#3918`)
- **Target release & SHA-256:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status:**
  - **Observations:** Exact FDE extents (`5` FDEs, `14,560 B`) in `work/index/node-115-fde.tsv`, 11 `.text`/`.rodata` anchors in `artifacts/node/115/hl-node`: dual-block gas limits (`3,000,000` / `30,000,000`), `revm::SpecId` hardfork table `"ParisCancunPragueOsakaAmsterdam"` (`0x45a5af`), Cancun threshold (`0x0e` at `0x433df33`), Osaka EIP-7825 per-tx gas cap `Some(0x1000000)` (`16,777,216` at `0x433e0e1..0x433e0ed`), `0.1 gwei` base-fee floor (`0x5f5e100` at `0x433e5d0`), `EvmDb` `/lt_hashes.json` (`0x44f3cb`) + keyspace selectors `0x1a`/`0x1b`/`0x1c` (`0x38c2842`/`0x38c2874`/`0x38c28a6`), and `CoreWriter` jump table `0x79e340` slot 14 rejection (`0x38c0323`).
  - **Inferences:** Clean-room Rust `HyperEvmSpecId`, `HyperEvmBlockEnv`, `EvmStateAdapter`, and `dispatch_read_precompile` APIs in `src/evm/src/fork_state.rs`.
  - **Unresolved:** Full `revm` opcode interpreter loop, RocksDB persistence backend binding for `EvmDb`, and whole-component compiled-byte identity (`identity` remains `false`).
- **Scope included:** Static verification of 5 `#115` HyperEVM boundary FDEs + 11 binary anchors, clean-room Rust reconstruction in `src/evm/src/fork_state.rs`, and adversarial/boundary tests in `src/evm/tests/fork_state_adapter.rs`.
- **Scope excluded:** Live network execution, captured binary execution, and `research/progress.json` gate changes.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3918-evm-state-and-fork-boundaries-115/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_evm_i3918_state_and_fork_boundaries_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/evm/Cargo.toml
```

## Evidence

All coordinates are virtual addresses (VA) mapped through `PT_LOAD` segments in `artifacts/node/115/hl-node`, verified against `work/index/node-115-fde.tsv` by `verify.py` (`records.json`) with 4 negative/corruption controls (`NC1`–`NC4`).

## Implementation and comparison

- Independent clean-room Rust (`#![forbid(unsafe_code)]`, MIT): `src/evm/src/fork_state.rs`, re-exported from `src/evm/src/lib.rs`, tested offline and locked with `rustc 1.95.0`.
- Boundary and adversarial tests (`src/evm/tests/fork_state_adapter.rs`): Osaka `16,777,216` tx gas cap vs `30,000,000` big-block limit, `0.1 gwei` base-fee floor boundary (`0x5f5e100` vs `0x5f5e101`), `Ea`/`Ec`/`Es` key suffix validation and reversed-limb storage key encoding, checkpoint/rollback of persistent + transient storage + warm slots, and read precompile gas/ABI/output-length enforcement.

## Results and limitations

- Verified FDEs: `5 / 5` (`14,560 B`).
- Verified binary anchors: `11 / 11`.
- Negative controls: `4 / 4` rejected as expected (`NC1`–`NC4`).
- Gate request: **none**.
