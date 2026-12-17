# RE-011 Node #115 HyperEVM (`evm`) Live Differential Behavior Emulation

- **Component ID:** `evm` (`l1/src/evm/{evm_db,evm_state,hash,hyper_evm}.rs`; Issue #3918)
- **Target ELF:** `artifacts/node/115/hl-node` (Linux x86-64, never executed natively)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

## Live `tools/x86_115.py` Differential Coverage

`emulate.py --self-test` interprets **9 core node #115 `evm` FDEs** (+ **2 native `#115` callees**:
`0x38f9750` `SolError` drop & `0x63efec0` `__udivti3`) directly from the authenticated ELF and
produces **208 deterministic vectors** (`vectors.tsv`), all replayed offline in
`src/evm/tests/behavior_emulation_115.rs`:

| Family | `#115` FDE(s) | Vectors | Rust Target Verified |
|---|---|---:|---|
| `scaled_precompile` | `0x46a0eb0` (`241 B`) | 35 | `evm::scaled_precompile_divisor` (all 7 scaled precompiles `0x01`/`0x05..=0x0a`, non-scaled, all 19 dirty upper-byte positions) |
| `l1_block_number` | `0x38e3b40` (`429 B`) | 28 | `evm::execute_l1_block_number_precompile` (`len 0..=2000` vs `>2000`, preflight & total `1000+33*(in+32)` OOG edges, 32 B BE output) |
| `read_dispatch` | `0x38be030` (`1,124 B`) -> real `0x38e3b40` | 33 | `evm::precompiles::dispatch_read_precompile` (all 21/21 suffixes `0x0800..=0x0814`, live `BTreeSet` disabled-set OOG short-circuit, unknown misses) |
| `decode_received` | `0x3897560` (`510 B`) -> real `0x38f9750` | 24 | `evm::deposit_logs::decode_received` (valid/dirty padding/trailing bytes, topic count `0x0b` > sig `0x07` > short data `0x01` precedence) |
| `decode_transfer` | `0x3897340` (`536 B`) -> real `0x38f9750` | 24 | `evm::deposit_logs::decode_transfer` (valid/dirty padding/trailing bytes, exact `0x0b`/`0x07`/`0x01` precedence) |
| `mode13_gas` | `0x5be2560` + `0x5be0720` + `0x2b93030` (`2,443 B`) | 48 | `evm::compute_mode13_gas` & `evm::admit_mode13_gas` (real `#115` `GasParams(13)` + `0x5be0720` + `0x2b93030` across calldata, CREATE words, access lists, EIP-7702 auth, EIP-7623 floor) |
| `bole_utilization` | `0x36a08b0` (`315 B`) -> real `__udivti3` `0x63efec0` | 16 | Exact `#115` 1e14-scaled ceiling-borrow/floor-supply bps utilization (`0..=10000`, overflow `err:3`) |

Complemented in `tests/test_evm_behavior_emulation_115.py` by:
- Existing live `tools/x86_115.py` emulators for **`SSTORE`/journaled DB/SLOAD**
  (`RE-011-node115-sstore-journaled-db/emulate.py --check`, `src/node115-sstore-journaled`) and
  **transient storage rollback** (`RE-011-node115-undo-transient-arm/emulate.py --check`,
  `src/node115-transient-rollback-branches`);
- Clean empty-`CARGO_HOME` offline Rust tests across `src/evm` (`behavior_emulation_115` 208/208
  differential replay + `executor` 23/23 dual-block/interpreter/DB-adapter/system-contract tests)
  and `src/hl-node --test evm_executor` (zero `crates.io` registry dependencies).

## Negative Controls

- **8/8 live `#115` single-byte `.text` code-mutation controls** (`NC1`–`NC8` across `0x46a0eb8`,
  `0x38e3b52`, `0x38be047`, `0x3897571`, `0x3897351`, `0x5be257a`, `0x2b93119`, `0x36a09b9`)
  verified to diverge from unpatched live emulation.
- Tampered `vectors.tsv` rejected by `emulate.py --verify`.

## Reproduction

```bash
python3 research/work-items/RE-011-node115-evm-behavior-emulation/emulate.py --self-test
python3 -m unittest tests/test_evm_behavior_emulation_115.py -v
```
