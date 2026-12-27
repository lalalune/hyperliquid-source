# RE-011-node115-fee-history-quicksort-57e62d0

Static binary witness and clean-room `rustc 1.95.0` reconstruction of node `#115` FDE `0x57e62d0..0x57e6749` (`1,145 B`, FDE `#110115` / `0xf958e0`, CIE `0xca6ed8`, `NO-LSDA`).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x57e62d0..0x57e6749` (`1,145 B`, file offset `0x57e52d0`, body `sha256: 45a7939fff246d8b662390b4dbb0d0933c2ef90c2e8fba13b76ab56dafc700b3`)
- **Call Graph:**
  - Entered by tail-jump `E9` at `0x57e6087` from `ipnsort` (`0x57e6000..0x57e619b`, FDE `#110113`), called from `evm_rpc` fee-history future `0x2a1fd20` (`evm_rpc/src/reth_rpc_helpers_copied.rs`).
  - Self-recursive direct call `E8` at `0x57e65d2` (`quicksort` -> `quicksort`).
- **Semantic Role:** `core::slice::sort::unstable::quicksort::quicksort` specialized for `evm_rpc` fee-history transaction reward rows (`TxGasAndReward { gas_used: u64, reward: u128 }`, 32-byte stride, 16-byte aligned, ascending unsigned `u128` key comparison via `slice::sort_unstable_by_key(|tx| tx.reward)`).
- **Resolution of Prior `RE-011-node115-part-evm-rpc-03-proof` Visibility Question:**
  - The prior `RE-011-node115-part-evm-rpc-03-proof` packet noted that its 4-CGU build emitted `1,150 B` (`+5 B`: an extra `mov rdx, [rsp+0x28]` reload at `+0x465` before the `heapsort` GOT tail-jump), leaving the tail unmatched and asking which compiler visibility conditions eliminate that reload.
  - In node `#115`, `ipnsort` (`0x57e6000`), `heapsort` (`0x57e61a0`), and `quicksort` (`0x57e62d0`) are contiguous in `.text` (same CGU), whereas `small_sort_general` (`0x53e4790`) and `median3_rec` (`0x4e64640`) live in distinct CGUs.
  - With standard `codegen-units = 2` (`opt-level = 3`, `overflow-checks = true`, `0` `-C llvm-args`) and a companion stable `u64` sort (`sort_u64_stable`) keeping `core::slice::sort::shared::smallsort` in its own CGU, `rustc 1.95.0` colocates `unstable::heapsort` with `unstable::quicksort` while keeping `small_sort_general` and `median3_rec` cross-CGU: LLVM dead-argument analysis eliminates the unused `rdx` reload before the `R_X86_64_GOTPCREL` tail-jump to `heapsort` while preserving `rdx`/`r8` reloads for `small_sort_general` and `median3_rec`, producing an exact `1,145 / 1,145 B` (`1,133 / 1,133` non-relocation = `100.00%`) match.
- **Cleanliness:** `0` external crates (`Cargo.lock` has `0` registry sources), `0` vendored crates, `0` non-standard `-C llvm-args`, `#![forbid(unsafe_code)]`.

## Verification Metrics

- **Extent:** `1,145 / 1,145 B` exact (`+0 B`)
- **Non-relocation equality:** `1,133 / 1,133 B` (`100.00%`), `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Relocations:** `3 / 3` exact:
  - `+0x39`: `R_X86_64_PLT32` -> `0x53e4790` (`core::slice::sort::shared::smallsort::small_sort_general`, FDE `#105487`)
  - `+0x13c`: `R_X86_64_PLT32` -> `0x4e64640` (`core::slice::sort::shared::pivot::median3_rec`, FDE `#96174`)
  - `+0x475`: `R_X86_64_GOTPCREL` -> GOT `0x64ebcd8` (`R_X86_64_RELATIVE` -> `0x57e61a0`, `core::slice::sort::unstable::heapsort::heapsort`, FDE `#110114`)
- **Unwind:** exact `50`-op CFA unwind program (`0x60 B` FDE, `cfa=rsp+112`), `NO-LSDA` on both target and compiled object
- **Negative controls:** `8 / 8` rejected live, `8 / 8` rejected offline

## Commands

```bash
python3 research/work-items/RE-011-node115-fee-history-quicksort-57e62d0/verify.py --check --controls
python3 research/work-items/RE-011-node115-fee-history-quicksort-57e62d0/verify.py --rebuild --controls
python3 -m unittest tests/test_fee_history_quicksort_57e62d0_115.py
cargo test --offline --locked --manifest-path research/work-items/RE-011-node115-fee-history-quicksort-57e62d0/harness/Cargo.toml
(cd research/work-items/RE-011-node115-fee-history-quicksort-57e62d0 && sha256sum -c MANIFEST.sha256)
```
