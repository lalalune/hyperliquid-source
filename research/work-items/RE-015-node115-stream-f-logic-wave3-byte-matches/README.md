# RE-015 Node #115 Stream F Logic Wave-3 Byte Matches (`info-api` + `evm-rpc` + `bridge`)

Reproducible compiled-byte verification packet for **20 strictly disjoint, 100% pure first-party Stream F business-logic `.text` FDEs (`4,768 B`, `4,112/4,768 = 86.24%` raw-equal, `0` non-relocation diffs, `0` relaxations)** in Linux x86-64 `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

- **`info-api`** (`18` FDEs / **`3,764 B`** — `info_server/src/abci_state_info_handler.rs`):
  - **2** final inner `abci_state_info_handler.rs:81-82` `async fn` `Future::poll` FDEs (`0x2979e70` `219 B`, `0x297a670` `192 B` = `411 B`), completing **55/55 (100%)** of the inner handler cluster across Waves 1–3.
  - **2** final outer `abci_state_info_handler.rs:127:12` `#[async_trait]` `Future::poll` FDEs (`0x2981c80` `411 B`, `0x2983120` `411 B` = `822 B`), completing **54/54 (100%)** of the outer handler cluster across Waves 2–3.
  - **12** `abci_state_info_handler.rs` `#[async_trait]` `Box::pin` future constructor FDEs (`0x2968330` `154 B`, `0x29683d0` `149 B`, `0x297c660..0x297cbc0` 10 FDEs = `1,754 B`).
  - **2** direct-`.await` `Future::poll` FDEs: `0x29691a0` (`401 B`, `:664:120`) and `0x2a6a660` (`376 B`, `:693:1`, `.rodata` `"outcome_meta_compute"`).
- **`evm-rpc`** (`1` FDE / **`856 B`** — `evm_rpc/src/evm_rpc.rs`):
  - `0x2a24880..0x2a24bd8` (`856 B`, `783/856 = 91.47%` raw-equal): `evm_rpc/src/evm_rpc.rs:332:38` (`eth_getBlockByNumber` rate-limit permit acquisition + handle lookup + nested `.await`, `Location` `0x6445690`).
- **`bridge`** (`1` FDE / **`148 B`**):
  - `0x44e5f40..0x44e5fd4` (`148 B`): `<BridgeEventVariant as core::fmt::Display>::fmt` 6-variant jump table referencing `.rodata` `"Deposit"`, `"InvalidatedWithdrawal"`, `"RequestedWithdrawal"`, `"FinalizedWithdrawal"`, `"FinalizedValidatorSetUpdate"`, and `"RequestedValidatorSetUpdateEvent"`.

## Provenance & Safety
- All 20 FDEs are verified via `tools/byte_progress.py::compare` with `0` non-relocation diffs and `0` relaxations, strictly disjoint from live `research/byte-windows.json` and all sibling compiled-byte/census packets (`records.json` & `census.json`), and anchored to 6 `.rela.dyn -> .data.rel.ro` `Location` records plus 7 `.rodata` literals.
- Zero `core::`/`alloc::`/`std::`/`drop_in_place` or third-party crate attribution; `#![forbid(unsafe_code)]` in all Rust sources; Wave-9 consolidation prefix `node115-stream-f-w3-*`.
- No captured binary is ever executed; static analysis and independently authored MIT Rust/Python verification only.

## Verification
```bash
(cd research/work-items/RE-015-node115-stream-f-logic-wave3-byte-matches && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 CARGO_BUILD_JOBS=4 python3 research/work-items/RE-015-node115-stream-f-logic-wave3-byte-matches/verify.py --rebuild --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_stream_f_logic_wave3_byte_matches_115 -v
```
