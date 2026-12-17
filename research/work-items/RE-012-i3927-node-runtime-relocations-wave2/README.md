# RE-012 (#3927): Node #115 `node-runtime` Non-Serialize Zero-Peeking Relocation Placements (Wave 2)

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (issue `#3927`)
- Gates: `identity=false` (unchanged; zero new coverage extent)

## Scope

Strictly disjoint from `hl-swarm-main` RE-012-i3927 packets (`67` excluded window IDs), Batch 3 `RE-012-i3927-node-runtime-bound-relocations` (`24` bound RE-012 windows), and Batch 4 `RE-012-i3927-node-runtime-serialize-relocations` (`15` `serialize-*` windows). Covers all **23** remaining untouched first-party `node-runtime` census windows (`8,813 B`, `308` relocations) across `byte-census`, `serde-thinlto`, `wave4`, `wave7`, `wave8`, `wave9`, `debug-wave2`, and `ws-thinlto-wave1`. No captured binary execution, private keys, or live networking.

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 1–2 before reading any target `node-runtime` `.text` displacement bytes (`comparison.json` contains zero host or Python-version metadata and is cross-host deterministic across Python 3.12 and 3.14):

1. **Pure ELF `.dynsym` & `.rela.dyn` `.got` inversions (`elf_got`: `24`):** Resolves `DebugStruct::field`, `DebugStruct::debug_struct_field4_finish`, `core::fmt::write`, `core::fmt::Formatter::pad`, `core::panicking::panic`, and `overflow_panic::add` directly from matched `component != "node-runtime"` windows.
2. **Blind `.rodata` PC-relative jump-table scans (`rodata_jtable`: `4`):** Validates 4-byte-aligned `.rodata` jump tables strictly against unlinked Capstone instruction boundaries inside `[start, end)` (`NodeError::Debug` 22-arm `0x9287d4`, `NodeError::Display` 22-arm `0x92882c`, `&GossipRpcResponse::encode` 7-arm `0x939ef0` & `0x939f0c`).
3. **Unique `.rodata` literals & Rust 1.95.0 packed `core::fmt::Arguments` templates (`rodata_unique`: `30`):** Singleton `.rodata` matches (`count == 1`), mapped to `NodeError` arms strictly via the blind `.rodata` jump table and clean-room Rust source order.
4. **`.data.rel.ro` `&[&str]` slice tables (`dr_slice_table_reg3`: `4`):** Resolves `NodeStreamRole` (`["Evm", "Broadcaster"]`) across regions 0–2.
5. **Strictly held-out non-`node-runtime` unanimous witnesses (`component != "node-runtime"`):**
   - `transport` `Debug`/`Display` windows (`heldout_tr`: `22`): `" }"`, `"}"`, `"("`, `"(\n"`, `",\n"`, `")"`, and `PadAdapter` `.data.rel.ro` vtable.
   - `serialize-wave3` (`heldout_ser3`: `10`): `RawVecInner::do_reserve_and_handle` for `0x5a80370`.
   - `byte-census` & `serde-thinlto` (`heldout_rmp_err_reg3`: `4`, `heldout_serde`: `4`): `unknown_variant`, `from_utf8_lossy`, `sdallocx`, and `_Unwind_Resume`.

Multi-copy `.rodata` strings, CGU-local vtables/locations, and per-type callees without unanimous non-`node-runtime` witnesses (plus `5` untouched windows: `0x5655de0`, `0x5aa9850`, `0x5aaa630`, `0x5aaa740`, `0x18376b0`) are honestly retained open.

## Measured Results

- **Upgraded windows:** **`18 / 23`** (`7,535 B`, `5` honestly untouched)
- **Newly 100% raw-equal `node-runtime` windows:** **`5`** (`618 B`: `0x22e0520`, `0x3bd37f0`, `0x54725a0`, `0x3bd36e0`, `0x564d6e0`)
- **Placed relocations:** **`102 / 102`** proposed (**`0` rejected**), **`+383` raw-equal bytes**

## Negative Controls & Verification

- **+8-byte shift controls:** `102 / 102` rejected
- **+4-byte jump-table shift controls:** `4 / 4` rejected
- **1-bit non-relocation/placed flip controls:** `18 / 18` rejected (captured in `rejected.bin`)
- **Zeroing reversibility:** `18 / 18` placed windows revert byte-for-byte to exact `prior_source_body_sha256`
- **Deterministic reproduction (works under `-O`):**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-relocations-wave2/rebuild.py --check
  PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_node_runtime_i3927_relocations_wave2_115.py
  (cd research/work-items/RE-012-i3927-node-runtime-relocations-wave2 && sha256sum -c MANIFEST.sha256)
  ```
