# RE-011 Node #115 HyperEVM (`evm`) Unified Mapped Inventory

- **Component ID:** `evm` (`l1/src/evm/{evm_db,evm_state,hash,hyper_evm}.rs` + `reth`/`revm` private-fork boundaries; Issue #3918)
- **Target ELF:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Identity Denominator Claim:** `total_function_windows_for_identity: null` (honestly open pending attribution of uncompared outbound callees and residual private-fork bodies)

## Summary (Directly Verified Against `artifacts/node/115/hl-node`)

`verify.py` parses `.eh_frame` and `.rela.dyn` directly from `artifacts/node/115/hl-node`
(zero dependency on ignored `work/index/` files) and unifies **1,200 distinct `#115` FDEs
(`808,705 B`)** with zero-inflation ownership partitioning:

| Partition | Distinct FDEs | Bytes | Notes |
|---|---:|---:|---|
| **`evm_owned`** | **1,130** | **768,183 B** | Unifies all **1,064** registered `evm` windows (`550,864 B`, **0** extent mismatches), **24** `evm`-owned closure FDEs, **68** `evm`-owned `src/`-cited FDEs across all **15/15** `implementation_paths`, the **23**-FDE read-precompile callback cluster (`0x38df640..0x38ea682`), and `reth`/`revm`/HyperEVM boundary FDEs not registered elsewhere. |
| **`registered_elsewhere`** (excluded from owned) | **38** | **20,055 B** | Sibling-registered FDEs cited by `evm` closure/source/boundaries (`foundation` 25, `exchange` 3, `action-dispatch` 2, `orderbook` 2, `risk` 2, `storage` 2, `action-wire` 1, `assets` 1) — kept visible as cross-component seams, never double-counted as `evm`-owned. |
| **`uncompared_bracketed_unclaimed`** | **32** | **20,467 B** | Strictly `evm`-bracketed residual `.eh_frame` FDEs between consecutive `evm`-owned FDEs (tagged uncompared / ownership-unclaimed). |
| **Total Unified** | **1,200** | **808,705 B** | Every FDE start/end/size verified directly against `#115` `.eh_frame`. |

## Closure of Dec 11 `review.json` `mapped` Objections

1. **Exhaustive `l1/src/evm/*.rs` panic `Location` verification via `.rela.dyn`:**
   - Scans `.rela.dyn` across the entire `.data.rel.ro` section and confirms **4/4** `l1/src/evm/*.rs`
     source files (`evm_db.rs`, `evm_state.rs`, `hash.rs`, `hyper_evm.rs`) and **9/9** `Location`
     structs (`0` missed `l1/src/evm/` Locations anywhere in the binary).
2. **`reth` / `revm` Private-Fork & Execution Boundary Inventory (`evm.first_task`):**
   - Explicitly inventories and verifies all **15** core `reth`/`revm`/HyperEVM boundary FDEs
     directly in `.eh_frame` and `.rodata`:
     - **`reth-chainspec`** (`0x5bccf90..0x5bcd9e5`, `"ParisCancunPragueOsakaAmsterdam"` @ `0x45a5af`, `-14` lines `src/spec.rs`)
     - **`reth-ethereum-forks`** (`0x5bd51a0..0x5bd5668`, `src/hardforks/mod.rs:150:20`)
     - **`reth-rpc-eth-types`** (`0x2a1fd20..0x2a21c6d`, synchronous `calculate_reward_percentiles_for_block`)
     - **`reth-rpc-server-types`** (`0x5bda990..0x5bdaabd`, `"serializing String can't fail"` @ `0x9418a3`, `-7` lines `src/result.rs`)
     - **`revm-interpreter` / `revm-precompile` / mode-13 gas:** `0x2962aa0` (call-frame reserve continuation), `0x46a0eb0` (scaled precompile divisor selector, `revm-precompile 36.0.x`), `0x5be2560` / `0x2b93030` (mode-13 EIP-7623 intrinsic & floor gas)
     - **`HyperEvm` & `EvmDb` execution boundaries:** `0x433dc40` (dual-block 3M/30M gas, `SpecId`, Osaka `16,777,216` cap, `0.1 gwei` base-fee floor), `0x2c71eb0` / `0x2c71250` (`build_small`/`big_evm_block_and_apply_l1_effects`), `0x434bda0` (system-contract installer), `0x38c2690` (`EvmDb` `0x1a`/`0x1b`/`0x1c` + `/lt_hashes.json` @ `0x44f3cb`), `0x38bf120` (`CoreWriter` parser), `0x38be030` (read-precompile router) + all **23** read-precompile callback FDEs (`0x38df640..0x38ea682`).
3. **Complete Data, Jump-Table, System-Contract & Instruction Anchors:**
   - **17/17** `CoreWriter` v1 `.rodata` jump-table `0x79e340` entries verified (slot 14 -> `0x38c0323` reject).
   - **3/3** embedded system contract bytecodes (`CoreWriter` 544 B, `HypeSystem` 122 B, `WHype` 2,041 B) verified by address & SHA-256.
   - **10/10** `.text` instruction anchors, **7/7** `.rodata` string literals, and **2/2** `.rodata` f64 guard pairs `(0.03, 0.07)` / `(0.05, 0.05)`.
4. **Static `E8` Call-Graph Xrefs & Reconciled Live Coverage:**
   - Static `E8` call scan across all **1,130** `evm_owned` FDEs: **165** internal edges, outbound calls into **13** sibling components (`foundation` 850, `storage` 32, `action-wire` 12, etc.), and **325** distinct uncompared outbound callees.
   - Reconciles live registered coverage (`1,064` windows / `550,864 B`, `0` extent mismatches), superseding the stale `69 windows / 11,174 B` figure in `RE-011-node115-evm-closure/README.md`.
5. **6/6 Negative Corruption Controls (`NC1`–`NC6`):**
   - Corrupted FDE extent (`NC1`), corrupted `.data.rel.ro` `Location` line (`NC2`), corrupted `CoreWriter` jump-table slot 14 (`NC3`), corrupted system contract SHA-256 (`NC4`), corrupted `reth-chainspec` literal (`NC5`), and dropped required `evm` FDE (`NC6`) are all rejected.

## Reproduction

```bash
python3 research/work-items/RE-011-node115-evm-mapped-inventory/verify.py --self-test
python3 -m unittest tests/test_evm_mapped_inventory_115.py -v
```
