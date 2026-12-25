# RE-004 (#3908 / #3929 / #3906) · Node #115 Dual `L1Map<u64, Row176>` Fallback Lookup (`0x2b92a50..0x2b92be6`, 406 B)

- **Issue:** Part of #3908 (`assets`; cross-referenced with #3929 acceptance audit `info-api` and #3906 `foundation`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, zero external crates, plain UTF-8 hex (`body.hex`, zero binary files), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF `.eh_frame` FDE extents (`FDE index 37515`, `FDE VA 0xd81d54`, `CIE 0xca6ed8`, `LSDA = None`), `.text` bytes, unique direct `E8` caller `0x296ba1e` inside FDE `33726` (`0x296a390..0x296cf96`, `11,270 B`), all 3 external direct call witnesses (`0x24cb0a0`, `0x35bf460`, `0x4556410`), and compiled object comparison. Clean-room crate, module, type, and function names (`base`, `DualMap`, `L1Map`, `KeyA`, `KeyB`, `Row176`, `LookupErr`, `lookup_row`, `get_fallback`) are descriptive placeholders grounded in observed offsets, strides, and call edges, not recovered private identifiers.
  **Comparison status:** exact **`406 / 406 B`** extent, **`395 / 406 B` (`97.29%`)** raw-equal, **`394 / 394 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`, `non_relocation_difference_offsets = []`) across all three 4-byte `R_X86_64_PLT32` direct call fields (`+0xac`, `+0x111`, `+0x147`; byte `+276` inside relocation `+273..+277` is `0x00` in both the object slot and positive linked displacement `0x00a2c8fb`). **No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`) and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, caller provenance, external call witnesses, and clean-room `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x2b92a50..0x2b92be6` (`406 B`, FDE index `37515`, FDE VA `0xd81d54`, `CIE 0xca6ed8`, `LSDA = None`), listed as `open=yes` (`assets/undecided`) in `RE-001-node115-open-lead-rulings/rulings.tsv` and `RE-004-node115-assets-identity-inventory/inventory.tsv`?

## Observations

1. **Unique Caller Provenance:** Binary-wide scan of `.text` confirms **1** direct `E8` caller at `0x296ba1e` inside FDE `33726` (`0x296a390..0x296cf96`, `11,270 B`, `abci_state_info_handler.rs` with inlined `l1/src/spot_meta.rs:119`) and **0** direct `E9` tail-jump callers. At `0x296ba27..0x296ba6e`, the caller tests `[sret] == 0` (`Ok`), loads the returned `&Row176` pointer from `[sret+0x8]`, converts the `u64` at `[row+0x8]` to `f64`, and gates on byte `[row+0x0]`.
2. **Primary `L1Map<u64, Row176>` Lookup (`+0x00..+0xdd`):** Saves `sret` (`rbx = rdi`), receiver (`r14 = rsi`), and `u64` key (`r15 = rdx`, spilled to `[rsp+0x10]`), checks the `L1Map` niche discriminant `0x8000_0000_0000_0000` via `neg rax; jno`, runs an inlined `BTreeMap` walk (`0xb0 = 176 B` value stride, `keys` at `+0x798`, `len` at `+0x7f2`, `edges` at `+0x7f8`) on the `Large` branch, or calls `0x24cb0a0` (`VecDeque::binary_search_by`, `0xb8 = 184 B` tuple stride, value at `+0x8`) on the `Small` branch. A hit stores `[rbx+0x8] = ptr`, `[rbx] = 0` and returns `rax = rbx`.
3. **Fallback `&L1Map<u64, Row176>` Lookup & Error Tag (`+0xde..+0x195`):** On primary miss, loads `r14 = [r14+0x20]`, spills the key to `[rsp+0x8]`, tests `cmp r15, 0x8000_0000_0000_0000`, and either invokes out-of-line `0x35bf460` (`NodeRef::search_tree`, 32 B sret at `[rsp+0x18..+0x38]`) on the `Large` branch or `0x4556410` (`VecDeque::binary_search_by`) on the `Small` branch. On miss, writes `[rbx+0x1] = 0x09` and `[rbx] = 1` (`Err(LookupErr::V9)`), returning `rax = rbx` with `LSDA = None`.
4. **3/3 Direct Call Witnesses (`R_X86_64_PLT32`, width `4`, all registered in `research/byte-windows/dep-rust-alloc-02.json`):**
   - `+0xab` (`reloc +0xac..+0xb0`): `0x24cb0a0..0x24cb1d4` (`FDE 21935`, `308 B`, `node115-alt-l1map-rows-24cb0a0`, primary `VecDeque::binary_search_by`).
   - `+0x110` (`reloc +0x111..+0x115`): `0x35bf460..0x35bf4f2` (`FDE 48564`, `146 B`, `node115-w20-sysroot-mono-35bf460`, fallback `NodeRef::search_tree`).
   - `+0x146` (`reloc +0x147..+0x14b`): `0x4556410..0x4556544` (`FDE 83543`, `308 B`, `node115-alt-l1map-rows-4556410`, fallback `VecDeque::binary_search_by`).

## Clean-Room Reconstruction & Honest Scope

- `harness/base/src/lib.rs` and `harness/src/main.rs` (`#![forbid(unsafe_code)]`, zero external crates, default `opt-level = 3, lto = "thin", codegen-units = 16` with no special LLVM flags) reconstruct `lookup_row(&DualMap, KeyA) -> Result<&Row176, LookupErr>`.
- `tools/byte_progress.py::compare` confirms `406 / 406 B` exact extent, `395 / 406` raw-equal (`97.29%`), `394 / 394` non-relocation bytes equal (`100.00%`), `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: caller `0x296a390` and callees `0x24cb0a0` / `0x35bf460` / `0x4556410` remain outside this packet; no captured binary is executed; compiled bytes are stored as plain UTF-8 hex (`body.hex`); and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first static binary witness and `394/394` non-relocation byte match for uncovered node #115 FDE `0x2b92a50..0x2b92be6` (`406 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 7/7 single-byte tamper controls with zero edits to existing or pinned files.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-004-node115-dual-l1map-row176-lookup-2b92a50
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_assets_dual_l1map_row176_lookup_2b92a50_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
