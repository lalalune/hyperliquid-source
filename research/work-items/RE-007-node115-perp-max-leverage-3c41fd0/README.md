# RE-007 (#3916) · Node #115 Perp Max-Leverage Lookup (`0x3c41fd0..0x3c42125`, 341 B)

- **Issue:** Part of #3916 (`risk`, `l1/src/perp_meta.rs` / `l1/src/clearinghouse/margin_table.rs`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--crate-type=lib --edition=2021 --target x86_64-unknown-linux-gnu -C opt-level=3 -C overflow-checks=on -C relocation-model=pic --emit=obj`, zero external crates (`#![forbid(unsafe_code)]`), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF FDE extents, `.text` bytes, `.rela.dyn` GOT entries, 3 GOT call sites, and compiled object comparison. Function, type, field, and variant names are inferences grounded in observed layouts and sibling packets (`RE-007-node115-margin-resolver`, `RE-007-node115-first-tier`).
  **Comparison status:** exact **`341 / 341 B`** extent, **`337 / 341 B` (`98.83%`)** raw-equal, **`337 / 337 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`) across the single 4-byte `R_X86_64_GOTPCREL` slot (`+71..+75`). **No window is registered in `research/byte-windows.json` and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, callers, external targets, and clean-room `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x3c41fd0..0x3c42125` (`341 B`, FDE index `66848` in `fde_extents`, `FDE VA 0xe538e0`, `CIE 0xca6ed8`, `LSDA = None`)?

## Observations

1. **Entry & GOT Callers:** `.rela.dyn` binds `R_X86_64_RELATIVE` GOT slot `0x64e6b78` -> `0x3c41fd0`. Exactly **3** `FF 15` indirect call sites in `.text` invoke it: `0x28d37c9` (inside FDE `0x28cd7a0..0x28d8ac4`, `+0x6029`), `0x5392890` (inside FDE `0x538cd30..0x5397b4d`, `+0x5b60`), and `0x539d6b0` (inside FDE `0x5397b50..0x53a296d`, `+0x5b60`). Each caller reads `movzx eax, word ptr [rsp+0x20]; movzx ebx, byte ptr [rsp+0x22]; cmp eax, 0x1a2`.
2. **HIP-3 Perp Index & Bounds Check (`+0x005..+0x041`):** Computes `asset % 10_000` (`0x2710`) via magic multiplier `0x346dc5d63886594b` (`shr rdx, 11`), compares against `Vec.len` at `[rsi + 0x10]`, and on out-of-bounds (`jae +0xfa`) writes `asset` to `[rbx + 8]` and tag `0x64` (`100`) to `[rbx]`.
3. **Margin-Table Resolution (`+0x036..+0x04a`):** Loads `margin_table_id: u32` from `universe[idx] + 0x18` (32-byte stride, `shl rax, 5`) and invokes `call qword ptr [rip + 0x28a4da5]` (`+0x045`, relocation bytes `+71..+75`) targeting GOT slot `0x64e6dc0` -> `0x3c43150` (`node115-risk-margin-resolver-3c43150`).
4. **First-Tier Extraction & Non-Panicking Fallback (`+0x04b..+0x155`):** Loads `tiers: &TierStorage` from `[rsp + 0x10]`. When `word[0] == i64::MIN` (`neg rcx; jno` not taken), descends the `BTreeMap` leftmost chain (`[rcx + 0x1c8]` unrolled 8x), tests leaf `len` at `[rcx + 0x1c2]`, and loads `leverage` at `[rcx + 0x18]`. Otherwise tests `VecDeque.len` at `[rdx + 0x18]`, wraps `head` (`[rdx + 0x10]`) against `cap`, scales by 40 bytes (`[rcx + rcx*4]; [rax + rcx*8]`), adds 8, and loads `[rcx + 0x18]`. Both empty branches return fallback `al = 3` (`mov al, 3`) without panicking (`LSDA = None`), writing `[rbx + 2] = al` and tag `0x1a2` (`418`) to `[rbx]`.

## Clean-Room Reconstruction & Honest Scope

- `harness/src/lib.rs` (`#![forbid(unsafe_code)]`, zero external crates) defines `PerpMeta`, `PerpAssetInfo`, `TierRow`, `TierStorage`, `Resolved`, and `MaxLeverageOutcome` (which flattens the native `Result<u8, l1::Error>` `u16` niche layout into one enum so `UnknownAsset(u64)` writes payload `+8` before tag `0x64` and shares the `mov word ptr [rbx], ax` epilogue with `MaxLeverage(u8)` tag `0x1a2`).
- `tools/byte_progress.py::compare` confirms `341 / 341 B` exact extent, `337 / 341` raw-equal (`98.83%`), `337 / 337` non-relocation bytes equal (`100.00%`), `raw_difference_offsets = [71, 72, 73, 74]`, `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: the flattened `MaxLeverageOutcome` enum is an ABI-equivalent local model rather than the full 418-variant `l1::Error` hierarchy; `PerpMeta::margin_table` is modeled as an out-of-line boundary (already verified separately in `RE-007-node115-margin-resolver`); no captured binary is executed; and `research/byte-windows.json` is left untouched in this packet.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first binary witness and `337/337` non-relocation byte match for uncovered node #115 FDE `0x3c41fd0..0x3c42125` (`341 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 6/6 single-byte tamper controls.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-007-node115-perp-max-leverage-3c41fd0
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_risk_perp_max_leverage_3c41fd0_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
