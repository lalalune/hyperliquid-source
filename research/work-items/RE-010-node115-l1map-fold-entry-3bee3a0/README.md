# RE-010 (#3924 / #3919) · Node #115 `L1Map` Values-Fold Entry (`0x3bee3a0..0x3bee48d`, 237 B)

- **Issue:** Part of #3924 (`action-dispatch`; shared with #3919 `exchange`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--crate-type=lib --edition=2021 --target x86_64-unknown-linux-gnu -C opt-level=3 -C overflow-checks=on -C relocation-model=pic --emit=obj`, zero external crates (`#![forbid(unsafe_code)]`), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF FDE extents, `.text` bytes, `.rela.dyn` GOT binding, 3 GOT call sites, direct call target `0x37c0340`, and compiled object comparison. Function, type, and field names (`L1Map`, `Val24`, `L1Values`, `FoldCtx`, `map_values_fold`) are descriptive inferences grounded in observed layouts and call sites, not recovered private identifiers.
  **Comparison status:** exact **`237 / 237 B`** extent, **`233 / 237 B` (`98.31%`)** raw-equal, **`233 / 233 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`) across the single 4-byte `R_X86_64_PLT32` direct call slot (`+228..+232`). **No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`) and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, GOT callers, outgoing call target, and clean-room `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x3bee3a0..0x3bee48d` (`237 B`, FDE index `66447` in `fde_extents`, `FDE VA 0xe4f008`, `CIE 0xca6ed8`, `LSDA = None`)?

## Observations

1. **Entry & GOT Callers:** `.rela.dyn` binds `R_X86_64_RELATIVE` GOT slot `0x64e7eb0` -> `0x3bee3a0`. Exactly **3** `FF 15` indirect call sites in `.text` invoke it: `0x2c70a01` (inside `exchange` FDE `0x2c70160..0x2c70fd9`, `+0x8a1`), `0x5600521` (inside `action-dispatch` FDE `0x55ffc90..0x5600af9`, `+0x891`), and `0x5601391` (inside `action-dispatch` FDE `0x5600b00..0x5601969`, `+0x891`). Each caller passes `&map` (`rdi`), `&a` (`rsi`), `c_val` (`rdx`), and `&b` (`rcx`), and adds the returned `u64` (`rax`) into a checked running sum (`add r12, rbp; jb ...`).
2. **`L1Map` Niche Dispatch (`+0x00..+0x37`):** Allocates a `0x68`-byte stack frame, spills `c_val` (`rdx`) at `[rsp]`, and tests `[rdi]` against `i64::MIN` (`neg rdx; jno +0x25`). When tagged as `BTreeMap`, builds the 9-word `btree_map::Iter` state (`root` at `[rdi+0x08]`, `height` at `[rdi+0x10]`, `len` at `[rdi+0x18]`, discriminant `0`/`1` via `setne r9b`).
3. **Wrapped `VecDeque` Iterator Setup (`+0x38..+0x93`):** On the `Flat` path, checks `len` (`[rdi+0x18]`), wraps `head` (`[rdi+0x10]`) against `cap` (`cmovae r8, rax`), splits contiguous front/back slices, scales all three endpoint indices by the **40-byte** entry stride (`lea rdx, [rdx+rdx*4]; lea r9, [rdi+rdx*8]` = `(16 B key + 24 B value)`), and sets iterator discriminant `2` (`mov r10d, 0x2`).
4. **Shared Materialization & Accumulator Call (`+0x94..+0xec`):** Writes the 24-byte fold context `{ rsi, rcx, rsp }` to `[rsp+0x08..0x20]`, materializes all 9 words of the 72-byte `L1Values` iterator enum into `[rsp+0x20..0x68]`, sets `rdi = &iter`, `rdx = &ctx`, `esi = 0` (`xor esi, esi`), and invokes direct relative call `+0xe3` (`R_X86_64_PLT32`, reloc bytes `+228..+232`) to uncovered accumulator FDE `0x37c0340..0x37c0738` (`fde_index 55406`, `1,016 B`), returning `rax` directly (`LSDA = None`).

## Clean-Room Reconstruction & Honest Scope

- `harness/src/lib.rs` (`#![forbid(unsafe_code)]`, zero external crates) defines `Val24`, `L1Map`, `L1MapIter`, `L1Values`, `FoldCtx`, and `map_values_fold`, with `fold_values_boundary` modeling the out-of-line `0x37c0340` fold loop (kept with live `init` via `fold_values_with_init`).
- `tools/byte_progress.py::compare` confirms `237 / 237 B` exact extent, `233 / 237` raw-equal (`98.31%`), `233 / 233` non-relocation bytes equal (`100.00%`), `raw_difference_offsets = [228, 229, 230, 231]`, `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: the downstream fold body `0x37c0340..0x37c0738` is modeled as an out-of-line boundary rather than reconstructed in this packet; no captured binary is executed; and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first static binary witness and `233/233` non-relocation byte match for uncovered node #115 FDE `0x3bee3a0..0x3bee48d` (`237 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 6/6 single-byte tamper controls.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-010-node115-l1map-fold-entry-3bee3a0
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_action_dispatch_l1map_fold_3bee3a0_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
