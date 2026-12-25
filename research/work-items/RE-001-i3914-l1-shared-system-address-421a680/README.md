# RE-001 (#3914 / #3919 / #3924) · Node #115 `l1-shared` System-Address Range Predicate (`0x421a680..0x421a732`, 178 B)

- **Issue:** Part of #3914 (`l1-shared`; cross-referenced with #3919 `exchange` and #3924 `action-dispatch`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, zero external crates, plain UTF-8 hex (`body.hex`, zero binary files), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF `.eh_frame` FDE extents (`FDE index 75781`, `FDE VA 0xe8adcc`, `CIE 0xca6ed8`, `LSDA = None`), `.text` bytes, `.rela.dyn` `R_X86_64_RELATIVE` GOT slot `0x64e7b70 -> 0x421a680`, all 3 `FF 15` GOT callers (`0x2c352f4`, `0x557975b`, `0x557babb`), all 4 external RIP-relative relocation witnesses (`.rodata` `0x451390`, `.rodata` `0x450f20`, and `.got` `0x64dfb50` `memcmp@GLIBC_2.2.5` × 2), and compiled object comparison. Clean-room crate, type, and function names (`base`, `system_addr`, `Address`, `spot_system_address`, `is_system_address`) are descriptive placeholders grounded in observed constants, layouts, and call edges, not recovered private identifiers.
  **Comparison status:** exact **`178 / 178 B`** extent, **`162 / 178 B` (`91.01%`)** raw-equal, **`162 / 162 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`, `non_relocation_difference_offsets = []`) across all four 4-byte relocation slots (`+0x0d..+0x11`, `+0x15..+0x19`, `+0x83..+0x87`, `+0x9a..+0x9e`). **This packet registers no window: `0x421a680` was already registered as `node115-l1-shared-system-address-421a680` in `research/work-items/RE-010-node115-m-l1-shared-a/candidate.json`. No existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, GOT caller provenance, `.rodata` / `.got` witnesses, and clean-room `rustc 1.95.0` machine-code match for the node #115 FDE `0x421a680..0x421a732` (`178 B`, FDE index `75781`, FDE VA `0xe8adcc`, `CIE 0xca6ed8`, `LSDA = None`), sitting directly after registered `l1-shared` sibling `0x421a520..0x421a67b` (`node115-fp-w8-l1-shared-421a520`)?

## Observations

1. **GOT Dispatch & 3/3 Callers Verified:** `.rela.dyn` contains one `R_X86_64_RELATIVE` entry mapping GOT slot `0x64e7b70 -> 0x421a680`. Binary-wide scan of `.text` confirms **0** direct `E8` callers, **0** direct `E9` tail callers, **0** `FF 25` GOT tail callers, and **3** `FF 15` GOT call sites:
   - `0x2c352f4` (`+0xf44` inside FDE `37980`, `0x2c343b0..0x2c36328`, `8,056 B`)
   - `0x557975b` (`+0xe7b` inside FDE `107100`, `0x55788e0..0x557ac36`, `9,046 B`)
   - `0x557babb` (`+0xe7b` inside FDE `107101`, `0x557ac40..0x557cf96`, `9,046 B`)
   All three sites pass `lea rdi, [rsp+0xf0]` (`&[u8; 20]`), test `al`, and branch to error discriminant `0x171` when the predicate returns `true`.
2. **SIMD Fast-Path Equality (`+0x00..+0x27`):** Loads `[rdi..rdi+0x10]` (`movdqu xmm0`) and `[rdi+0x10..rdi+0x14]` (`movd xmm1`), compares via `pcmpeqb` against `.rodata` `0x450f20` (`[0x22; 16]`) and `0x451390` (`[0x22; 4]` zero-padded to 16 B), combines with `pand` + `pmovmskb`, and returns `true` (`mov al, 1; ret`) when `eax == 0xffff` (exact match for `0x2222222222222222222222222222222222222222`).
3. **Spot System-Address Range Check (`+0x28..+0xb1`):** On fast-path miss, constructs the inclusive lower bound `[0x20, 0..0, 0x00..0x00]` at `[rsp+0x8..0x1c]` and the exclusive upper bound `[0x20, 0..0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0x9f]` (`99_999u64.to_be_bytes()`, `movabs rax, 0x9f86010000000000`) at `[rsp+0x1c..0x30]`. Invokes `memcmp@GLIBC_2.2.5` (`.got` `0x64dfb50`) first as `memcmp(&lo, addr, 20)` (`jg` -> return `false`, enforcing `lo <= addr`) and then as `memcmp(addr, &hi, 20)` (`shr eax, 0x1f`, returning `addr < hi`).
4. **4/4 External Relocation Witnesses Verified (`16` relocation bytes total):**
   - `+0x09` (reloc `+0x0d..+0x11`, `R_X86_64_PC32`, width `4`): `.rodata` `0x451390` (`22222222000000000000000000000000`).
   - `+0x11` (reloc `+0x15..+0x19`, `R_X86_64_PC32`, width `4`): `.rodata` `0x450f20` (`22222222222222222222222222222222`).
   - `+0x81` (reloc `+0x83..+0x87`, `R_X86_64_GOTPCREL`, width `4`): `.got` `0x64dfb50` (`memcmp@GLIBC_2.2.5`, lower bound).
   - `+0x98` (reloc `+0x9a..+0x9e`, `R_X86_64_GOTPCREL`, width `4`): `.got` `0x64dfb50` (`memcmp@GLIBC_2.2.5`, upper bound).

## Clean-Room Reconstruction & Honest Scope

- `harness/base/src/lib.rs` and `harness/src/main.rs` (`#![forbid(unsafe_code)]`, zero external crates, default `opt-level = 3, lto = "thin", codegen-units = 16` with no special LLVM flags) reconstruct `is_system_address(&Address) -> bool`.
- `tools/byte_progress.py::compare` confirms `178 / 178 B` exact extent, `162 / 178` raw-equal (`91.01%`), `162 / 162` non-relocation bytes equal (`100.00%`), `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: caller FDEs `0x2c343b0`, `0x55788e0`, and `0x557ac40` remain outside this packet; no captured binary is executed; compiled bytes are stored as plain UTF-8 hex (`body.hex`); and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds an independent static binary witness and `162/162` non-relocation byte match for node #115 FDE `0x421a680..0x421a732` (`178 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 7/7 single-byte tamper controls with zero edits to existing or pinned files.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-001-i3914-l1-shared-system-address-421a680
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_l1_shared_system_address_421a680_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
