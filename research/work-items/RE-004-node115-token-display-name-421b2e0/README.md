# RE-004 (#3908) · Node #115 Token Display-Name Resolver (`0x421b2e0..0x421b42b`, 331 B)

- **Issue:** Part of #3908 (`assets`, `l1/src/spot_meta.rs`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --target x86_64-unknown-linux-gnu --offline --locked`,
  `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `hl_assets_tokdisp_l1` `codegen-units = 256`,
  locked `tikv-jemallocator = 0.6.0` (vendored in `src/node115-risk-spot-keyed-refresh/vendor`), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF FDE extents, `.text` bytes, `.rela.dyn`/`.dynsym`/`.rodata`/`.data.rel.ro`
  targets, 61 GOT call sites, and compiled object comparison. Function/type/field names are inferences grounded in the
  recovered layouts and `l1/src/spot_meta.rs:119:33` panic `Location`.
  **Honest comparison status:** exact `331 / 331 B` extent, `270 / 331 B` raw-equal (`81.57%`), `100%` instruction/register/stack-frame/relocation-slot parity, with **one documented 2-block cold-tail transposition residual** (`relocation_qualified = false`). **No window is registered in `research/byte-windows.json` and no acceptance gate is changed.**

## Bounded Question

What are the exact binary semantics, external targets, callers, and independent clean-room Rust 1.95.0 reconstruction of the sole remaining uncovered `"USDC"` token-name FDE in node #115 (`0x421b2e0..0x421b42b`, `331 B`, FDE index `75798`, `CIE 0xca73f8`, `LSDA = None`)?

## Observations (Target Binary)

1. **Visibility & Caller Reach:** Referenced through `.rela.dyn` `R_X86_64_RELATIVE` GOT slot `0x64e5050` -> `0x421b2e0`, called from **61** `FF 15`/`FF 25` call sites in `.text` across `assets`, `action-dispatch`, `exchange`, `bridge`, `risk`, and `vaults` (including registered callers `0x2421210`, `0x28b5120`, `0x2a80930`, `0x2bfb830`, `0x2bfbe20`, `0x2bfced0`, `0x2c03090`, `0x2c3d2e0`).
2. **ABI & Control Flow (`fn(sret *mut String, token: usize, meta: &SpotMeta) -> *mut String`):**
   - `+0x014..+0x020`: calls GOT `0x64e5a60` -> `0x3c087b0` (already matched in `RE-007-i3916-risk-book-side-of-exact-3c087b0`) with `(&meta.outcome_tracker [rdx+0x48], token)`.
   - `+0x026..+0x02f`: inspects niche discriminant byte `[rsp+0x10]` via `cmp rcx, 1; ja +0x54` (`0` = `Ok(Some((outcome, Side::First)))`, `1` = `Ok(Some((outcome, Side::Second)))`, `2` = `Ok(None)`, `3` = `Err(...)`).
   - `+0x031..+0x080` (outcome path): computes `outcome.saturating_mul(10)` (`mul qword [rsp+8]`, `jo 0x421b401 -> mov rax, u64::MAX`), then adds `side` with the double-`cmovae` clamped addition idiom (`add rax, rcx; mov rcx, -1; cmovae rcx, rax; cmovae rcx, rax` — matching `add_clamped` in `RE-004-i3908-b3-balance-and-spend-values`), and formats `"+{idx}"` using `.rodata` `0x430b45` (`01 2b c0 00`), GOT `0x1689420` (`core::fmt::num::imp::Display::fmt` for `u64`), and GOT `0x141e3a0` (`alloc::fmt::format::format_inner`).
   - `+0x085..+0x105` (non-outcome path, inlining `0x3c49700` `SpotMeta::token_name`):
     - `token == 0`: allocates 4 bytes via GOT `_rjem_malloc` (`0x6355830`), stores `0x43445355` (`"USDC"`), returns `String { cap: 4, ptr, len: 4 }` via the shared sret store at `+0x0fa`.
     - `token != 0`: bounds-checks `token < meta.token_infos.len` (`[r15+0x28]`), panicking via GOT `0x1680c10` (`core::option::unwrap_failed`) with `.data.rel.ro` `Location` **`l1/src/spot_meta.rs:119:33`**; otherwise indexes `TokenInfo` stride `0x158` (`344 B`), reads `name` at `+0x30` (`ptr=+0x38`, `len=+0x40`), returns dangling `ptr=1, len=0, cap=0` if empty, or allocates + `memcpy`s and branches to GOT `0x141e264` (`alloc::raw_vec::handle_error`) on OOM.

## Compiled Comparison & Residual

The independently authored `#![forbid(unsafe_code)]` MIT workspace under `harness/` reproduces `token_display_name_421b2e0` at exact extent **`331 / 331 B`** with **`270 / 331 B` raw-equal**, identical stack frame (`sub rsp, 0x28`), identical registers across all 73 instructions, identical `cmp rcx, 1; ja` check, identical double-`cmovae`, identical shared `"USDC"`/`name.clone()` sret epilogue, and all 11 relocation slots (`44 B`).

**Documented residual (`relocation_qualified = false`):**
Two cold blocks at `+0x114..+0x12d` are transposed between target and rebuild:
- Target: `[+0x114..+0x121)` `unwrap_failed` (`13 B`), then `[+0x121..+0x12d)` `mov rax, -1; jmp +0x041` (`12 B`).
- Rebuild: `[+0x114..+0x120)` `mov rax, -1; jmp +0x041` (`12 B`), then `[+0x120..+0x12d)` `unwrap_failed` (`13 B`).
- Corresponding internal branch target adjustments: `+0x03d` (`jo`) and `+0x090` (`jae`).

Outside those two transposed cold blocks and the 11 relocation fields, **zero** non-relocation byte differences exist (both hot body `[+0x000..+0x114)` and OOM tail `[+0x12d..+0x14b)` match byte-for-byte).

## Limitations & Next Step

- Static analysis only; the captured node #115 binary is never executed.
- `0x3c087b0` is represented as a `black_box` GOT boundary in `harness/base/src/lib.rs` (its body is separately reconstructed in `RE-007-i3916-risk-book-side-of-exact-3c087b0`).
- **Next step:** determine the ThinLTO / CFG placement condition that orders `unwrap_failed` before the `saturating_mul` overflow block at `+0x114`, then promote to a relocation-qualified registration in `research/byte-windows.json`.

## Offline Reproduction & Negative Controls

```sh
p=research/work-items/RE-004-node115-token-display-name-421b2e0
PYTHONDONTWRITEBYTECODE=1 python3 "$p/verify.py" --check --controls
PYTHONDONTWRITEBYTECODE=1 python3 tools/run_tests.py --only tests/test_assets_token_display_name_421b2e0_115.py
PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_packets.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test -p hl_assets_tokdisp_l1 --offline --locked --manifest-path "$p/harness/Cargo.toml"
```

`verify.py --controls` mutates 6 distinct single-byte witnesses (`+0x017` outcome_tracker offset, `+0x02e` niche `cmp rcx, 1`, `+0x051` second `cmovae`, `+0x09b` `TokenInfo` stride `0x158`, `+0x0eb` `"USDC"` literal, and `+0x032` compiled `body.bin` multiplier) and requires every mutation to fail verification.
