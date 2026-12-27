# RE-001-i3908-assets-withdraw-callback-ctor-54a4470

Static binary witness and clean-room `rustc 1.95.0` reconstruction for node `#115` FDE `0x54a4470..0x54a4490` (`32 B`), the `assets` (`#3908`, cross-ref `#3912`) withdraw callback tagged-enum constructor second instance (callback passed into registered `node115-fp-i3908-b7-assets-5479df0` `withdraw::withdraw` at `0x5479df0` via `LEA` at `0x55ab02f` in FDE `#107187`, and via `LEA` at `0x55ac0ff` in FDE `#107188` into `0x5479b60`).

## Target Identity & Provenance

- **Binary:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x54a4470..0x54a4490` (`32 B`, file offset `0x54a3470`)
- **Unwind metadata:** FDE index `106734`, FDE VA `0xf84c54`, `CIE 0xca6ed8`, `LSDA = None`
- **Target body SHA-256:** `5c353d9ad5b84909bae6ad6a3171f7916d1bee8904a0badef7f310432159c869`
- **Call & reference provenance (`0` direct `E8`, `0` tail `E9`, `0` `.rela.dyn` slots, `2` `LEA` function-pointer site(s)):**
  - `0x55ab02f` (`lea rax, [rip + disp32]`) inside FDE `#107187` (`0x55aa140..0x55ab20e`), storing the callback pointer to `[rsp]` before `call 0x5479df0` (`0x55ab05a` -> FDE `#106562` `0x5479df0..0x547a075`, registered `node115-fp-i3908-b7-assets-5479df0`)
  - `0x55ac0ff` (`lea rax, [rip + disp32]`) inside FDE `#107188` (`0x55ab210..0x55ac2de`), storing the callback pointer to `[rsp]` before `call 0x5479b60` (`0x55ac12a` -> FDE `#106561` `0x5479b60..0x5479de5`, registered `node115-fp-i3908-b7-assets-5479b60`)

## Clean-Room Reconstruction & Comparison

The `#![forbid(unsafe_code)]` zero-dependency `rustc 1.95.0 (59807616e 2026-04-14)` harness in `harness/src/lib.rs` and `harness/src/main.rs` (built offline with `opt-level = 3, lto = "thin", codegen-units = 16`, compiled bytes stored as plain UTF-8 hex in `body.hex`) reproduces:

- **Extent:** exact `32 / 32 B`, `LSDA = None`
- **Raw byte equality:** **`32 / 32 B` (`100.00%`)**
- **Non-relocation equality:** **`32 / 32 B` (`100.00%`)**, `0` relocations, `relocation_qualified = true`, `raw_equal = true`, `non_relocation_difference_offsets = []`
- **Instruction semantics:** Copies the 32-byte payload `[rsi..rsi+0x20]` into `[rdi+0x08..rdi+0x28]` via two `movups` pairs (`xmm0`, `xmm1`), writes the 64-bit discriminant `0x8000_0000_0000_0013` to `[rdi]`, and returns the sret pointer `rdi` in `rax`.

## Honest Scope & Gates

All crate, type, field, and function names in `harness/src/lib.rs` and `harness/src/main.rs` are clean-room descriptive placeholders grounded in observed ABI/layout (`40 B` `#[repr(u64)]` tagged enum with `0x8000_0000_0000_0013` discriminant and `32 B` payload) and static `LEA` callback edges into `withdraw::withdraw`, not recovered private identifiers. Caller and sink FDEs remain outside this packet. No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`), no existing or pinned file is modified, and no captured binary is executed.

## Offline Verification

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-001-i3908-assets-withdraw-callback-ctor-54a4470
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_assets_withdraw_callback_ctor_54a4470_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
