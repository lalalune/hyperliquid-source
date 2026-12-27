# RE-001-i3908-assets-withdraw-callback-ctor-2bdd230

Static binary witness and clean-room `rustc 1.95.0` reconstruction for node `#115` FDE `0x2bdd230..0x2bdd250` (`32 B`), the `assets` (`#3908`, cross-ref `#3912`) withdraw callback tagged-enum constructor primary instance (callback passed into registered `node115-fp-i3908-b7-assets-2a80930` `withdraw::withdraw` at `0x2a80930` from caller FDE `#38013` `0x2c46270..0x2c472b3` via `LEA` at `0x2c47120`).

## Target Identity & Provenance

- **Binary:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x2bdd230..0x2bdd250` (`32 B`, file offset `0x2bdc230`)
- **Unwind metadata:** FDE index `37794`, FDE VA `0xd857e4`, `CIE 0xca6ed8`, `LSDA = None`
- **Target body SHA-256:** `5c353d9ad5b84909bae6ad6a3171f7916d1bee8904a0badef7f310432159c869`
- **Call & reference provenance (`0` direct `E8`, `0` tail `E9`, `0` `.rela.dyn` slots, `1` `LEA` function-pointer site(s)):**
  - `0x2c47120` (`lea rax, [rip + disp32]`) inside FDE `#38013` (`0x2c46270..0x2c472b3`), storing the callback pointer to `[rsp]` before `call 0x2a80930` (`0x2c47148` -> FDE `#35506` `0x2a80930..0x2a80bb5`, registered `node115-fp-i3908-b7-assets-2a80930`)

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
p=research/work-items/RE-001-i3908-assets-withdraw-callback-ctor-2bdd230
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_assets_withdraw_callback_ctor_2bdd230_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
