# RE-009 · ABCI state restore height verification and post-restore reset (`0x3c12800..0x3c12af5`)

- **Target binary**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `abci` (`l1/src/abci/state.rs:76..82`), GitHub issue #3923.
- **Coordinate system**: ELF virtual addresses inside `.text` indexed by `work/index/node-115-fde.tsv` (FDE `0x1243300`).
- **Bounded question**: Can independently authored Rust under `rustc 1.95.0` reproduce the complete 757-byte `state_restore_height_verify` FDE (`0x3c12800..0x3c12af5`), including its `LazyLock` cold path, `Option::unwrap()`, `Result::unwrap()`, `assert_eq!`, post-restore field resets, and all unwind cleanup paths, closing 1 of the 21 remaining open diagnostic FDEs in the 41-FDE `l1/src/abci/*.rs` diagnostic subset?

| Function | #115 half-open `.text` FDE | Instructions | Bytes equal before relocation | Equal outside RELA fields | RELA fields |
| --- | --- | ---: | ---: | ---: | ---: |
| `state_restore_height_verify` | `0x3c12800..0x3c12af5` | 182 | 630 / 757 | 625 / 625 | 33 |

This adds 1 first-party relocation-qualified `abci` window (`757 B`, `625/625` non-relocation bytes equal, zero relaxations), moving the 41-FDE diagnostic subset from 20/41 (`11,809 B`) to **21/41 (`12,566 B`)**. The remaining 20 diagnostic FDEs cover `76,664 B`. No component acceptance gate is advanced by this bounded batch alone.

## Observed binary facts

1. **Lazy config initialization (`0x3c12814..0x3c12822`, cold path `0x3c129a1..0x3c129d9`)**: reads the 32-bit `Once` state word at `0x64f01d8` (`0x64f01c0 + 24`, initial value `3`). When nonzero, invokes `std::sys::sync::once::futex::Once::call` (`0x64df9f0 -> 0x5c87d50`) with base `0x64f01c0` (initializer `0x1568de0`), vtable `0x63fe250` (`[0x1568980, 0x155fd80]`), and `Location` `0x63fe278` (`once.rs:219:20`).
2. **Checkpoint discovery and unwrap (`0x3c12822..0x3c1286a`, panic `0x3c129de`)**: moves `height` (`[rbx+0x18]`) into `r15` and `[rsp+0x50]` and `dir: String` (`[rbx..rbx+0x18]`) into `[rsp+0x20..0x38]`, then calls `0x4468c20(sret=rsp, &dir, height)`. Tests the `RawVec` capacity niche (`neg rax; jo 0x3c129de`) and panics via `core::option::unwrap_failed` (`0x64df830 -> 0x1680c10`) with `Location` `0x6476750` (`state.rs:76:77`).
3. **Tag resolution and loader handoff (`0x3c1286b..0x3c128c9`, panic `0x3c129ed`)**: passes `&"abci_state"` (`0x6476768 -> 0x7bb4f8`, len `10`) to `0x38dbd80`, hands the resulting `&str`, unwrapped 32-byte found checkpoint, and 48-byte `LoadContext` (`r14`) to `0x64e9628 -> 0x3c13520` (`state_loader_handoff_tag_1`). Tests `cmp rax, 1; je 0x3c129ed` (`Result::unwrap` via `0x64df6a0 -> 0x1680c30` with `"called \`Result::unwrap()\` on an \`Err\` value"` at `0x7bc44d`, `anyhow::Error` Debug vtable `0x6478118`, and `Location` `0x6476778` `state.rs:79:100`), then immediately frees the resolved tag `String` before checking height.
4. **Height assertion (`0x3c128ca..0x3c128dc`, panic `0x3c12a16`)**: loads `[r12 + 0x28]`, spills to `[rsp + 0x58]`, compares against `r15`, and on inequality calls `core::panicking::assert_failed::<u64, u64>` (`0x64e1e68 -> 0x167bbeb`) with `Location` `0x6476790` (`state.rs:82:21`).
5. **Post-restore state resets (`0x3c128dd..0x3c12977`)**:
   - `[r12 + 0x10] = height`
   - `[r12 + 0x18] = [r12 + 0x18].saturating_add(1)` (`inc rax; mov rcx, -1; cmovne rcx, rax`)
   - `t = [r12 + 0x30]`; `[r12 + 0x20] = t`; `[r12 + 0x10e8] = 0` (scheduled freeze height)
   - `[r12 + 0xdf0] = t`; calls `0x420b9c0(r12 + 0xd88, t)` and `0x64e4f08 -> 0x3c374e0(r12 + 0xd88)`
   - reloads `t2 = [r12 + 0x30]`; `[r12 + 0xef8] = t2`; calls `0x420b900(r12 + 0xed8, t2)`
   - calls `0x64e4f10 -> 0x3bec320(r12 + 0x40c0)`
   - clears `word [r12 + 0x3e28] = 0` (`lhvt` seal), `word [r12 + 0x3ee0] = 0` (`advt` seal), sets `byte [r12 + 0x39b0] = 2`.
6. **Normal return & unwind cleanup (`0x3c12978..0x3c12af5`)**: drops `dir` (`[rsp+0x20]`) and returns `r12` (`Box<AbciState>`, size `0x42c8` from `0x3d13b10`). All 7 landing pads match exact ownership transitions (`dir`, `ctx` via `0x3d13a40`, `found`, `tag`, `anyhow::Error` inlined drop, `Box<AbciState>` via `0x3d13b10`, `_Unwind_Resume`, and `panic_in_cleanup`).

## Separated inferences and limits

- Struct field names (`RestoreRequest`, `FoundCheckpoint`, `LoadContext`, `c_staking`, `sub_ed8`, `sub_40c0`, `lhvt_seal`, `advt_seal`, `POST_RESTORE_MARKER`) are local names grounded in observed offsets and prior `RE-008`/`RE-009` packets.
- The probe uses `rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=1` (with crate-scoped `RUSTC_BOOTSTRAP=bridge` + `-Zshare-generics=yes` on the `bridge` boundary rlib). No custom LLVM tuning flags, byte transplantation, or binary patching are used.
- The semantic role of the lazy initializer `0x1568de0`, the exact meaning of `[S + 0x39b0] = 2`, and the bodies of the external callees (`0x4468c20`, `0x38dbd80`, `0x420b9c0`, `0x3c374e0`, `0x420b900`, `0x3bec320`, `0x3d13b10`, `0x3d13a40`) are outside this window and remain open.

## Negative and corruption controls

1. **`deferred_tag_drop` semantic counterexample**: removing `drop(tag)` before `assert_eq!` alters the compiled extent to `738 B` (`33` relocations, SHA-256 `9a7a7930b28a7a2456fb2a6bd4af6b25279a7433a32f63fe2e99bd0932d3c277`) and is rejected as an extent mismatch.
2. **Opcode mutation control**: flipping a non-relocation byte is rejected by `byte_progress.compare`.
3. **Destination mutation control**: mutating a relocation displacement passes the relocation mask and is detected by independent destination readback.
4. **Relocation omission control** (`tests/test_abci_i3923_restore_height_verify_115.py`): dropping a relocation entry fails qualification.

## Reproduction

```sh
p=research/work-items/RE-009-i3923-state-restore-height-verify
PYTHONDONTWRITEBYTECODE=1 python3 "$p/restore.py" --out work/i3923/target/p1
PYTHONDONTWRITEBYTECODE=1 python3 "$p/restore.py" --verify-only
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_abci_i3923_restore_height_verify_115.py
CARGO_TARGET_DIR=work/i3923/target/abci cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_restore_verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
