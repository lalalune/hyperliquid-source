# RE-009 · ABCI periodic state save, link handoff, and `"linked abci state"` logging (3 monomorphizations, 3,928 B)

- **Target binary**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `abci` (`l1/src/abci/state.rs:201`), GitHub issue #3923.
- **Coordinate system**: ELF virtual addresses inside `.text` indexed by `work/index/node-115-fde.tsv` (FDEs `0x10ef86c`, `0x1352f1c`, `0x1352f70`).
- **Bounded question**: Can independently authored Rust under `rustc 1.95.0` reproduce all three complete monomorphizations carrying `l1/src/abci/state.rs:201:9` / `201:32` (`0x22ed1f0`, `0x5485a60`, `0x5485f80`, totaling `3,928 B`), closing 3 more of the 20 remaining open diagnostic FDEs in the 41-FDE `l1/src/abci/*.rs` diagnostic subset?

| Function | #115 half-open `.text` FDE | Profile | Instructions | Raw-equal before reloc | Equal outside RELA fields | RELA fields |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `state_save_and_link_live` | `0x22ed1f0..0x22ed70a` | `cgu=1` | 253 | 1,148 / 1,306 | 1,138 / 1,138 | 42 |
| `state_save_and_link_slow_1` | `0x5485a60..0x5485f7f` | `cgu=8` | 255 | 1,153 / 1,311 | 1,143 / 1,143 | 42 |
| `state_save_and_link_slow_2` | `0x5485f80..0x548649f` | `cgu=8` | 255 | 1,154 / 1,311 | 1,143 / 1,143 | 42 |
| **Total (3 FDEs)** | — | — | **763** | **3,455 / 3,928** | **3,424 / 3,424** | **126** |

This adds 3 first-party relocation-qualified `abci` windows (`+3,928 B`, `3,424/3,424` non-relocation bytes equal, zero relaxations, zero custom LLVM tuning flags), moving the 41-FDE diagnostic subset from 21/41 (`12,566 B`) to **24/41 (`16,494 B`)**. The remaining 17 diagnostic FDEs cover `72,736 B`. No component acceptance gate is advanced by this bounded batch alone.

## Observed binary facts

1. **Corrected role attribution**: Earlier diagnostic tables (`RE-009-node115-abci-checkpoint-execution/ranges.tsv`) labeled these three FDEs `state_freeze_height_guard_*` because the `.rodata` string `"assertion failed: freeze_height..."` immediately follows `"linked abci state"` at `0x5eadc8`/`0x929b03`. Full instruction-level reconstruction establishes their actual behavior: periodic state save, directory creation with `.unwrap()`, best-effort link to `"abci_state"`, and structured `"linked abci state"` `WARN` logging.
2. **Height read and path construction (`+0x27..+0x80`)**: reads `height = (*state).height` (`[rax + 0x28]`), calls `0x64e4f30 -> 0x38d8240` (`periodic_fln_and_dir(height) -> (String, String)`), and resolves `"abci_state"` (`0x642d328 -> 0x5eada8` in live, `0x64aa220 -> 0x929ae3` in slow copies) via `0x2c7d5f0` (live) / `0x5942870` (slow).
3. **Scoped inner save closure (`+0x85..+0x109`)**: initializes a scoped `u64` slot to `0`, invokes the inner save closure (`0x26a23d0` live, `0x4e49960` slow 1, `0x4e45a30` slow 2) with `mode = 1`, and unpacks its 56-byte return value `SaveLinkResult { primary: String, inner: SaveLinkInner { secondary: String, meta: u64 } }`. Because the `slot` lifetime ends immediately after the call, stack coloring merges `[rsp + 0xc0]` with the later log message and `LazyLock` cold-path temporary.
4. **Directory ensure (`.unwrap()`) and best-effort link (`+0x111..+0x15a`)**: calls `0x64e09e0 -> 0x1505a50(&periodic_dir)` passing `Location` `state.rs:201:9` (`0x642d338` / `0x64aa230`) and panics on `Err` via `core::result::unwrap_failed` (`0x64df6a0 -> 0x1680c30`) with `state.rs:201:32` (`0x642d350` / `0x64aa248`). Then calls `0x64e4f38 -> 0x38d7f20(&periodic_fln, &fln)` and silently drops any returned `anyhow::Error` via inlined vtable drop (`mov rcx, [rax]; mov rdi, rax; call [rcx]`).
5. **Structured warning and return (`+0x15c..+0x3a8`)**: inside a lexical scope, constructs `FormattedTime` from `0x64e0990 -> 0x1629690` (`"%Y-%m-%dT%H:%M:%S%.3fZ"`), loads `*LAZY_LABEL` (`0x64f0190`/`0x64f0198`/`0x64f01a8`, `Once` init `0x15689d0`, `once.rs:219:20`), logs format template `0x448ef9` (`"{} WARN >>> {} @@ {} @@ [desc: {:?}] @ [periodic_fln: {:?}] @ [fln: {:?}] @ [height: {:?}]\n\n"`) via `0x64e0ae8 -> 0x5c9b830`, drops `FormattedTime`, writes `SaveLinkResult` to `sret` (`r15`), drops `fln`, `periodic_dir`, and `periodic_fln`, and returns `r15`.
6. **Live vs slow 5-byte delta**: the `cgu=1` (`1,306 B`) and `cgu=8` (`1,311 B`) profiles of the exact same Rust source reproduce both the live `test rsi, rsi; jle` (`0x22ed1f0`) and slow `cmp rsi, r12; je; test rsi, rsi; je` (`0x5485a60`/`0x5485f80`) niche checks on `FormattedTime`'s cached `Option<(String, u64)>` field, with source bytes stored once in `bodies.bin` for the shared `1,311 B` slow specialization.

## Separated inferences and limits

- Local type/helper names (`SaveLinkResult`, `SaveLinkInner`, `periodic_fln_and_dir`, `run_save_closure`, `ensure_dir_exists`, `link_file`, `FormattedTime`, `NodeLabel`) reflect observed ABI layouts and call roles.
- The 35-byte message literal (`0x23`) in native `.rodata` starts with `"linked abci state"`; the probe matches the exact 35-byte length and checks the verified 17-byte prefix against `0x5eadc8` and `0x929b03`.
- The bodies of the external callees (`0x38d8240`, `0x2c7d5f0`, `0x5942870`, `0x26a23d0`, `0x4e49960`, `0x4e45a30`, `0x1505a50`, `0x38d7f20`, `0x5c9b830`) and the lazy label initializer `0x15689d0` remain outside these three windows.

## Negative and corruption controls

1. **`unscoped_slot` semantic counterexample**: moving `let mut slot = 0u64;` out of the inner closure scope prevents stack-slot reuse at `[rsp + 0xc0]` and yields `1,321 B` (`42` relocations, SHA-256 `002144f344426e6502a4b7a7dbd2bb0455ccc66d2a26fe40794001a625f9becf`), rejected as an extent mismatch.
2. **Opcode mutation controls**: flipping a non-relocation byte in each of the 3 FDEs is rejected by `byte_progress.compare`.
3. **Destination mutation controls**: mutating a relocation displacement in each of the 3 FDEs is detected by independent destination readback.
4. **Relocation omission controls** (`tests/test_abci_i3923_save_and_link_115.py`): dropping a relocation entry fails qualification for all 3 FDEs.

## Reproduction

```sh
p=research/work-items/RE-009-i3923-state-save-and-link
PYTHONDONTWRITEBYTECODE=1 python3 "$p/save_link.py" --out work/i3923/target/p1
PYTHONDONTWRITEBYTECODE=1 python3 "$p/save_link.py" --verify-only
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_abci_i3923_save_and_link_115.py
CARGO_TARGET_DIR=work/i3923/target/abci cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_save_and_link
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
