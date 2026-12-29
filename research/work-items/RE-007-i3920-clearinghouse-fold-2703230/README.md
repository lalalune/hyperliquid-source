# RE-007-i3920-clearinghouse-fold-2703230

Part of #3920. No gate change.

## Scope & Verified Result

Clean-room `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO reconstruction of Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) function `0x2703230..0x27039e1` (`vec::IntoIter<Order>::fold` clearinghouse batch collect, `dex-registry`), superseding the unmatched `1,974` B `extent-mismatch` candidate in `research/work-items/RE-005-node115-clearinghouse-fold` (preserved verbatim in `prior_candidate` inside `research/byte-windows/dex-registry-clearinghouse-fold.json`).

This packet also verifies and registers `.eh_frame`/LSDA unwind records for the two remaining open `dex-registry` unwinds (`0x25d5950` and `0x50bb630`, 599 B each, compiled by the existing `research/work-items/RE-007-i3920-vote-number-text` packet).

| Metric | Prior (`RE-005`) | New (`RE-007`) |
| --- | ---: | ---: |
| Target extent (`0x2703230..0x27039e1`) | 1,969 B | 1,969 B |
| Rebuilt extent | 1,974 B (`extent-mismatch`, +5 B) | **1,969 B (+0 B)** |
| Non-relocation byte diffs | unmatched | **0** (`1,869 / 1,869` non-relocation bytes equal; `1,874 / 1,969` raw-equal bytes; `100` relocation bytes across 25 fields) |
| Relocations (unlinked `00000000` placeholders in `bodies.bin`) | n/a | **25** (zero target bytes patched into `bodies.bin`; 2 destinations predicted from dynamic/PLT symbol identity, 23 statically resolved from internal `#115` targets, recorded as `resolution: target_filled` in `records.json`) |
| `.eh_frame` FDE / `.gcc_except_table` LSDA | unverified | **`equal`** (`7e10f333833dc0bf`, FDE 84 B, LSDA 81 B, 12 call sites) |
| Dual clean offline rebuild (`pass A == pass B`) | n/a | **`bcd33fb898a1cdb00fad50104d622f0ef4a9923dae519a1d939d36d412f8f48e`** |
| Custom LLVM flags | none | **none** (`-C opt-level=3 -C overflow-checks=yes -C symbol-mangling-version=v0 -C lto=thin`) |

### `dex-registry` Open Unwind Closures

| Address | Extent | Result | Compiled Digest | Target Digest | FDE / LSDA | Notes |
| --- | ---: | --- | --- | --- | --- | --- |
| `0x2703230` | 1,969 B | `equal` | `7e10f333833dc0bf` | `7e10f333833dc0bf` | 84 B / 81 B | Byte-identical CIE, CFA, and 12-site LSDA |
| `0x25d5950` | 599 B | `padding` | `d1c3f67f609d7371` | `639fc80986942bbf` | 60 B / 16 B | Byte-identical CIE, LSDA, and CFA instructions; 4 trailing `DW_CFA_nop` object-alignment bytes (`RE-007-i3920-vote-number-text`) |
| `0x50bb630` | 599 B | `padding` | `d1c3f67f609d7371` | `639fc80986942bbf` | 60 B / 16 B | Byte-identical CIE, LSDA, and CFA instructions; 4 trailing `DW_CFA_nop` object-alignment bytes (`RE-007-i3920-vote-number-text`) |

## Root Cause of the Prior +5 B Extent Mismatch

1. **Flag predicate ordering**: Checking `order.kind.c == 2 && order.kind.a == Side::A` (rather than the reversed conjunction) matches the target register assignment (`r8d`/`rdi`/`r14d`/`rbp`).
2. **`Done` layout and drop outline**: `Done` is 88 B (`fills` at `+0x00`, 32 B 2-variant `Book` enum with niche and out-of-line `Drop`, `v` at `+0x38`, `flag` at `+0x51`), keeping `drop_in_place::<Done>` out-of-line (`e8=8`, `ff=11`) and matching exact stack slots (`[rsp+0x210..0x270]`).
3. **ThinLTO Stage-1 / Stage-2 boundary**: Wrapping `handle`/`get_block`/`fee2` in `mod wrap`, keeping `Extra`'s slice clone helper non-`#[inline]` in `extra.rs` (preserving separate `handle_error` and `panic_const_add_overflow` landing pads and `[rsp+0xd0]` stack coloring with `sub rsp, 0x288`), and using `.map(...).inspect(|_| ())` yields the exact 1,969 B body, 381 instructions, 25 relocations, and byte-identical 84 B FDE / 81 B LSDA with zero custom LLVM flags.

## Relocation Verification (`0x2703230`)

`bodies.bin` retains unlinked `00000000` object placeholders in all 25 masked 4-byte relocation slots (zero target bytes patched into `bodies.bin`). Every relocation offset, width (4 B), ELF type, addend, and statically decoded target in read-only `artifacts/node/115/hl-node` is verified (`2` destinations predicted directly from dynamic/PLT symbol identity; `23` destinations statically resolved from internal `#115` `.text`/`.got`/`.rodata`/`.data.rel.ro` targets and recorded as `resolution: target_filled` in `records.json`):

| Offset | Type | Addend | `#115` Target | Section | Resolution | Static Target Detail |
| --- | ---: | ---: | --- | --- | --- | --- |
| `+0x185` | 9 | `-4` | `0x64df480` | `.got` | `target_filled` | `0x6355830` |
| `+0x1a2` | 9 | `-4` | `0x64df508` | `.got` | `predicted` | `memcpy` |
| `+0x31b` | 4 | `-4` | `0x2c6a640` | `.text` | `target_filled` | `FDE 1834B` |
| `+0x3d5` | 2 | `-4` | `0x6487460` | `.data.rel.ro` | `target_filled` | `l1/src/qtys/mod.rs` |
| `+0x3db` | 9 | `-4` | `0x64e4ea8` | `.got` | `target_filled` | `0x4524e40` |
| `+0x4a1` | 4 | `-4` | `0x2c2e060` | `.text` | `target_filled` | `FDE 464B` |
| `+0x4fd` | 4 | `-4` | `0x44e0810` | `.text` | `target_filled` | `FDE 842B` |
| `+0x51a` | 4 | `-4` | `0x2d3abc0` | `.text` | `target_filled` | `FDE 743B` |
| `+0x527` | 4 | `-4` | `0x2775db0` | `.text` | `target_filled` | `FDE 584B` |
| `+0x67b` | 2 | `-4` | `0x6487460` | `.data.rel.ro` | `target_filled` | `l1/src/qtys/mod.rs` |
| `+0x681` | 9 | `-4` | `0x64e4ea8` | `.got` | `target_filled` | `0x4524e40` |
| `+0x6d1` | 9 | `-4` | `0x64df4a0` | `.got` | `target_filled` | `0x635de30` |
| `+0x6ea` | 2 | `-4` | `0x643a6a8` | `.data.rel.ro` | `target_filled` | `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src` |
| `+0x6f0` | 9 | `-4` | `0x64df520` | `.got` | `target_filled` | `0x1681da0` |
| `+0x703` | 2 | `-4` | `0x7d3212` | `.rodata` | `target_filled` | `called `Result::unwrap()` on an `Err` value00010` |
| `+0x70a` | 2 | `-4` | `0x648c5f8` | `.data.rel.ro` | `target_filled` | `.data.rel.ro` |
| `+0x711` | 2 | `-4` | `0x648b990` | `.data.rel.ro` | `target_filled` | `l1/src/dex_registry/clearinghouses.rs` |
| `+0x724` | 9 | `-4` | `0x64df6a0` | `.got` | `target_filled` | `0x1680c30` |
| `+0x734` | 9 | `-4` | `0x64df498` | `.got` | `target_filled` | `0x141e264` |
| `+0x74a` | 4 | `-4` | `0x44e0810` | `.text` | `target_filled` | `FDE 842B` |
| `+0x752` | 9 | `-4` | `0x64df4c0` | `.got` | `target_filled` | `0x1680cab` |
| `+0x764` | 4 | `-4` | `0x2775db0` | `.text` | `target_filled` | `FDE 584B` |
| `+0x76c` | 9 | `-4` | `0x64df4c0` | `.got` | `target_filled` | `0x1680cab` |
| `+0x7a5` | 9 | `-4` | `0x64df4a0` | `.got` | `target_filled` | `0x635de30` |
| `+0x7ad` | 4 | `-4` | `0x63f0a50` | `.plt` | `predicted` | `.plt` |

## Provenance & Licensing

- All Rust source files (`src/ev.rs`, `src/dec.rs`, `src/qtys.rs`, `src/extra.rs`, `src/l1.rs`, `src/app.rs`) and verification scripts (`verify.py`) are clean-room first-party works under the repository MIT license; no target bytes were copied and no unlicensed third-party source was consulted.
- `src/jem.rs` is the minimal `tikv-jemallocator` `GlobalAlloc` shim (MIT / Apache-2.0) reused from `research/work-items/RE-007-i3920-vote-number-text/src/jem.rs`.
- `artifacts/node/115/hl-node` was opened strictly read-only for static ELF inspection and never executed.

## Reproduction (100% Offline)

```bash
.venv/bin/python3 -B research/work-items/RE-007-i3920-clearinghouse-fold-2703230/verify.py --rebuild --check --self-test
(cd research/work-items/RE-007-i3920-clearinghouse-fold-2703230 && sha256sum -c MANIFEST.sha256)
```
