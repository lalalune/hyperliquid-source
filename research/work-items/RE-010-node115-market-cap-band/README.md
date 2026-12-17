# RE-010 #3914 · l1-shared market-cap band 0x38bcaa0 (partial, layout residual)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
FDE `0x38bcaa0..0x38bcb74` (212 B + 12 B int3 padding), listed as `hyperliquidity_market_cap_band`
in `../RE-010-node115-l1-shared-closure/records.json`. Run `bash research/work-items/RE-010-node115-market-cap-band/replay.sh`
from the repository root; `offline.log` is its output. Only source-built code runs.

## Observations (bytes)

- Arguments rdi, rsi, rdx, result in al. rdi is multiplied by `0xaae60` (700,000). On overflow the
  code loads `u64::MAX` and still multiplies by 100, which must overflow, so it returns 0. Otherwise it multiplies by 100,
  and again returns 0 on overflow. rsi is treated the same way with `0x13d620` (1,300,000) and 100.
- The result is `rdx >= rdi*700000*100 && rdx <= rsi*1300000*100`.
- On the non-overflow path, after computing the result, the code reads the dword at `0x64f01d8`. When it is nonzero, it calls
  GOT slot `0x64df9f0` (RELATIVE `0x5c87d50`) with `esi=1`, `rdi=0x64f01d8`, an env holding `0x64f01c0`,
  vtable `0x63fe250` and Location `0x63fe278` (`library/std/src/sync/once.rs` 219:20, file string `0x44e31f`).
- The vtable has no drop, size 8, align 8 and entries `0x1568980` / `0x155fd80`. Both bodies read the poison byte, take the fn pointer
  stored in the first word of the cell, call it and store 24 bytes. They are already registered as
  `node115-btree-once-w12-1568980` and `-155fd80` (foundation, std `call_once_force` closure).
- `0x64f01c0` is in `.data` with RELATIVE `0x1568de0` (init fn) in its first word.

## Inferences

- The callee is `std::sync::LazyLock<T, fn() -> T>::force` on a crate-private static (`call_once_force`, futex
  `Once` with COMPLETE = 0 at +0x18, 24-byte `T`). Its value is discarded. The init fn prologue writes `{0, 1, 0}` (an empty
  `String`/`Vec`) before calling std, so `T` is probably a `String`. The name and meaning of the static are **unknown**.
- `probe.rs` reproduces the semantics. It also fixes the argument order lo, hi, cap. `src/l1-shared` `market_cap_in_band(cap, lo, hi)`
  agrees on the result but omits the LazyLock side effect. That gap is real but only matters before first initialization.

## Results

| Build | Size | Raw-equal | Outside relocations |
| --- | ---: | ---: | --- |
| `rustc 1.95.0 -C opt-level=3 -C overflow-checks=yes` object | 188 | prefix 14 | different block order |
| same optimized IR, **only** the Once fast-path `!prof` (expected 2000:1) removed, `llc-22 -O3` | 212 | 188/212 | **0 bytes differ** |

The six relocation fields of the second build resolve to the target destinations: Once word ×2, static, vtable,
Location and the `Once::call` GOT slot. All other instructions, registers and branch encodings agree. The only difference
in the direct build is block placement. The target places the Once slow path right after `ret` and the two overflow arms last,
with rel32 jumps. The rustc MIR cold-block analysis of `call_once_force` emits `llvm.expect(true)` on `is_completed`.
This ties with the `unlikely` 1:2000 on the overflow arms, so they are placed first.

## Negative results (none reproduce 212 B)

Source shapes: let-else, nested if-let, tuple match, `?` closure, Option helper, `unwrap_or(u64::MAX)`,
`hint::cold_path` on the overflow arms, deref instead of `force`, force before the compare.
Flags: panic=abort, debuginfo 1/2, target-cpu v2/v3, codegen-units 1/16/256, incremental, crt-static,
debug-assertions, overflow-checks=no, opt-level 2/s, thin/fat LTO binaries, a two-module crate, `-Zshare-generics=y`,
`-Zinline-mir=no`, `-Zmir-opt-level=1`, `-likely/-unlikely-branch-weight` 3:2, 2:1, 4:1, 16:1, 64:1 and 128:1.

## Limits

This is **not** a source-built byte match. The IR edit is a layout hypothesis. Possible causes include PGO or a different build
of the generic instance, but none is established. Registration in `research/byte-windows.json` is withheld.
`llc-22` is LLVM 22.1.8; the LLVM in rustc is 22.1.2. The static, its init fn `0x1568de0` and the callers of `0x38bcaa0` are not analysed here.
No gate claim. Next: find a source or build setting that drops the `call_once_force` cold-block weight, or test
the PGO hypothesis on other functions with cold calls.
