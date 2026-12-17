# RE-007 · UserState::available_margin in node #115 (partial)

Issue #3916, component `risk`, lane risk-b (denominator growth). Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

# Result

One newly registered offset-aligned window, `node115-risk-available-margin-3beb700`,
the complete FDE `0x3beb700..0x3beb972` (626 B). A clean-room rebuild has the same
extent. 569/626 bytes are raw-equal and 568/570 non-relocation bytes are equal. The two
differing bytes, at offsets 45 and 294, are both the disp8 of the stack slot that holds
the search key (`[rsp+0x58]` in the rebuild, `[rsp+0x10]` in the target). The window is
therefore **not** relocation-qualified and gets no match credit. It adds 626 B to the
measured denominator with partial byte agreement. All 14 relocation fields resolve to
the expected destinations (table below), and two identical rebuilds are required.

# Observations (from the binary)

- `0x3beb700` has no direct `e8` callers. `RE-007-node115-position-summary` already
  records its call to `0x448b800` at `0x3beb901` through slot `0x64e95d8`.
- Arguments: `rdi` user state, `rsi`/`rdx` an `Option<u64>`-shaped asset (tag 1 selects
  the isolated path), `cl` margin requirement, `r8b` leverage cap, `r9` oracle rows,
  stack word store. Returns one `i64` in `rax`.
- Cross path (`tag != 1`): GOT call `0x64e6d20 -> 0x3beb980` with sret, the same user
  state, `edx = 0` and the remaining arguments. Words 0 and 1 of the 32-byte result are used.
- Isolated path: L1Map lookup (BTree descent inlined; deque path calls `0x455cb20`
  directly), a missing position returns 0, the 64-byte position is copied whole with four
  xmm moves, `asset % 10000` indexes 96-byte oracle rows (word at +0x20) with a bounds
  panic at `oracle.rs:433:18`, then `0x448b800` is called; result tag 0 panics with
  `internal error: entered unreachable code` at `user_state.rs:89:60`; words at +8 and
  +40 are used.
- Both paths: `test rcx; js` to the `Result::unwrap()` failure at `qtys/mod.rs:847:1`, then
  `sub` with a fall-through overflow block that saturates and reports through slot
  `0x64e4ea8 -> 0x4524e40` with `impl_ntl.rs:70:1`.

| Offset | Kind | Linked | Destination |
| --- | --- | --- | --- |
| 209 | GOTPCREL | 0x64e6d20 | 0x3beb980 cross-margin fold (rebuild uses a stand-in body) |
| 269 | PC32 | 0x64765a0 | Location `l1/src/qtys/impl_ntl.rs:70:1` |
| 281 | GOTPCREL | 0x64e4ea8 | 0x4524e40 saturation report |
| 307 | PLT32 | 0x455cb20 | VecDeque binary_search_by (registered elsewhere) |
| 515 | GOTPCREL | 0x64e95d8 | 0x448b800 position margin summary |
| 551, 588 | PC32 | 0x7bc44d, 0x7bad6b | unwrap and unreachable message literals (text compared) |
| 558 | PC32 | 0x6478138 | Debug vtable of the unwrap error (contents not compared) |
| 565, 595, 613 | PC32 | 0x6476588, 0x6476570, 0x6476558 | `qtys/mod.rs:847:1`, `user_state.rs:89:60`, `oracle.rs:433:18` |
| 581, 606, 622 | GOTPCREL | 0x64df6a0, 0x64df730, 0x64df620 | 0x1680c30 unwrap_failed, 0x1680e60 panic, 0x1680cbf panic_bounds_check |

# Reconstruction (inference)

[`src/node115-risk-available-margin`](../../../src/node115-risk-available-margin/) builds the
existing clearinghouse modules plus `am.rs` with `rustc 1.95.0 --crate-type=lib -C opt-level=3
-C overflow-checks=on -C codegen-units=16 --emit=obj --out-dir`. Shape choices that the
instruction stream supports:

- `L1Map::get` is `#[inline]`; with 16 codegen units the std `binary_search_by` instance stays
  out of line, and its size equals the `0x455cb20` FDE (checked by the verifier).
- `position_summary::Position` now derives `Clone, Copy`, which yields the whole 64-byte
  copy. The summary body is unchanged: the three packets that build that file were rerun and
  only their recorded source digest changed (their offline logs show the rerun).
- The Ntl subtraction is written with `overflowing_sub`, which gives the fall-through
  overflow block of the target; the report reuses `position_summary::report_saturation`
  (the same slot that `0x448b800` uses).

Names (`available_margin`, `cross_summary`, `Oracle`, `Row`) are inferred. The Option-shaped
asset argument, the 32-byte cross result and the oracle row layout are layout facts; their
original type names are unknown.

# Unknowns and limits

- The stack slot of the key (two bytes) is not reproduced. Several equivalent key and copy
  shapes were tried without closing it; none is logged as a measurement.
- `0x3beb980` (994 B) and the PositionRiskRecord fold `0x3bebd70` (898 B) are not compared;
  the stand-in only fixes the call signature.
- Panic locations, strings and slots are linked separately; data placement, unwind identity
  and full risk identity remain open.

# Reproduce

```sh
python3 research/work-items/RE-007-node115-risk-available-margin/verify.py            # committed body vs target, no rustc
python3 research/work-items/RE-007-node115-risk-available-margin/verify.py --rebuild  # needs rustc 1.95.0
python3 -m unittest tests.test_risk_available_margin_115 -v
python3 research/work-items/RE-007-node115-risk-available-margin/register.py          # idempotent
```

[offline.log](offline.log) holds the commands and outputs. Change types: non-ui.
