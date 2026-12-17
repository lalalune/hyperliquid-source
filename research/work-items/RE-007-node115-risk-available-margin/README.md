# RE-007 · UserState::available_margin and three sibling folds in node #115 (partial)

Issue #3916, component `risk`, lane risk-b (denominator growth). Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

> **Superseded in part.** [RE-007-node115-margin-folds](../RE-007-node115-margin-folds/README.md)
> matches `0x3beb390`, `0x3beb700` and `0x3beb980` outside relocations and now backs their
> registered windows. The results below are this packet's own, earlier ones. `0x3bebd70` is still
> registered from here. Do not rerun `register.py`: it would restore the old windows.

# Result

One newly registered offset-aligned window, `node115-risk-available-margin-3beb700`,
the complete FDE `0x3beb700..0x3beb972` (626 B). A clean-room rebuild has the same
extent. 569/626 bytes are raw-equal and 568/570 non-relocation bytes are equal. The two
differing bytes, at offsets 45 and 294, are both the disp8 of the stack slot that holds
the search key (`[rsp+0x58]` in the rebuild, `[rsp+0x10]` in the target). The window is
therefore **not** relocation-qualified and gets no match credit. It adds 626 B to the
measured denominator with partial byte agreement.

A second newly registered window, `node115-risk-available-margin-cross-3beb980`, is the
complete FDE `0x3beb980..0x3bebd62` (994 B) of the cross-margin fold that `0x3beb700`
calls through the GOT. It is an **extent mismatch**: the rebuilt `cross_summary` is
1479 B. No byte comparison is made and no credit is claimed; it adds 994 B to the measured
denominator.

A third newly registered window, `node115-risk-available-margin-deficits-3beb390`, is the
complete FDE `0x3beb390..0x3beb700` (880 B) of the function just before `0x3beb700` that lists
negative available margins. It is also an **extent mismatch** (rebuilt `margin_deficits`
1384 B) with the same cause, and adds 880 B to the measured denominator without credit.

A fourth newly registered window, `node115-risk-available-margin-shortfall-3bebd70`, is the
complete FDE `0x3bebd70..0x3bec0f2` (898 B) of the initial-margin shortfall fold. It is an
**extent mismatch** as well (rebuilt `initial_shortfall` 1447 B, same cause) and adds 898 B
without credit. The four windows add 3398 B to the measured denominator; none is credited. All 14 relocation fields resolve to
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
| 209 | GOTPCREL | 0x64e6d20 | 0x3beb980 cross-margin fold (window 2) |
| 269 | PC32 | 0x64765a0 | Location `l1/src/qtys/impl_ntl.rs:70:1` |
| 281 | GOTPCREL | 0x64e4ea8 | 0x4524e40 saturation report |
| 307 | PLT32 | 0x455cb20 | VecDeque binary_search_by (registered elsewhere) |
| 515 | GOTPCREL | 0x64e95d8 | 0x448b800 position margin summary |
| 551, 588 | PC32 | 0x7bc44d, 0x7bad6b | unwrap and unreachable message literals (text compared) |
| 558 | PC32 | 0x6478138 | Debug vtable of the unwrap error (contents not compared) |
| 565, 595, 613 | PC32 | 0x6476588, 0x6476570, 0x6476558 | `qtys/mod.rs:847:1`, `user_state.rs:89:60`, `oracle.rs:433:18` |
| 581, 606, 622 | GOTPCREL | 0x64df6a0, 0x64df730, 0x64df620 | 0x1680c30 unwrap_failed, 0x1680e60 panic, 0x1680cbf panic_bounds_check |

Fold `0x3beb980` (observations; the call scan is in offline.log):

- Seeds result words 0 and 3 from the `i64` at user state `+0x48`; words 1 and 2 start at 0.
- Walks the positions map: the deque arm is inlined, the btree arm calls
  `btree_map::Iter<u64, Position>::next` `0x37c5ba0` directly (one `e8` at `0x3bebb05`).
  That instance is a 548 B FDE with 16 direct callers (node layout: values at 0, parent
  at `0x2c0`, keys at `0x2c8`, len at `0x322`, edges at `0x328`).
- Unless `edx` (all) is set, positions with mode != 0 are skipped. The 64-byte position
  is copied, the oracle row `asset % 10000` is bounds-checked (`oracle.rs:433`), and
  `0x448b800` is called through the GOT. Words 0..2 add the figures and word 3 adds the
  isolated balance, each with a saturating add that reports through `0x4524e40`.

Deficit list `0x3beb390` (observations):

- Arguments: `rdi` sret `Vec`, `rsi` user state, `rdx` a 20-byte value (copied as 16 + 4
  bytes into each element), `cl` requirement, `r8b` cap, `r9` oracle, stack word store.
- Starts an empty `Vec` (cap 0, dangling 8, len 0), calls the fold `0x3beb980` through the GOT
  with `edx = 0`, then repeats the `try_from(..).unwrap()` and saturating subtraction of
  `0x3beb700` inline (report through `0x4524e40`, `impl_ntl.rs:70:1`). A negative result is
  pushed as a 48-byte element with tag 0 at +0 and the value at +0x10.
- Walks the positions (deque arm inlined with 72-byte entries, btree arm `e8` call to
  `0x37c5ba0` at `0x3beb615`), skips positions whose mode is 0, and calls `0x3beb700`
  through the GOT with `Some(asset)`. A negative result is pushed with tag 1, the asset at
  +8 and the value at +0x10. Growth calls `0x43bc3d0` through the GOT.

Shortfall fold `0x3bebd70` (observations):

- Arguments: `rdi` user state, `rsi` oracle (`Vec` of 96-byte rows: pointer +8, length
  +0x10). Called through GOT slot `0x64e7a70` from `0x2c03607` and `0x54f37e7` (both in
  unregistered 622 B functions); no `e8` callers.
- Accumulator starts at the `i64` at state `+0x48`. Per position: price = row
  `asset % 10000` word +0x20 (`oracle.rs:433:18` bounds panic); a negative price or an
  overflowing `price * size` panics with `Option::unwrap()` at `position.rs:204:57` (the
  same expression as `position_summary::summary`); requirement = `|notional| / leverage`
  (the initial-margin arm of `summary`, inlined, with the 32-bit division fast path).
- Cross (mode != 1): `acc + notional` then `- requirement`. Isolated (mode 1): value =
  `notional + balance`; only if value < requirement, `acc + value - requirement`. Additions
  report at `qtys/mod.rs:834:1`, subtractions at `impl_ntl.rs:70:1`, both through
  `0x4524e40`; the single `try_from(requirement).unwrap()` site is shared by both arms
  (`qtys/mod.rs:847:1`).
- Returns `i64::MAX` for an `i64::MIN` total, otherwise `max(0, -total)`.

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
- `cross_summary` is the real fold, not a stand-in. `UserState` is `repr(C)` with the
  positions map, five unknown words and the balance at `+0x48`. Window 1 is unchanged by
  this (same 626 B body, same two differing bytes; verify.py checks both).
- `margin_deficits` returns `Vec<Deficit>` with `Deficit { asset: Option<u64>, value: i64,
  user: [u8; 20] }`. With that source LLVM inlines the `None` path of `available_margin` and
  keeps the `Some` call, the same split as the target. The 20-byte value is probably the user
  address; that name is an inference.
- `initial_shortfall(&UserState, &Oracle) -> i64` repeats the notional expression of
  `summary` and uses one `to_i` helper so both arms share one unwrap site, as in the target.
  The name is an inference.
- The extent mismatches have a located cause: in this single-crate build rustc emits an
  `available_externally` copy of `btree_map::Iter::next` into the fold codegen unit and
  it is inlined there, while the target keeps the call (experiments.py). Building with `-C lto=off`
  keeps the call (fold 937 B, deficit list 804 B, shortfall 806 B) but then `available_margin` changes to 522 B because the
  btree lookup goes out of line, so that build is not used. `-C codegen-units=256` leaves the fold at
  1479 B. Filter and for_each shapes of the loop did not help (1588 B and 1542 B). All of these come from experiments.py, logged in offline.log.
- ThinLTO import narrows it further (experiments.py, run 13). With
  `-C llvm-args=-import-instr-limit=58` the three folds keep the `Iter::next` call and come to
  1001 B, 902 B and 870 B (target 994 B, 880 B and 898 B). But `available_margin` then keeps an
  out-of-line `btree::search::search_tree` call and drops to 552 B. At 59 both are imported
  and inlined again (1479 B, 1384 B, 1447 B and 626 B). One import limit cannot reproduce the
  target, which inlines the lookup but not the iterator step. This points to
  codegen-unit placement, not a flag: the target `Iter::next` instance (0x37c5ba0, 16 call
  sites) must sit where the folds cannot import it, while `search_tree` is local to
  `available_margin`. That is an inference. The flag builds are diagnostics only and give no byte credit.
- The Ntl subtraction is written with `overflowing_sub`, which gives the fall-through
  overflow block of the target; the report reuses `position_summary::report_saturation`
  (the same slot that `0x448b800` uses).

Names (`available_margin`, `cross_summary`, `Oracle`, `Row`) are inferred. The Option-shaped
asset argument, the 32-byte cross result and the oracle row layout are layout facts; their
original type names are unknown.

# Unknowns and limits

- The stack slot of the key (two bytes) is not reproduced. Several equivalent key and copy
  shapes were tried without closing it; none is logged as a measurement.
- `0x3beb980` is registered as an extent mismatch only. How the original build keeps the
  shared `Iter::next` instance out of line (for example a shared generic from another crate)
  is unknown. The deficit list and the shortfall fold are likewise unmatched.
  The 622 B callers of `0x3bebd70` (`0x2c03530`, `0x54f3710`) are not compared.
- Panic locations, strings and slots are linked separately; data placement, unwind identity
  and full risk identity remain open.

# Reproduce

```sh
python3 research/work-items/RE-007-node115-risk-available-margin/verify.py            # committed body vs target, no rustc
python3 research/work-items/RE-007-node115-risk-available-margin/verify.py --rebuild  # needs rustc 1.95.0
python3 -m unittest tests.test_risk_available_margin_115 -v
python3 research/work-items/RE-007-node115-risk-available-margin/experiments.py      # 0x3beb980 build experiments
python3 research/work-items/RE-007-node115-risk-available-margin/register.py          # idempotent
```

[offline.log](offline.log) holds the commands and outputs. Change types: non-ui.
