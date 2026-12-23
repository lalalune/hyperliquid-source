# RE-004 (`#3913`): Offline `#115` Emulation & Pure-Rust Reconstruction of Per-User Fee Rate Selection Triplets (`0x2beafb0`, `0x54c2af0`, `0x54c4510` — `3 × 6,680 B = 20,040 B`)

- **Component ID**: `fees` (`RE-004`), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `619f06ac4e4e66dc847fef76b4144156ce80cfb5`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE intervals for all 27 functions (`x86_115` + GNU `readelf -wf`), exact instruction-by-instruction and operand-by-operand diff across all 3 triplets (`0x2beafb0`, `0x54c2af0`, `0x54c4510`), complete `.text` `E8`/`E9` direct caller scan for all 3 triplets, 13 GOT RELATIVE slots, 5 `Location` records, 7 `.rodata` constants, all 3 five-entry jump tables (`0x60a4e0`, `0x926a1c`, `0x926a30`), 44 native emulation vectors executed on all 3 triplets (`132` live runs, `333,789` steps, bit-for-bit identical across A/B/C and across `OUT` poison bytes `0xA5`/`0x00`/`0xCC`), `1,285 / 1,285` (`100.0%`) reachable non-pad/non-unwind instruction coverage in every triplet (`3,855 / 3,855` combined), `28/28` GNU-`objdump`-verified surgical ELF mutants killed purely semantically (`fault_kills=0`), and `16/16` isolated Rust mutants killed (`rc == 101`, `test result: FAILED.`).
  - **Inferences**: Rust struct/field/enum names (`FeeSelectionContext`, `FeeSelectionRequest`, `PerpDexVolumes`, `TripletOverflowSite`, `PackedNaiveDate`) describe observed binary behavior; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: stack unwinding through landing pads, malformed `IndexMap` `RawTable` out-of-bounds panic (`0x54c3355..0x54c3366`), the 5 provably dead compiler fallthrough instructions, the external Exchange stake-collector cursor bodies (`0x235a050`/`0x5b7a610`/`0x5b9c890`, covered separately by `RE-010-node115-exchange-stake-collector`), and machine-code byte identity.

## Binary-Grounded Findings

1. **Exact Triplet Equivalence & Diff Census (`3 × 6,680 B = 20,040 B`, `3 × 1,339` insns)**:
   - **Triplet A**: `0x2beafb0..0x2bec9c8` (`6,680 B`, `1,339` insns), sole direct `.text` caller `0x24e626e` (`0x24e61b0..0x24e63b8`).
   - **Triplet B**: `0x54c2af0..0x54c4508` (`6,680 B`, `1,339` insns), sole direct `.text` caller `0x5b35b43` (`0x5b359e0..0x5b35f76`).
   - **Triplet C**: `0x54c4510..0x54c5f28` (`6,680 B`, `1,339` insns), sole direct `.text` caller `0x5b3cf53` (`0x5b3cdf0..0x5b3d386`).
   - **B vs A diff**: `163` intra-function branches (shifted `-0x28d7b40`), `6` jump-table base LEAs (`0x926a1c` vs `0x60a4e0`), `2` `Location` LEAs (`0x64b6618` vs `0x643b3e0`, both resolving to `l1/src/qtys/mod.rs:835:1`), `3` CGU-local direct callees (`0x5b7a610`/`0x235a050` stake collector, `0x5630000`/`0x2c94f00` error drop, `0x50f0280`/`0x277e390` unwind drop), `54` RIP-relative loads/calls resolving to the exact same target VAs, and `0` struct field displacement differences.
   - **B vs C diff**: `163` intra-function branches (shifted `+0x1a20`), `42` exchange struct field displacements from `+0x7c8` upward shifted by `+0xb70` (while `+0x60` `window_today` and `+0x3f0` `spot_volumes` keep their exact offsets), `6` jump-table base LEAs (`0x926a1c` vs `0x926a30`), `1` direct callee (`0x5b7a610` vs `0x5b9c890`), and `56` RIP-relative loads/calls resolving to identical target VAs.
   - All three 5-entry `i32` jump tables (`0x60a4e0`, `0x926a1c`, `0x926a30`) resolve to the exact same relative offsets `[0x1870, 0x18da, 0x1944, 0x19ae, 0x8db]`.

2. **Full Native Execution Closure (`27` `.eh_frame` FDEs executed as real `#115` machine code)**:
   - All 3 triplets (`0x2beafb0`, `0x54c2af0`, `0x54c4510`), current-state reader (`0x3c18260`), all 5 `IndexMap`/`RawTable` lookups (`0x4716f00`/`0x3ee6280`, `0x3ed25b0`, `0x4716880`/`0x3ee6c20`, `0x4716cc0`/`0x3ee69c0`, `0x3ee6740`), 20-byte `UserAddress` SipHash (`0x4717440`/`0x45927a0`), 14-day rolling window (`0x3674670`/`0x4551c20`) with real `chrono::NaiveDate::checked_sub_days` (`0x16290d0`), stake-link B-tree/VecDeque searches (`0x35bdc20`/`0x4559130`), free-stake VecDeque search (`0x4556850`, plus inlined height-0/1 B-tree search), delegated-stake lookup and sum (`0x4221a90`/`0x4551930`/`0x434f410`), `Vec<DailyRecord>::grow_one` (`0x5963180`/`0x5963650`), and collector error drops (`0x2c94f00`/`0x5630000`).
   - Only OS/runtime boundaries (`memcmp`, `__rust_alloc`/`__rust_realloc`/`__rust_dealloc`, `Once::call_once`, overflow reporting, panic entries, and the external Exchange stake collector) are hooked with strict argument assertions.

3. **End-to-End Semantic Order & Distinct Overflow Sites**:
   - **Index gate** (`+0x3ca0` / `+0x4810`) short-circuits before any state read, volume scan, overflow report, or stake query.
   - **Window vs trial date separation**: 14-day windows (`0x3674670` + `0x16290d0`) read `window_today` from `exchange+0x60` (running `1..=14` date subtractions even for absent users via default static rows `0x64fd958`/`0x64fda80`), whereas the active-trial expiry check (`jle`, signed `i32`) and tag `0`/`1` record day use the `ecx` argument (`trial_today`).
   - **Mode-2 rules**: `exchange+0xb9a == 2` (`+0x170a` in C) filters perp DEXes (`stride 0x510`, `dex+0x50`) to bitmask `0x1ca0_1000_0004_0001` (`<= 60`) union `108..=109`, and substitutes fixed supply `100_000_000_000_000_000` (`10^17`) when `supply.is_some()` (even `Some(0)`).
   - **Three exact overflow `Location` sites**: `VolumeSum` (`0x6493948` `l1/src/qtys/impl_ntl.rs:682:1`), `VipTotalVolume` (`0x6492e68` `l1/src/scaled_vlm.rs:16:21`, reported once iff `lane1 + lane0` carries AND `!vip_rows.is_empty()`), and `StakeRequirementSum` (`0x64b6618`/`0x643b3e0` `l1/src/qtys/mod.rs:835:1`).
   - **Complete reachable coverage**: `1,285 / 1,285` (`100.0%`) non-pad/non-unwind reachable instructions executed in each of Triplet A, B, and C (`54` excluded per triplet: `14` NOP pads, `31` unwind landing-pad insns, `4` internal `IndexMap` bounds-check panic + `ud2`, `5` provably dead compiler fallthroughs).

## Pure-Rust Integration

- New module [`src/node115-fees/src/rate_selection_triplets.rs`](../../../src/node115-fees/src/rate_selection_triplets.rs) exported from [`src/node115-fees/src/lib.rs`](../../../src/node115-fees/src/lib.rs) (`#![forbid(unsafe_code)]`, 0 new dependencies, 0 external `MANIFEST.sha256` files modified or broken):
  - `PackedNaiveDate` matching `#115` `0x16290d0` (`chrono::NaiveDate` packed `yof` arithmetic across leap/year boundaries and underflow refusal).
  - `TripletOverflowSite`, `TripletOverflowSink`, `IgnoreTripletOverflows`, `RecordingTripletOverflows`.
  - `FeeSelectionContext::{current_fee_state, resolve_stake_level, select_user_fee_records}`, `FeeSelectionRequest`, `PerpDexVolumes`, `is_included_perp_dex`, `rolling_window_packed`.
- New differential test suite [`src/node115-fees/tests/fee_rate_triplets_emulation_115.rs`](../../../src/node115-fees/tests/fee_rate_triplets_emulation_115.rs) (`#![forbid(unsafe_code)]`): replays all 44 `#115`-emulated vectors from `vectors.jsonl` against `node115_fees::rate_selection_triplets` asserting exact bit-for-bit (`f64::to_bits`) record parity, exact ordered overflow-site sequences, and date-overflow refusal.

## Reproduce & Verify

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/verify.py --check | diff -u research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/offline.log -
python3 -O research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/verify.py --check   # exits non-zero (-O guard)
(cd research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
rustfmt --edition 2024 --check src/node115-fees/src/rate_selection_triplets.rs src/node115-fees/tests/fee_rate_triplets_emulation_115.rs
cargo test --manifest-path src/node115-fees/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-fees/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-fees/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/node115-fees/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs (`x86_115` + GNU `readelf -wf`) | `27 / 27` verified & executed natively |
| Triplet byte / insn diffs (`0x2beafb0`, `0x54c2af0`, `0x54c4510`) | `1,339` insns each; B vs A `0` disp diffs, B vs C `42` `+0xb70` disp diffs |
| Direct `.text` callers (`E8`/`E9`) | `A=0x24e626e`, `B=0x5b35b43`, `C=0x5b3cf53` |
| Emulated vectors | `44` vectors × `3` triplets = `132` runs (`333,789` live steps; `132/132` `OUT` poison-independent across `0xA5`/`0x00`/`0xCC`) |
| Reachable coverage per triplet (A / B / C) | `1,285 / 1,285` (`100.0%`) in each triplet (`3,855 / 3,855` combined; `14` pad, `31` unwind, `4` oob panic, `5` dead artifact) |
| `vectors.jsonl` SHA-256 | `52d68332af6a3b1a2a1dc069b167e47b0853af726abeed1e08cfddb9ba9ddc72` |
| Surgical ELF mutants (GNU `objdump`-verified) | `28 / 28` KILLED (`fault_kills=0`, `objdump_verified=28/28`) |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `16 / 16` KILLED |
| Pure-Rust cross-check (`fee_rate_triplets_emulation_115`) | `44 / 44` vectors + overflow sequences + `PackedNaiveDate` PASS |
