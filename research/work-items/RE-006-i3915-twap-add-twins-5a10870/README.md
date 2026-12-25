# RE-006 (#3915): `orderbook` TWAP Activation Twins (`0x5a10870` & `0x5a10b10`)

- **Component:** `orderbook` (Issue `#3915`)
- **Target:** Linux x86-64 Node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` (`--offline --locked`, `#![forbid(unsafe_code)]`, `#![deny(warnings)]`, 100% repo-vendored crates: `chrono-0.4.38`, `num-traits-0.2.19`, `autocfg-1.5.1`)
- **Static analysis only:** The captured node binary is never executed.

## Summary

Two complete `.eh_frame` FDEs (`+1,322 B` net-new `.text`, `0` live overlaps) implementing `TwapTracker::add_twap` for perpetual (`0x2b8`-byte `BufferedMutation`) and spot (`0x2c8`-byte `BufferedMutation`) markets:

| Window ID | VA Range | Size | Relocs Placed (Zero-Peeking) | Surviving Relocs | Raw-Equal Bytes | Non-Reloc Diffs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `node115-fp-i3915-twap-add-perp-5a10870` | `0x5a10870..0x5a10b05` | 661 B | 8 / 10 | 2 | 654 / 661 B (98.94%) | 0 |
| `node115-fp-i3915-twap-add-spot-5a10b10` | `0x5a10b10..0x5a10da5` | 661 B | 7 / 10 | 3 | 650 / 661 B (98.34%) | 0 |
| **Total** | | **1,322 B** | **15 / 20** | **5** | **1,304 / 1,322 B (98.64%)** | **0** |

## Observed Semantics & ABI

1. **Arguments (`AddTwapArgs`, 0x70 B, passed by pointer in `%rsi`):** `spec` (`+0x00..0x28`), `meta: &Meta` (`+0x28`), `buffered_mutations: &mut Vec<BufferedMutation>` (`+0x30`), `twap_id: u64` (`+0x38`), `time: Time` (`+0x40..0x4c`), `next_time: Time` (`+0x4c..0x58`), `user: [u8; 20]` (`+0x58..0x6c`).
2. **State construction (`TwapState`, 0x68 B at `0x20(%rsp)`):** computes `timestamp = time.0.and_utc().timestamp_millis().max(0) as u64` (clamping pre-epoch timestamps to `0`), copies `user`, `spec`, and `next_time`, initializes `executed_sz = 0`, `executed_ntl = 0`, `n_slices = 1`.
3. **Activation event (`BufferedMutation::TwapStatus`, tag `4` at `+0x00`):** calls `state.to_ftwap(meta)` directly into `+0x08` (`0x78`-byte `FTwapState`), populates `user` (`+0xac`), `status = TwapStatus::Activated` (`0x8000_0000_0000_0000` at `+0x80`), `twap_id` (`+0x98`), `time` (`+0xa0`), and pushes to `buffered_mutations` (`RawVec::grow_one` via GOT, `memcpy` via GOT; unwind pad calls `drop_in_place<BufferedMutation>`, `_Unwind_Resume`, `panic_in_cleanup`).
4. **Schedule heap & user index:** pushes `(next_time, user, twap_id)` to `self.heap` (`+0x00`), then inserts `(twap_id, state)` via `self.users.entry(user).or_default().insert(twap_id, state)` (`+0x18`).

## Zero-Peeking Relocation Placement (`target_text_reads_during_prediction = 0`)

- **Placed without reading Node `#115` `.text`:**
  - Direct call targets from strictly non-`orderbook` registered windows in `research/byte-windows*.json`:
    - Perp `to_ftwap` -> `node115-node115-perp-running-twap-record-5182b60` (`assets`)
    - Perp/Spot `entry`, `or_default`, `insert` -> `foundation` anchors (`4dc5ad0`/`4dc2040`, `4da6d70`/`4da7360`, `4dd1790`/`4dd7800`)
  - GOT slots via `.rela.dyn`:
    - `RawVec::grow_one` (`R_X86_64_RELATIVE` -> `foundation` `59630a0` / `5962310`)
    - `panic_in_cleanup` (`R_X86_64_RELATIVE` -> `foundation` `1680cab`)
    - `memcpy` (`R_X86_64_GLOB_DAT`)
  - PLT entry via `.rela.plt`: `_Unwind_Resume`.
- **Honestly retained as surviving relocations (5 total):**
  - Perp (`2`): `Heap::push` (`0x4ecb990`, `orderbook`), `drop_in_place<BufferedMutation<86>>` (`0x5a3e1d0`, uncovered).
  - Spot (`3`): `to_ftwap` (`0x5182640`, `orderbook`), `Heap::push` (`0x4ecb990`, `orderbook`), `drop_in_place<BufferedMutation<88>>` (`0x5a40ae0`, uncovered).

## Reproduce & Verify

```sh
python3 -B -O research/work-items/RE-006-i3915-twap-add-twins-5a10870/verify.py --rebuild --double-build --controls
python3 -B -O -m unittest tests/test_orderbook_i3915_twap_add_twins_5a10870_115.py -v
```
