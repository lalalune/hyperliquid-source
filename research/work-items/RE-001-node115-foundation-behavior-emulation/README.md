# RE-001 Node #115 `foundation` (`base/*`) Differential Behavior Emulation

- **Target binary:** `artifacts/node/115/hl-node` (`105,896,032 B`)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `foundation` (`base/*`, Issue #3906)
- **Method:** Static offline x86-64 emulation via `tools/x86_115.py` (the captured binary is never executed; its bytes are read as data after verifying SHA-256) differentially compared against `src/node115-base` under clean-`CARGO_HOME` `cargo +1.95.0 test --offline --locked`.

## Purpose (Closes Dec 11 `behavior` Review Gaps)

The December 11 review (`RE-001-node115-progress-review-2026-12-11/review.json`) rated `foundation` `behavior` `partially_supported` because tests were derived from static disassembly rather than live differential execution against `#115` machine code and did not cover all `foundation` domains (`time`, `logging`, `wallets`, `collections`, `guards/locking`, and `runtime utilities`).

Additionally, all **52/52** registered `foundation` `implementation_paths` in `research/components.json` now carry pinned offline `Cargo.toml` + `Cargo.lock` manifests with **0** `crates.io` registry entries and **0** zero-test crates (`514+` Rust tests).

## Live-Emulated `#115` Functions (`140` Differential Vectors Across `12` Functions)

| # | `#115` Function | VA | Size | Domain | Vectors | Coverage |
| ---: | --- | --- | ---: | --- | ---: | --- |
| 1 | `short_string_pack_rec` | `0x15472b0` | 89 B | Wallets/IDs/Strings | 19 | Real recursive `#115` call via `0x64e0fe0`, UTF-8/16B max/17B zero-pad, `bounds_check` & `shl_overflow` panics |
| 2 | `time::unix_millis` | `0x1567990` | 168 B | Time & Calendar | 20 | Pure `#115` arithmetic: negative years, pre-1970 clamp to 0, leap years (2000/2024/2400), non-leap 2100, sub-ms truncation, 9999-12-31 |
| 3 | `time::hour_from_secs_of_day` | `0x1567ad0` | 196 B | Time & Calendar | 20 | Dual `#115` bounds: `0..=24` (`0..=89,999`), extended-day panic (`>= 0x15f90`), `u8` range panic (`>= 0xe1000`) |
| 4 | `BucketGuard::restart` | `0x469b7e0` | 217 B | Guards & Time | 11 | Pure `#115` arithmetic: epoch clamp, bucket boundaries, `u64::MAX` period, field store verification |
| 5 | `BucketWindow::new` | `0x36738e0` | 290 B | Guards & Collections | 11 | Pure `#115` arithmetic: `MAX_WINDOW_SECS = 172,800` cap, `YEAR_MILLIS = 31,536,000,000` floor, empty ring & `pending = 0` |
| 6 | `<&Crate as Debug>::fmt` | `0x1534270` | 47 B | Logging & Metadata | 13 | All `13/13` workspace crate discriminants (`0..=12`) |
| 7 | `<&PhraseCheckError as Debug>::fmt` | `0x1544470` | 51 B | Logging & Diagnostics | 2 | Both `2/2` error discriminants (`0..=1`) |
| 8 | `<&LogSettings as Debug>::fmt` | `0x1544270` | 508 B | Logging | 1 | Struct name `"LogSettings"` + all 7 field names in exact `#115` order |
| 9 | `<&LockLocation as Debug>::fmt` | `0x15440e0` | 221 B | Locking & Guards | 1 | Struct name `"LockLocation"` + both field names (`id`, `call_location`) in exact `#115` order |
| 10 | `L1Map::OccupiedEntry::get` | `0x2425280` | 96 B | Collections | 14 | `Large` stride (`0x70`) + `Small` `VecDeque` wrapped/unwrapped ring math (`0x78` + `8`) + `"Out of bounds access"` panic |
| 11 | `quorum_policy` weight fold | `0x422e280` | 387 B | Runtime Utils / Collections | 18 | Single & split ring slices, exact `3*signed > 2*total` strictness, `u64` sum overflow, `u128` carry boundary (`0xaa..aa`/`0xaa..ab`) |
| 12 | `wallet_result::checked_result` | `0x43d0cc0` | 237 B | Wallets | 10 | All 4 rejection tags (`147`/`21`/`96`/`144`), exact precedence ordering, high flag bits ignored, `Ok` payload write + `Err` unwrap panic |

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-foundation-behavior-emulation/emulate.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_foundation_behavior_emulation_115 -v
```
