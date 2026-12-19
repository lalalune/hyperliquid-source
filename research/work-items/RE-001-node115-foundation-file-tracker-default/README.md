# RE-001 #3906: load a watched file or fall back to a default (node #115 0x57d2200)

- Component ID: foundation (`base/src/file_mod_time_tracker.rs`, the `file_mod_time_tracker.rs` family of
  issue #3906; Location `file_mod_time_tracker.rs:119:17`).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: b7f0994ba3 (origin/main when the work started). Static analysis only; the node is never executed.
- Claim status: the control flow, constants, strings, callees and stores below are observations from
  [verify.py](verify.py). Names (`load_or_default`, `create`, `chain`) are ours. No byte window is registered:
  the compiled rebuild is a near miss (see below). No gate changes.

## Question

The loader `0x57d25e0` is matched ([RE-015-node115-file-tracker-load-config](../RE-015-node115-file-tracker-load-config/README.md)),
and `TrackedFile::load_config` in `src/node115-base` models it. Its only caller, `0x57d2200` (980 B, called e.g. by
the gossip-config fallback `0x5644c40` with `{"override_gossip_config.json", false}`), had no model: the crate said
"file creation and initial loading belong to the caller". What does `0x57d2200` do?

## Observations ([static.log](static.log))

Complete `.eh_frame` range `0x57d2200..0x57d25d4`. Arguments: `rdi` result (0x90 B), `rsi` a by-value spec
`{String path, bool at +0x18}`, `rdx` a `&u8` copied into the default value at +0x42, `rcx` the caller's Location (`#[track_caller]`).

| Route | Evidence |
| --- | --- |
| Regular-file test first | GOT `0x64e0950` -> `0x1500d20` (registered regular-file test). `je 0x57d2270` on false. |
| Not a regular file | Default value stored on the stack. The build-mode Once (`0x64f01d8`, vtable `0x63fe250`) is forced on both flag routes (`0x57d250e`, `0x57d254b`). Only with the flag byte set (`test r13b` at `0x57d22b4`) is `0x50df110(&value, path, caller Location)` called. A nonzero result goes to `unwrap_failed` (`0x1680c30`, 43-byte unwrap message, `r8` = caller Location). No diagnostic. |
| Regular file | The path is cloned. The loader `0x57d25e0` is called directly. Tag 2 at the result means Err. Ok is copied whole (0x90 B) and the clone is freed. |
| Load error | `0x150b310` (critical-message report) receives `LimitedDisplay(format_args!("could not load file, using default value. Error: {e}"))`: 49-byte piece at `0x43dc01`, formatter `0x582a220` with a 10,000-byte limit over the whole message and `[...]`. Location literal `0x64b0c00` = `base/src/file_mod_time_tracker.rs:119:17`, so the report sits in a closure. The tracker gets the cloned path, a fresh default value and the error at +0x78. The file is not written. |
| Both fallbacks | +0x60 = 5.0 (interval), dword +0x68 = 0 (gate unprimed), +0x80 = `0xf6401a` / +0x88 = 0 (stamp 1970-01-01 00:00:00). The missing-file route stores 0 at +0x78. |

## Implementation and comparison

- `TrackedFile::load_or_default` in [src/node115-base/src/file_mod_time_tracker.rs](../../../src/node115-base/src/file_mod_time_tracker.rs)
  implements the table. It uses the existing `daily_liner::is_file` (0x1500d20) and `load_config` (0x57d25e0).
  The caller supplies the default, loader, writer and report sink.
- [tests/file_load_or_default.rs](../../../src/node115-base/tests/file_load_or_default.rs), 7 tests:
  - missing file, with and without create; a failed create panics with the unwrap message;
  - a directory counts as missing;
  - a loaded file is never written and keeps its stamp;
  - a load failure is reported once and kept as the last error, and `value()` then reports it;
  - the epoch stamp makes the unchanged file reload at the first check;
  - the diagnostic is limited with its prefix.
- [offline.log](offline.log) runs the controls in [controls.sh](controls.sh). Each edit is applied alone and is rejected:
  - M1: existence test instead of regular file (1 test fails);
  - M2: error not retained (1);
  - M3: flag inverted (4);
  - M4: diagnostic not limited (1).
- Compiled rebuild attempt ([harness/](harness/), [compare.py](compare.py), [attempt.log](attempt.log)): the RE-015 harness
  plus `base::default::load_or_default`. Rust 1.95.0, ThinLTO, overflow checks, 16 codegen units, offline and locked.
  Two fresh builds give identical output. The loader stays equal (488 B, 0 differing normalized instructions).
  `0x57d2200` is **not matched**: 965 B / 207 instructions against 980 B / 210, with 139 differing normalized lines.
  - Fixed by source shape: the loader must be in another codegen unit of the same crate, so the call is direct and
    the loader keeps its `rax` return. The flag must be read at entry. Each create route needs its own build-mode
    force; one force before the branch tests the Once state before the flag. The report must be in a closure.
  - Open residual: the frame is 0x30 smaller. The default value shares a stack slot with the loader result; in the
    node it shares only with the report fields. The two fallback routes share their epoch stores (tail merge), and
    the error route stores its fields in another order. Initialization-order permutations of the value (120
    builds), `let`-before-branch, `if`/`else` and a shared constructor did not change this.

## Results and limitations

- New behavior: one #115 function's semantics are integrated into `node115-base`, with 7 tests and 4 rejected mutations.
- Not established:
  - the real value type behind `0x57d2200` (a stand-in IP-config value, as in RE-015);
  - the body of the writer `0x50df110` (registered as a same-body copy of storage `0x422f030` with different referents);
  - whether the source is generic over the value type.
- Siblings with the same Location shape remain open, and their value types differ: `0x57d1dc0`, `0x2c7e4d0`,
  `0x1549e20`/`0x154a360`, `0x477dea0`, `0x16e5710`.
- No window, denominator or gate changes.
- Next question: does the node's frame layout come from a generic instance? Rebuild `load_or_default<T>` in base,
  instantiated from a downstream crate that owns the build-mode static, and compare the 0x30 frame difference.

## Reproduce (repository root)

```sh
python3 -B research/work-items/RE-001-node115-foundation-file-tracker-default/verify.py --check
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test file_load_or_default --test file_mod_time
bash research/work-items/RE-001-node115-foundation-file-tracker-default/controls.sh
FT_TARGET_DIR=work/ft-default-target python3 -B research/work-items/RE-001-node115-foundation-file-tracker-default/compare.py
```
