# RE-004 #3913: DayParent pretty JSON writer 0x5499f70 matches outside relocation fields

- Component ID: `fees` (`RE-004`, issue #3913).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the binary is never executed.
- Status: **matches (relocation-qualified)** for complete `.eh_frame` FDE `0x5499f70..0x549a427` (1,207 B),
  upgrading the prior unmatched `extent-mismatch` entry `node115-fees-day-pretty-5499f70` (1,211 B rebuild in
  `RE-004-fees-day-pretty`) to a verified relocation-qualified match in `research/byte-windows/agy-fees-day-parent.json`.
  No progress gate changed here.

## Observations (offline.log)

- Two independent offline builds (`a`, `b`, `rustc 1.95.0 (59807616e 2026-04-14)`, `-O -Coverflow-checks=yes
  -Ccodegen-units=16 -Clto=thin`) produce the exact same 1,207-byte `DayParent` serializer body (`bodies.bin`).
- Comparing against `#115` `0x5499f70..0x549a427` (1,207 B): **1,118/1,207 bytes raw-equal**, **1,111/1,111 non-relocation
  bytes equal (0 diffs)** outside **24** four-byte relocation fields.
- All 24 relocation fields are bound to exact `#115` targets:
  - Direct `PLT32` calls: `serialize_entry` for `FeeRateMap` (`0x5078020`), `Option<DayRates>` (`0x50793a0`), and `f64`
    (`0x509f0d0`); `serialize_key` (`0x510d230`); `Frac::serialize` (`0x5495080`); `RawVec::do_reserve_and_handle`
    (`0x5963a10`, 5 sites).
  - `GOTPCREL` slots: `memcpy` (`GLOB_DAT`), `serde_json::error::Error::syntax` (`0x5c54800`), `core::panicking::panic`
    (`0x1680e60`), `panic_const_add_overflow` (`0x1681da0`), `panic_const_sub_overflow` (`0x1681e40`).
  - `PC32` literals/data: 1-byte keys `r` (`0x928f85`), `b` (`0x928f88`), `t` (`0x929552`), `s` (`0x929557`); 40-byte
    unreachable panic text (`0x91c251`); 3 `serde_json/src/ser.rs` panic `Location` records (`0x64a1eb8`, `0x64ab600`,
    `0x64ab5d0`, line and column bytes verified).
- Unwind program: full 68-byte CFI instruction sequence (`obj_fde[12:].rstrip(b"\x00") == linked[12:].rstrip(b"\x00")`,
  linker trims 4 bytes of trailing `DW_CFA_nop` alignment padding) and 24-byte CIE equal `#115` byte-for-byte.
- Controls:
  - Positive control: `DayRates` (`0x5497eb0`, 821 B) from the same build is byte-identical to
    `RE-004-node115-fees-day-rates/bodies.bin`.
  - Negative build control: unchanged `RE-004-node115-fees-day-rates/daily.rs` (tuple-of-values zero check) compiles
    `DayParent` to 1,191 B (extent mismatch).
  - Mutation controls: all 1,207 single-bit mutations of the target body and all per-field binding mutations are rejected.
  - Behavioral unit tests: 3/3 Rust tests (`zero_and_optional`, `packed_nonzero`, `parent_key_and_lane_order`) pass.

## Source finding (inference)

In `zero::zero_arr`, comparing a tuple of references `(&r[0], &r[1], &r[2], &r[3]) == (&0.0, &0.0, &0.0, &0.0)`
(matching `PartialEq` by-reference tuple evaluation) preserves the exact `movsd`/`ucomisd` and lane-load order at
`+0x00e..+0x041`, yielding exact 1,207-byte `DayParent` (`0x5499f70`) while keeping `DayRates` (`0x5497eb0`, 821 B)
byte-identical.

## Reproduce

```sh
bash research/work-items/RE-004-node115-agy-fees-day-parent/build.sh
python3 -B research/work-items/RE-004-node115-agy-fees-day-parent/census.py
python3 -B research/work-items/RE-004-node115-agy-fees-day-parent/census.py --replay
(cd research/work-items/RE-004-node115-agy-fees-day-parent && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_fees_day_parent_115 -v
```
