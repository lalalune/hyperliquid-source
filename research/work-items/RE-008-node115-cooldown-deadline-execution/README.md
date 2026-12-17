# RE-008: Does `JailingTime::add_seconds` reproduce node #115 deadline `0x3d66200`? (review of 8b7dcd206)

- Component ID: `staking` (issue #3928), crate `src/node115-staking`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes).
- Source commit: repository base `0ef4c7c8e`. No reference source was used.
- Claim status: FDE extents, slot targets, constants, call-site bytes and the interpreted
  results are observations. The chrono names (`overflowing_add_signed`, `add_days`) come from
  `RE-010-i3919-exchange-cooldown-max-fallback` and remain inferred.
- Scope: the deadline `0x3d66200` and its three callees, run on the target bytes with nothing
  stubbed: f64 to Duration `0x15ed960`, `NaiveTime::overflowing_add_signed` `0x162a9a0`, and
  `NaiveDate::add_days` `0x16290d0`. The inputs are the two constants that its callers load.
  Excluded: the callers' own control flow (covered for TokenDelegate by
  `RE-010-node115-token-delegate-lock-deadline`), the profile-clock durations read from Exchange
  fields, and execution of the binary.

Commit 8b7dcd206 changed one line. The self-undelegation lock in
`src/node115-staking/src/delegation.rs` used `add_secs_saturating(registered_at, 31_557_600)`.
It now uses `registered_at.cooldown_deadline(31_557_600, 0)`. The packet behind that commit
stubbed the deadline, so the new line rested on an unexecuted model of `0x3d66200`. This
packet runs the deadline itself.

**Verdict: 8b7dcd206 is correct.** On all 270 inputs, the crate reproduces the target's
results bit for bit. The old line differs on 47 of the 135 year rows. These are every
leap-second input and every input whose sum passes `NaiveDate::MAX`.

## Reproduce

From the repository root (Python 3.12.3, NumPy 2.3.5, rustc/cargo 1.95.0):

```sh
p=research/work-items/RE-008-node115-cooldown-deadline-execution
python3 -B "$p/verify.py"            # static facts, 270 cases, 5 target controls, digest control (~1 s)
python3 -B "$p/verify.py" --cargo    # plus the generated Rust test
python3 -B "$p/verify.py" --write    # regenerate the Rust table and records.json from the ELF
sh "$p/mutants.sh"                    # two Rust mutants of cooldown_deadline must fail the generated test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`offline.log` holds the verifier and cargo output. It also holds two Rust mutants of
`cooldown_deadline`, both of which fail the generated test. The binary is never executed.

## Evidence (re-derived by `verify.py`)

Static facts:

- Exact FDEs:

  | Function | Extent |
  | --- | --- |
  | Deadline | `0x3d66200..0x3d6631e` |
  | Callees | `0x15ed960..0x15edb81`, `0x162a9a0..0x162ab02`, `0x16290d0..0x16292fc` |
  | TokenDelegate | `0x2c68bb0..0x2c68e80` |

- Relative slots:

  | Slot | Target |
  | --- | --- |
  | `0x64e7e88` | `0x3d66200` |
  | `0x64e0f70` | `0x15ed960` |
  | `0x64e0f78` | `0x162a9a0` |
  | `0x64e0aa0` | `0x16290d0` |

- Constants:
  - `0x459058` = `0x417e187e00000000` = 31557600.0.
  - `0x458f40` = `0x4072c00000000000` = 300.0.
  - `NaiveDateTime::MAX` at `0x4679d0` = (`0x7fffd6de`, 86399, 999999999). Its packed date
    decodes to day 95,745,399 from CE, the value the crate uses.
- `.text` holds exactly six rel32 references to slot `0x64e7e88`. Each is `ff 15` (`call [rip]`),
  and each loads `xmm0` immediately before the call:

  | Call | Function | `xmm0` |
  | --- | --- | --- |
  | `0x2c68e40` | `0x2c68bb0` TokenDelegate | `0x459058` (year) |
  | `0x55f3fe0` | `0x55f3d50` | `0x459058` (year) |
  | `0x55f435d` | `0x55f4020` | `0x459058` (year) |
  | `0x3c3ce4d` | `0x3c3c260` manual unjail | `0x458f40` (300 s) |
  | `0x3c3eb71` | `0x3c3d480` profile clock | Exchange `[rax+0x348]` |
  | `0x3c3ebe4` | `0x3c3d480` profile clock | Exchange `[rcx+0x340]` |

  The only bytes between load and call are two `lea`s at the profile-clock sites.
  `0x55f3fe0` and `0x55f435d` are two year callers that the 8b7dcd206 packet did not list.

Interpretation:

- Each case runs `0x3d66200(rdi=out, rsi=&NaiveDateTime, xmm0=constant)` through
  `tools/x86_115.py`, with all three callees real. Dates are written and read in chrono
  0.4.38's packed form, `year << 13 | ordinal << 4 | flags`.
- The flags formula is checked twice. It encodes the target's `MAX` constant exactly. It also
  agrees with the flags the target's `add_days` writes into all 270 outputs, which span years
  -262143 to 262142.
- There are 270 cases: 135 with the year and 135 with 300 s. Each set has 15 named rows and 120
  rows from a SHA-256 counter stream. The streams cover the 2015 to 2035 window, the last 800
  days before `MAX`, the full date range and dates around day 0. Fractions are 0, 999,999,999,
  random or a leap fraction in [1e9, 2e9) in second 59 of a minute.
- Coverage: all 69 of the 69 instructions of `0x3d66200` ran, including the `MAX` fallback.
  The callees ran 48, 49 and 132 distinct instructions.
- Results:
  - Every leap input leaves its leap second (output fraction < 1e9).
  - The 21 inputs whose sum passes day 95,745,399 return exactly `MAX`. Of these, 19 are year
    rows and 2 are 300 s rows.
  - No output exceeds `MAX`.
  - Results SHA-256 `9863864c...b69b`; the full value is in `records.json`.

## Implementation and comparison

`src/node115-staking/tests/cooldown_deadline_115.rs` is generated with the table. It has two
tests:

- `add_seconds_matches_node115_deadline` replays every row through
  `JailingTime::new(..).add_seconds(seconds)`. `add_seconds` is
  `cooldown_deadline(u64::from(secs), 0)`, so the year rows test exactly the expression that
  8b7dcd206 put in `delegation.rs`. All 270 rows pass with no source change.
- `whole_second_year_lock_differs_exactly_on_marked_rows` evaluates the pre-8b7dcd206 expression
  `add_secs_saturating(t, 31_557_600)` on the year rows. It requires a difference on exactly the
  47 marked rows (all leap inputs and all 19 overflow rows) and nowhere else. On a leap input,
  the old lock keeps a fraction ≥ 1e9 one second past the target's deadline. On an overflow
  input, it returns a day beyond `NaiveDate::MAX` (up to `i32::MAX`) instead of `MAX`.

## Controls

Each target control must change at least one result. The first changed case is in
`records.json`.

| Control | Target change | First changed case |
| --- | --- | --- |
| Leap branch never taken | `jl` → `jmp` at `0x162a9cf` | `year_leap_2016_start` |
| Carry bound minus one | `0x3b9ac9ff` → `0x3b9ac9fe` at `0x162aa27` | `year_2025_last_nano` |
| Range check always fails | `jbe` → `jmp` at `0x3d66299` | `year_2025_midnight` |
| `MAX` seconds = 86398 | Override `0x4679d0` | `year_max_date_midnight` |
| Constant + 1 ulp | `xmm0` input | `year_2025_midnight` |
| Digest | Flip one image byte | SHA-256 mismatch rejected |

`mutants.sh` applies two Rust mutants and logs them in `offline.log`. Both make the generated
test fail:

- The leap fraction is never consumed: `nanos -= BILLION` becomes `nanos -= 0`.
- The fallback threshold is `95_745_400`.

## Results and limitations

- Observation: for the two constants its callers load (31557600.0 and 300.0), `0x3d66200`
  agrees with `JailingTime::add_seconds`/`cooldown_deadline(secs, 0)` on every input tested.
  This includes leap seconds, the minimum date and the `MAX` fallback. 8b7dcd206 needs no
  correction.
- Not covered: the profile clocks pass Exchange fields `+0x340`/`+0x348` as arbitrary f64
  values. The conversion of a non-integral or huge f64 through `0x15ed960` (rounding,
  saturation, panics on negative or NaN values) is not exercised here, nor is
  `cooldown_deadline` with a nonzero remainder.
- Not covered: the callers `0x55f3d50` and `0x55f4020` are unidentified beyond their constant.
- Not covered: the separate question d3 raised about `register_validator*` storing
  `total_delegated` before a self-delegation that can fail (`0x2c6bad0` → `0x3c34fd0`, dropped by
  `0x2c94f00`) is d3's next step. This packet does not touch those functions.
