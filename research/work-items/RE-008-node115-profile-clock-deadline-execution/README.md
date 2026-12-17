# RE-008: Does the staking model reproduce node #115 deadline `0x3d66200` on non-integer profile-clock seconds, and what are its last two callers?

- Component ID: `staking` (issue #3928), crate `src/node115-staking`. The two callers belong to
  `exchange` / `action-dispatch`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes).
- Source commit: repository base `38ea2d5be`. No reference source was used.
- Claim status:
  - Observations: FDE extents, relative slots, constants, byte witnesses, rel32 caller sets, the
    relocation-normalised comparisons, and the interpreted results.
  - Inferences: role names. "TokenDelegate" comes from `RE-010-node115-token-delegate-lock-deadline`, the switch
    arms from `RE-010-node115-dispatch-switches`, and "state type A" with its `+0xb70` shift from
    `RE-010-node115-vault-move-core-callers`. "Delegation event recorder" for `0x51fc5d0` is read from its loads.
  - Unresolved: see the last section.
- Scope included: the deadline `0x3d66200` with all four callees running on 416 binary64 inputs: the converter
  `0x15ed960`, its round helper `0x63efe40`, `NaiveTime::overflowing_add_signed` `0x162a9a0` and
  `NaiveDate::add_days` `0x16290d0`. Also the static identity of the deadline's two unattributed callers,
  `0x55f3d50` and `0x55f4020`.
- Scope excluded: the rest of the profile-clock function `0x3c3d480`, beyond its two deadline calls and their
  comparisons. Also excluded: the bodies of `0x3c34fd0`, `0x51fc5d0` and `0x5543ac0`/`0x5513620`, what state
  type A is, and execution of the binary.

This follows `RE-008-node115-cooldown-deadline-execution` (429d9d6e3). That packet ran the deadline only on the two
constants its callers load: 31557600.0 and 300.0. It left two things open. The profile clocks pass arbitrary
binary64 values from the state at `+0x348` (local) and `+0x340` (global). And `0x55f3d50` and `0x55f4020` were
known only by the constant they load.

## Answer

1. **The model is correct on every input tried.** There are 416 inputs, including fractions, nanosecond ties,
   sub-nanosecond values, negative values, NaN, infinities, values ≥ 2^64, leap-second starts and dates near
   `NaiveDate::MAX`. On each one, `set_profile_cooldowns` imports exactly the `(secs, nanos)` that `0x15ed960`
   returns. Each profile clock rejects at the immediate predecessor of the target's deadline and accepts at
   the deadline. No source change was needed.
2. **`0x55f3d50` and `0x55f4020` are the TokenDelegate front ends of the two timed action switches.**
   `0x55f3d50` matches the central TokenDelegate `0x2c68bb0` instruction for instruction after relocation
   normalisation. `0x55f4020` is the same decision on state type A. Its fields lie `0xb70` higher, and after a
   successful delegation it also calls an event recorder. Both use the 365.25-day year, as `0x2c68bb0` does.
3. **Observed converter behavior (target and model agree):**
   - The microsecond fallback produces only two durations:
     - 0, for negative values, NaN, ±∞ and any `x` whose `x·1e6` overflows. This starts at
       `1.797693134862316e302` (`0x7eb0c6f7a0b5ed8d`).
     - `18446744073709 s + 551615000 ns` (`u64::MAX` µs), for finite `x ≥ 2^64` below that bound.
   - The deadline caps the total at `i64::MAX` ns before adding it. So any cooldown of at least
     `9223372036.854775807 s` (about 292.3 years) unlocks at the same instant.

## Reproduce

From the repository root (Python 3.12.3, NumPy 2.3.5, Capstone 5.0.7, rustc/cargo 1.95.0):

```sh
p=research/work-items/RE-008-node115-profile-clock-deadline-execution
python3 -B "$p/verify.py"            # static facts, 416 cases, 7 target controls, digest control (~2 s)
python3 -B "$p/verify.py" --cargo    # plus the generated Rust test
python3 -B "$p/verify.py" --write    # regenerate the Rust table and records.json from the ELF
sh "$p/mutants.sh"                    # four Rust mutants must each fail the generated test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` loads the ELF through `tools/x86_115.py`, which rejects any other digest. It decodes with Capstone
from exact `.eh_frame` starts. The binary is never executed. `offline.log` holds:

- the `--cargo` run;
- the mutant runs;
- the summary of the whole crate's `cargo test`;
- `cargo clippy --all-targets`.

**Local decode.** The shared decoder lacks `shld r/m64, r64, cl`. The only instance reached is at
`0x15eda7e` (`48 0f a5 c7`, in the below-one-second path). `decode_local` re-decodes those bytes as the
`0f ad` form, which the decoder does model, and renames the row to `shld`. `Machine.step` already executes
`shld` with a CL count. `records.json` lists the site. `tools/x86_115.py` is unchanged.

## Evidence (re-derived by `verify.py`)

All addresses are linked ELF virtual addresses. Every function below has an exact FDE (`records.json`).

### The two callers

`.text` holds six rip-relative references to slot `0x64e7e88` (→ `0x3d66200`). Each is `ff 15`:

| Site | Function |
| --- | --- |
| `0x2c68e40` | `0x2c68bb0` |
| `0x3c3ce4d` | `0x3c3c260` |
| `0x3c3eb71` | `0x3c3d480` |
| `0x3c3ebe4` | `0x3c3d480` |
| `0x55f3fe0` | `0x55f3d50` |
| `0x55f435d` | `0x55f4020` |

Complete rel32 caller sets: an E8 scan of `.text`, keeping hits that fall on decoded instruction boundaries.

| Function (FDE, bytes) | Callers |
| --- | --- |
| `0x55f3d50` (720) | `0x532f840` (in wrapper `0x532f800`), `0x5544114` (in `0x5543ac0`) |
| `0x55f4020` (893) | `0x532f900` (in wrapper `0x532f8c0`), `0x5513c74` (in `0x5513620`), `0x561044f` (in `0x560ff80`) |
| `0x532f800` (186) | `0x55f9db1`: timed switch `0x55f99b0` + `0x401` (arm 34, `token_delegate`) |
| `0x532f8c0` (186) | `0x55fae81`: twin switch `0x55faa80` + `0x401` |
| `0x560fa10` / `0x560ff80` | `0x55fa1db` / `0x55fb2ab`: offset `0x82b` of each switch (arm 17, `cvalidator`), plus `0x5549811` / `0x55040a1` |
| `0x5543ac0` / `0x5513620` | `0x54a3cd2` / `0x54a3262` (not identified here) |

Relocation-normalised comparisons mask rel32 and rip displacements, then compare the resolved targets:

- `0x55f3d50` and `0x2c68bb0` have 160 instructions each. The masked bytes are equal throughout. Only two call
  targets differ:
  - `0x5630000` versus `0x2c94f00`: two 842-byte functions that drop the pre-built `0x10a` record.
  - `0x51d19b0` versus `0x243c970`: the set search. These two compare equal with no differing target (60
    instructions each).
- The wrappers `0x532f800` and `0x532f8c0` differ only in their callee.

`0x55f4020` keeps `0x2c68bb0`'s checks: `[rsi+0x80] == 1` (else `0x10a`), then amount 0 (`0x33`). The three
fields that `0x2c68bb0` reads at `+0xd88`, `+0xb9a` and `+0x1090` are read here at `+0x18f8`, `+0x170a` and
`+0x1c00`: each is `+0xb70`. The time fields `+0x60`/`+0x64`/`+0x68` are unchanged. The year deadline (`0x55f4355`
loads `0x459058`) is compared signed date, then unsigned seconds, then unsigned nanos, with `jb 0x55f40b6` (strictly
earlier → word 8 = 0), as in `0x2c68bb0`. On the `0x1a2` path only (`0x55f4165`/`0x55f416c`), it calls slot
`0x64ebc48` → `0x51fc5d0` with `rdi = state+0x7c0` (`0x55f41e6`). That is the only reference to the slot, and
`0x64ebc48` is the only RELATIVE word naming `0x51fc5d0`. Its disassembly, which `verify.py` does not
re-derive, loads the amount scaled by a spot-token decimals table (`spot_meta.rs:119:33` bounds check), the user,
the validator and the undelegate flag.

Side observation: the two `cvalidator` bodies delegate the initial stake differently.

- `0x560fa10` calls `0x55fbb50` (`0x560fec7`), which calls slot `0x64e7e70` → `0x3c34fd0` directly
  (`0x55fbbf5`).
- `0x560ff80` calls `0x55f4020` with `r9d = 0` (`0x561044c`). In `0x55f4020`, a zero byte selects mode 2
  (`0x55f4074` `test bpl,bpl`, `0x55f407b` `je 0x55f40d0`, `mov ecx,2`). That jumps past the
  `user == validator` test, so this call never reaches the deadline.

The consequences belong to the registration lane.

### Converter and deadline

- `0x15ed960` splits on the sign first (`ucomisd`/`jbe` at `0x15ed964`/`0x15ed968`). Negative values take the
  fallback. Every other value, including `-0.0` and NaN, takes the exact path.
- The exact path uses biased-exponent tests at `0x3e0`, `0x3ff`, `0x433` and `0x43f`:
  - below 2^-31 → `(0, 0)`;
  - below 1 → nearest-even nanoseconds through the 128-bit `shld`;
  - below 2^52 → seconds plus nearest-even nanoseconds;
  - below 2^64 → whole seconds;
  - otherwise → the fallback (`0x15edb74`).
- The fallback (`0x15ed96e`):
  - multiplies by 1e6 (`0x4599a0`) and calls `round` (`0x63efe40` via slot `0x64e1890`);
  - maps NaN and ±∞ to 0;
  - clamps to `[0, 2^64]` (`0x459090`);
  - converts with u64 saturation above `0x458d58`;
  - splits by 10^6, then multiplies the remainder by 1000.
- `0x3d66200` caps `secs·1e9 + nanos` at `i64::MAX` (`0x3d66235`, `cmovae`/`cmovne`), splits by 10^9, then runs
  the two chrono callees. If `add_days` fails, it returns `MAX`.
- In `0x3c3d480`, the local clock loads `+0x348` (`0x3c3eb5c`). Then the global clock loads `+0x340`
  (`0x3c3ebcf`) and the last global change at `+0x350..+0x35c` (`0x3c3ebb9`, `0x3c3ebc3`), with no presence test.
  Each compares deadline to now: signed date (`setg`), unsigned seconds (`seta`), unsigned nanos (`ja`).
  It rejects only when the deadline is strictly later: `0x135` at `0x3c3f058` and `0x136` at `0x3c3f083`.

### Interpretation

Each case runs two things on the target bytes:

- `0x15ed960(xmm0 = x)`, which returns `rax = secs` and `edx = nanos`;
- `0x3d66200(rdi = out, rsi = &start, xmm0 = x)`.

All callees run; nothing is stubbed. Dates are written and read in chrono 0.4.38's packed form, as in the
earlier packet.

There are 416 cases. 86 are named: 43 values of x, each at two starts. The starts are 2025-06-29 23:59:59.999999999
and the leap second 2016-12-31 23:59:60.5. The other 330 come from a SHA-256 counter stream:

| Stream class | Rows | Content |
| --- | --- | --- |
| tie | 50 | whole + odd/1024 |
| cap | 46 | around `i64::MAX` ns |
| below one | 44 | below 1 s |
| near whole | 44 | just below a whole second |
| fraction | 40 | fractions |
| decimal | 38 | decimal values |
| bits | 37 | any bit pattern |
| integral | 31 | `2^52..2^64` |

The random starts span:

- 2015..2035;
- the last 120,000 days before `MAX`;
- the full date range;
- days −1000..1000;
- fractions 0, 999,999,999, random, or a leap fraction in second 59.

Results:

- Converter paths:

  | Path | Rows |
  | --- | --- |
  | fraction | 239 |
  | below one | 64 |
  | fallback | 56 |
  | integral | 37 |
  | zero | 20 |

  Fallback durations: 42 rows give 0, and 14 give `18446744073709.551615000` s.
- 92 rows reach the `i64::MAX` ns cap and 22 rows return `MAX`.
- 42 leap-second rows stay inside their leap second.
- 64 rows have a deadline equal to the start (zero duration).
- Coverage of each function's instructions:

  | Function | Executed |
  | --- | --- |
  | `0x3d66200` | 69/69 |
  | `0x15ed960` | 140/140 |
  | `0x63efe40` | 24/24 |
  | `0x162a9a0` | 68/87 |
  | `0x16290d0` | 132/145 |

  The chrono instructions that did not run are panic calls and the adjustments for a negative delta
  (`0x162aa3e..0x162aa47` and `0x162aaa2..0x162aaae`). The deadline never passes a negative delta.
- Results SHA-256: `9e910e5f64560400a837c43de9f0bb9dcf1b890f458fa258f5d6c65823eadde7`.

Notable rows:

| Input | Path | Converter result | Deadline from 2025-06-29 23:59:59.999999999 (days, s, ns) |
| --- | --- | --- | --- |
| `7e-10` | below one | `(0, 1)` | `(739432, 0, 0)` |
| `2^-31` | below one | `(0, 0)` | unchanged |
| `0.9999999999` | below one | `(1, 0)` | `(739432, 0, 999999999)` |
| `9223372036.854774` | fraction | `(9223372036, 854774475)` | `(846183, 85636, 854774474)` |
| `9223372036.854776` | fraction, capped | `(9223372036, 854776382)` | `(846183, 85636, 854775806)` |
| `2^64` | fallback | `(18446744073709, 551615000)` | `(846183, 85636, 854775806)` |
| `1.7976931348623154e302` | fallback | `(18446744073709, 551615000)` | `(846183, 85636, 854775806)` |
| `1.797693134862316e302` | fallback | `(0, 0)` | unchanged |
| `+∞`, NaN, `-1.0`, `f64::MAX` | fallback | `(0, 0)` | unchanged |

### Controls

Every target control changes a result. Each patch is applied in memory after its original bytes are checked.

| Control | First changed case |
| --- | --- |
| `jns` → `jmp` at `0x15edab5` (no round-up below 1 s) | `tie_3_over_1024_late`: 2,929,688 → 2,929,687 ns |
| `jae` → `jmp` at `0x15edb2e` (no round-up above 1 s) | `tie_1_plus_3_over_1024_late` |
| sub-nanosecond bound `0x3e0` → `0x3e1` at `0x15eda4f` | `seven_tenths_ns_late`: 1 ns → 0 |
| `jbe` → `jmp` at `0x15ed968` (negatives take the exact path) | `negative_one_late`: 0 → 1 s |
| fallback clamp `2^64` → `2^63` (`0x459090`) | `two_pow_64_late` |
| `i64::MAX` cap minus one (`0x3d66237`) | `two_pow_64_late`: deadline nanos −1 |
| leap branch never taken (`0x162a9cf`) | `half_leap` |
| one image byte flipped | SHA-256 mismatch |

## Implementation and comparison

`verify.py --write` generates `src/node115-staking/tests/profile_clock_deadline_115.rs` from the interpreted
rows. It has two tests. Check mode requires the whole file, test code included, to equal that rendering.

`imported_cooldowns_match_node115_conversion` calls `set_profile_cooldowns(x, x)` for every row. It requires both
imported `(secs, nanos)` pairs to equal `0x15ed960`'s output.

`profile_clocks_unlock_exactly_at_node115_deadline` builds a registered validator for every row and each clock,
with both last-change times set to the start. It sets only that clock's cooldown to `x`. Then:

- It calls `change_profile` at the immediate predecessor of the target deadline in the `(i32, u32, u32)` order
  the clocks compare. That call must fail with `0x135`, or `0x136` for the global clock, and leave the state
  unchanged. When the deadline equals the start, the zero local clock answers first, so the code is `0x135`.
- It calls `change_profile` at the deadline itself, which must succeed.

The model's deadline is strictly later than the predecessor and no later than the deadline. So it equals the
deadline.

Both tests pass with no change to `src/`. `mutants.sh` applies four mutants, and each fails the generated test:

- the import drops the nanosecond remainder;
- the fallback clamps high values to 0;
- the leap-second stay branch is removed;
- the `i64::MAX` ns cap is removed (debug overflow panic).

The whole crate's `cargo test` and `cargo clippy --all-targets` results are in `offline.log`.

No byte-identity claim is made. This compares behavior on interpreted inputs. `RE-008-node115-staking-crate-map`
(`fractional-profile-time`, `packed-cooldown`) separately compares compiled bodies of `profile_duration` and a
chrono-based wrapper. The crate's `JailingTime::cooldown_deadline` was not covered there.

## Results and limitations

- 416/416 inputs agree on the imported duration and on both clocks' unlock instant. Target controls: 7/7 plus
  the digest control. Rust mutants: 4/4 killed. No progress gate is requested.
- The fallback's `round` (`0x63efe40`) runs in every fallback row, but its result never reaches the output: every
  fallback value is clamped to 0 or to `u64::MAX` µs. So no control targets it.
- Rows where a time that is strictly earlier than the start reaches the clock are not covered. The clocks
  compare against `now`, which callers supply.
- Resolved by [RE-008-node115-profile-clock-global-default](../RE-008-node115-profile-clock-global-default/README.md):
  the global clock reads its last-change time at `+0x350` with no presence test, and every #115 deserializer of the
  state writes that field (key `lsc`) as the parsed time, or `1970-01-01T00:00:00` when the key is absent. The
  model's `None`, which skips the global check, differs from #115 when the global cooldown reaches past `now` from
  1970.
- Correction after review of `2bcb4e77ce`: that commit made `last_global_signer_or_ip_change` a `JailingTime` and
  edited line 497 of the generated test by hand, but the generator still wrote `Some(start)`. Check mode compared
  only the table and the case count, so it passed while `verify.py --write` produced a test that failed to
  compile (E0308). The generator now writes `= start`, its tail is in rustfmt's form, and check mode compares the
  whole file. `--write`, with or without rustfmt, reproduces the committed test byte for byte; records.json and
  `results_sha256` are unchanged. The rerun is at the end of `offline.log`.
- Not identified: `0x5543ac0`/`0x5513620` and their callers `0x54a3a00`/`0x54a2f90`, and state type A.

Next question: answered by RE-008-node115-profile-clock-global-default. The field starts at
`1970-01-01T00:00:00`.
