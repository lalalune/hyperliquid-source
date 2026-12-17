# RE-004: machine replay of #115 `0x2d30eb0` from its entry, including the side-two time choice

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `9879ab85d`. No reference source. The helper names below
  (`from_secs_f64`, `overflowing_add_signed`, `add_days`, `signed_duration_since`,
  `ceil`) are inferred from interpreted behaviour, read against the vendored chrono
  0.4.38 sources in `src/node115-base/vendor/chrono-0.4.38`. No code was copied.
- Claim status: observation for the FDE extents, anchors, call edges, slot
  relocations, constants and every interpreted result. Role names (stored time,
  context time, period, limit) and the helper names are inferences.
- Scope included: interpretation of `0x2d30eb0` from its entry to the signal call
  `0x2d32af0` or the queue call `0x24b96e0`. That covers the ring/tree lookup, the
  time selection `[0x2d30fda, 0x2d31338)` and the advance block: 367 of 380
  instructions and 1,610 of 1,662 bytes.
  - These run from their own bytes: the VecDeque search `0x24cd630` and the five
    clock helpers behind slots `0x64e0f70`, `0x64e0f78`, `0x64e0aa0`, `0x64e0fc0`
    and `0x64e7858`.
  - On the crate side: the new `side_two_times`, `SideTwoStore::dispatch_quantities`
    on its bypass route, and `advance_side_two`.
- Scope excluded:
  - The bodies of the four stubs: `0x2dba200` and `0x2423d30` (account resolution;
    the second returns the store descriptor), and signal `0x2d32af0` and queue
    `0x24b96e0`, which only record their arguments.
  - The outer account map (`SideTwoAccounts`), the updates of `0x2d301b0` (tag 200
    with word 0 bypasses them), invalid clocks, duplicate ring keys and every
    progress gate.

## Why

`dispatch_quantities` took the first candidate, the context time and the adjusted
candidate as caller-supplied inputs, and only its choice between them was checked.
The earlier event vectors entered the advance block with register values from the
preceding code, not from the function entry. This packet runs `0x2d30eb0` from its
entry with the real clock helpers. It derives all three times from the stored value
and the context, in Rust and in an independent Python reading.

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated artifact. The
interpreter is `tools/x86_115.py`, which reads the ELF as data. Observed versions:
Python 3.12.3, rustc 1.95.0 and 1.94.1.

```sh
p=research/work-items/RE-004-node115-spot-quantity-time-replay
c=src/node115-spot-scalar-conversions/Cargo.toml
python3 -B $p/verify.py --check   # without --check it rewrites records.json and the vectors
cargo +1.95.0 test --offline --locked --manifest-path $c --test time_vectors
cargo +1.94.1 test --offline --locked --release --manifest-path $c --test time_vectors
python3 -B $p/controls.py         # ten planted model errors must each fail the test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` takes about 17 s and is deterministic: 3,072 seeded cases (seed 3908), then
846 targeted clock pairs whose layouts come from seed 3909.

The shared interpreter does not decode `cvtsi2sd xmm1, esi` (`0x2d31185`, 32-bit
source, no REX.W). `verify.py` decodes that one form in a local `Machine`
subclass and leaves `tools/x86_115.py` unchanged.

Before interpreting, it checks:

- the input digest and 11 exact FDE extents;
- 25 byte anchors, 5 direct-call destinations and 8 RIP-relative slot calls;
- 5 RELATIVE slot targets;
- the four binary64 constants and the 12-byte maximum clock at `0x4679d0`, which
  must equal the packed date of 262142-365 with 86,399 s and 999,999,999 ns.

`offline.log` holds the observed output.

## Evidence

| Function | Extent | Role in the replay |
|---|---|---|
| `0x2d30eb0` | `[0x2d30eb0, 0x2d3152e)` | interpreted from the entry |
| `0x24cd630` | `[0x24cd630, 0x24cd74b)` | VecDeque search, interpreted |
| `0x15ed960` (slot `0x64e0f70`) | `[0x15ed960, 0x15edb81)` | binary64 seconds to (secs, nanos), interpreted |
| `0x162a9a0` (slot `0x64e0f78`) | `[0x162a9a0, 0x162ab02)` | time-of-day plus duration with day carry, interpreted |
| `0x16290d0` (slot `0x64e0aa0`) | `[0x16290d0, 0x16292fc)` | date plus days, `None` outside the year range, interpreted |
| `0x162a290` (slot `0x64e0fc0`) | `[0x162a290, 0x162a42b)` | time-of-day difference with leap handling, interpreted |
| `0x63f08e0` (slot `0x64e7858`) | `[0x63f08e0, 0x63f0957)` | rounds up, interpreted |
| `0x2dba200`, `0x2423d30` | FDE extents | stubs |
| `0x2d32af0` | `[0x2d32af0, 0x2d32dde)` | stub; called at `0x2d31455` with (owner, account, key, payload) |
| `0x24b96e0` | `[0x24b96e0, 0x24b989e)` | stub; called at `0x2d31517` with (owner, 40-byte entry) |

Constants read by the time block: 30.0 at `0x458cd8`, 1e9 at `0x458d50`, +inf at
`0x459010` and 60.0 at `0x459718`.

Observed time rule, with clocks as (date word, seconds, nanoseconds), stored at value
`+72` and context at context `+96`:

1. The first candidate is the stored clock plus 30 s. The duration from
   `from_secs_f64(30.0)` is turned into nanoseconds as `secs * 1e9 + nanos`, saturated
   at `i64::MAX` and split back into seconds and nanoseconds (`0x2d31005..0x2d3104f`).
   A date outside years -262143..=262142 gives the maximum clock (`0x2d310ee`).
2. `0x2d31122..0x2d31140` keeps the first candidate unless it is strictly earlier
   than the context. The order is signed date word (`setl`), then unsigned seconds
   (`setb`), then unsigned nanoseconds (`jb`).
3. Otherwise the elapsed time is the context minus the first candidate. The
   difference is normalised to whole seconds and signed nanoseconds
   (`0x2d3115c..0x2d3117a`). It becomes binary64 seconds plus nanoseconds / 1e9
   (`cvtsi2sd`, `divsd 1e9`), clamped at 0.0 (`maxsd`), divided by 30.0 and rounded
   up by `0x63f08e0`. The period count is multiplied by 30.0. An infinite elapsed
   time skips the division and gives 0, but finite clocks cannot produce one.
4. The adjusted clock is the first candidate plus that many seconds. The
   nanoseconds are again saturated at `i64::MAX`, and the maximum clock is the
   fallback (`0x2d31318`). The chosen clock is written to value `+72`
   (`0x2d3133c`), and the advance block follows.

The uninterpreted 52 bytes are:

- `[0x2d30f5c, 0x2d30f60)`, a `nop` for alignment;
- `[0x2d311ca, 0x2d311d0)`, taken when the period quotient is negative or
  nonfinite (it sets the product to 0.0);
- `[0x2d311f8, 0x2d31207)`, `[0x2d31214, 0x2d31219)`, `[0x2d31472, 0x2d31483)` and
  `[0x2d31490, 0x2d31495)`, the sanitizer branches for a negative, subnormal, zero
  or nonfinite product.

For valid clocks the first candidate is never inside a leap second. A context after
it is therefore at least 1 ns later, so the product is a positive multiple of 30
and none of these branches can run. `verify.py` requires exactly this gap list.

## Implementation and comparison

The crate adds `side_two_times(stored, context) -> [first, context, adjusted]` to
`src/node115-spot-scalar-conversions/src/lib.rs`. It uses day-number arithmetic and
recomputes the year flags as bit 3 for a common year, plus the weekday of the
previous 31 December with Monday as 7. The leap-second rule:

- `clock_add` always leaves a leap second first, because here it adds 30 s or more,
  or zero to a clock outside a leap second;
- `seconds_between` counts a leap second once.

`tests/time_vectors.rs` calls `side_two_times` and then
`SideTwoStore::dispatch_quantities` (tag 200, word 0). It compares the whole
selected value, the other entries, the route, the signal payload `(1<<63)+2` and
the 40-byte queue entry.

Vectors: 3,918 cases. The first 3,072 are the seeded draw, two thirds rings and one
third trees.

- Rings have capacity n..n+2 and a random head (1,019 with spare capacity). Trees are
  a leaf root (519) or a height-1 root over 2–4 leaves (505).
- Stored clocks span years -262143..262142, with year and leap-day boundaries.
  Among the seeded hits, 79 stored clocks and 112 contexts are leap seconds
  (`secs % 60 == 59`).
- Contexts fall at the first candidate ±1 ns and ±(1e9-1) ns, -5..95 s and
  30..3600 s after the stored clock, ±days, about 292 years after it (so the
  nanoseconds saturate), up to 10^13 s after it, at the range ends and at random.
- The advance words +8, +48 and +64 take 0, 1, u64::MAX, near-limit and random
  values. The binary64 seconds at +16 include ±0, ±inf, NaN, subnormals and
  1.2e21.

The seeded draw never reached two branches of the time rule (review finding a202,
below). Rows 3,072.. are fixed clock pairs for them, interpreted like the others,
with the key always present:

- `year_end` (288): stored clocks in the last 31 s of 262142-12-31, every second
  from 86,369 s with cycling nanoseconds, plus 86,369 s + 0 and + 999,999,999 ns,
  86,370 s + 0 ns and two leap seconds at 86,399 s. From 86,370 s the first
  candidate leaves the year range and `0x2d310ee` selects the maximum clock;
  86,369 s + 999,999,999 ns reaches it without overflowing. Each stored clock meets
  eight contexts: 2024-060 12:00, 86,000 s on the same day, the stored clock itself,
  86,399 s + 0 ns, the maximum clock - 1 ns, the maximum clock, and the leap
  seconds 86,399 s + 1e9 ns and + (2e9-1) ns after it.
- `leap_context` (558): for the day pairs 2016-366/2017-001, 2024-059/2024-060 and
  -0001-365/0000-001, the first candidate sweeps 86,340..86,399 s of the first day
  with (candidate, context - 1e9) nanoseconds (0, 0), (5e8, 0) and (0, 1e9-1), and
  the context is 00:00:59 of the next day inside a leap second. Eighteen more use a
  leap-second stored clock (86,339 s + 1.5e9 ns) or a context three days on at
  00:59:59 + 1e9.. ns. In all 558 the context's seconds of day are below the
  candidate's, so `0x162a290` takes one second off the elapsed time.

All 3,918 rows:

| Route | first candidate | adjusted |
|---|---:|---:|
| signal | 829 | 2,122 |
| queue | 263 | 606 |
| missing | 98 | |

- Among the hits, 1,517 results change the year and 648 adjusted results hit the
  `i64::MAX` nanosecond cap. 265 first candidates overflow the year range (264
  targeted, one seeded: case 1,960).
- 298 results are the maximum clock. The data control on its seconds changes 290
  of them.
- 104 stored clocks and 744 contexts are leap seconds; 558 hits run the leap
  correction.

Each control must change at least one result:

- byte patches, as (changed results, interpreter errors):
  - date `setl`→`setg` (1,895, 0);
  - seconds `setb`→`seta` (641, 0);
  - nanoseconds `jb`→`jae` (122, 0);
  - first-candidate saturation inverted, `cmovne`→`cmove` (3,522, 0);
  - period count not multiplied by 30.0, `mulsd` replaced by `nop`s (2,151, 0);
- data words: period 30.0→31.0 (3,490), maximum clock seconds 86,399→86,398 (290);
- Python spec mutants: round down (1,961), no nanosecond cap (648), unsigned date
  order (281), a 31 s period (3,490), no leap correction (27; 0 among the seeded
  rows) and an overflowing first candidate that keeps the stored clock (105; 0
  among the seeded rows);
- `controls.py` plants ten wrong rules in a scratch copy of the crate and runs the
  test. They are: round down, no cap, a 31 s first candidate, a kept leap second,
  an unsigned date order, dispatch keeping the first candidate, two year-flag
  errors, and the review's T1 (no leap correction in `seconds_between`) and T6
  (an overflowing first candidate keeps the stored clock). Each is rejected and
  the unmodified copy passes;
- `corrupted_times_are_rejected` flips one digit of the native time or count in
  every hit, and all 3,820 are rejected.

### Review correction (finding a202)

The first version of this packet said `side_two_times` matched the vectors
including leap seconds and the year-range ends. An independent review showed that
two branches had no vector that could tell them apart:

- T1, the leap correction `later[1] < earlier[1] && later[2] >= NANOS` in
  `seconds_between`. It runs only for a leap-second context whose seconds of day
  are below the first candidate's, and no seeded hit had one.
- T6, the maximum-clock fallback when the first candidate overflows. Only seeded
  case 1,960 overflows, and its context is later than the stored clock, so keeping
  the stored clock gives the same maximum clock.

Reproduced here before the fix: with the 3,072 seeded vectors, `controls.py`
reported both planted rules as NOT REJECTED, and the two Python spec mutants change
0 seeded results (`records.json`). The targeted rows were added and
regenerated from the interpreter. All 846 agree with the Python reading and the
unmodified crate, so the model had no divergence; the vectors were too weak. T1
now changes 27 results and T6 105, and `controls.py` rejects both. Example from
the sweep: stored 2016-366 86,339 s + 0 ns, context 2017-001 59 s + 1e9 ns. The
native time is 2017-001 59 s + 0 ns, 90 s after the first candidate. Without the
correction the elapsed time is 91 s, giving four periods instead of three.

The other leap branch of `seconds_between`, `later[1] > earlier[1] &&
earlier[2] >= NANOS`, cannot run in `side_two_times`: its earlier operand is the
first candidate, which `clock_add` never leaves inside a leap second, and the
maximum clock is not a leap second either. It mirrors `0x162a290` and has no
vector.

## Results and limitations

- 3,918/3,918 vectors match the interpreted #115 bytes. On every hit
  `side_two_times` reproduces the native time: first candidate, strict order and
  rounded-up 30 s periods. `dispatch_quantities` and `advance_side_two` reproduce
  the count, the signal or queue choice and the entry. No divergence was found.
- This removes, for `0x2d30eb0`, the earlier limits that the clock helpers were
  stubbed and that the advance block was entered mid-function.
- Limits:
  - Clocks are valid: correct year flags, in-range ordinals, and leap nanoseconds
    only at `secs % 60 == 59`. chrono's `add_days` fast path, which `0x16290d0`
    appears to follow, keeps the input flags, while the model recomputes them.
  - chrono's `overflowing_add_signed`, which `0x162a9a0` appears to be, keeps a
    sub-second addition inside a leap second. This path never adds one, so
    `clock_add` does not model that case.
  - Ring keys are unique and sorted. The four stubbed bodies are not interpreted.
  - `cargo clippy -D warnings` fails on this crate before this change: a
    `collapsible_if` in `SideTwoAccounts::demote_small_tree` from `64bb72993`.
    `offline.log` shows that this is the only finding and that the crate is clean
    with that lint allowed.
- No compiled-code comparison and no gate requested.
- Next: interpret the removal `0x2d2d020` from its entry and compare it with
  `remove_quantity`, then the queue `0x24b96e0` (the heap dispatch).
