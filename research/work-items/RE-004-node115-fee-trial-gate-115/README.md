# RE-004: Does node #115 refuse a fee trial whose discounted request equals the current rates, and what does `start_fee_trial` write?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `38ea2d5bebba9dffb179aef42ad7de3485052142` at packet start.
- Claim status: **observation** for the instruction bytes, FDE extents, RELA slot targets and every
  interpreted output listed below; **inference** for the names (VIP, MM, stake discount, trial,
  cooldown) and for treating the two chrono date helpers as day-count addition; **unresolved**
  items are listed under Results.
- Scope included: `start_fee_trial` `0x3c18390..0x3c18a7e` (1,774 B) on the caller-only path
  (`r9 = 0`, no linked users), from entry to return: the special-user zero state, the
  active-value read, the disabled/trial gate (`0x149 + 4 * disabled`), VIP and MM tuple
  admission (`0x14a`), the 90-day cooldown (`0x14c`), the 14-day end date, the stake scan, the
  `0x14b` gate, the per-lane minimum and the caller's value write.
- Scope excluded: the request converter `0x36a5540`, the bodies of the date helpers `0x1506a00`
  and `0x16290d0`, the map entry and insertion internals `0x4717720`/`0x4717c50` (all hooked
  boundaries); the linked-user loop `0x3c1884e..0x3c189bd` (only its store run is compared, byte
  for byte, with the caller's); the converter error copy `0x3c1858c..0x3c185fe`; the end-date
  overflow panic `0x3c18a65`; trial expiry.

Coordinates are ELF virtual addresses. The FDE range is an unwind extent, not a source boundary.

This packet answers review finding 1 on commit `2cabc5964`: the rewritten `0x14b` gate in
`src/node115-fees/src/lifecycle.rs` (`current.rates[i] - adjusted[i] > 0.0`) was correct but not
pinned at the equality boundary, so the mutant `>= 0.0` passed every fees suite. Review finding 1
on `b844c3a77` then found lane 1 unpinned: no case improved lane 1 alone, so `shufps` immediate
`0x80` (lane 1 dropped) changed no output and a Rust gate over lanes 0, 2 and 3 passed every
test. The case "lane 1 one ulp above passes" and that mutation as a control close it.

## Reproduce

From the repository root, with Python 3.12 and the pinned artifact:

```sh
python3 research/work-items/RE-004-node115-fee-trial-gate-115/verify.py
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test tier_selection
(cd research/work-items/RE-004-node115-fee-trial-gate-115 && sha256sum -c MANIFEST.sha256)
```

`verify.py` reads the ELF only (the binary is never executed). It authenticates the digest,
checks the FDE, 14 gate instructions byte for byte, the two date slots through `.rela.dyn`, the
chrono overflow message and its Location record, and that the linked-user store run equals the
caller's. It then interprets `start_fee_trial` with the shared offline interpreter
`tools/x86_115.py` (SHA-256 `9bcfa733...346a0f`) on 23 cases, compares each status, hook trace
and written value with the claims below, requires 15 single-byte code mutations to change an
output, and requires `cases.tsv` to equal the regenerated text (`--write` regenerates it). The
shared decoder lacks `cmpltpd`, `cmpneqpd`, `cmpunordpd`, `shufps`, `movmskps` and `minpd`; those
register forms are decoded and executed locally and the ten sites that used one are listed in the
output. Runtime is about one second. Rust checks used toolchain 1.95.0 from `rust-toolchain.toml`.

Hooks (each checks its arguments): `0x4716f00` (rdi = tracker `+0xb0`, rsi = the 20-byte user)
returns the case's value or null; `0x36a5540` (rsi = the request) writes status `0x1a2` and the
case's four rates at out `+8`; slot `0x64e0aa8` (esi = 90) and slot `0x64e0aa0` (edi = today,
esi = 14) return day counts; `0x4717720` (rsi = tracker `+0xb0`, rdx = the user) records the
entry and `0x4717c50` (rdi = that entry) returns a fresh value buffer filled with `0xa5`.

## Evidence

### Observations

**Reads.** `rdi` is the result (status word at `+0`), `rsi` the tracker, `rdx` the user, `rcx`
points at today's date, `r8` is the request and `r9` the optional linked-user list. The all-`ff`
user (`0x453b70`) and the all-`fe` user (`0x4543c0`/`0x455bb0`) skip the first lookup and read
zero rates, level and factor. Otherwise `0x4716f00(tracker+0xb0, user)` is called; a value whose
byte `+0` is nonzero supplies rates `+0x08..+0x28`, level `+0x28`, the trial flag
`dword +0x70 != 0` and factor `+0x78`; a missing or inactive value gives the base rates
`tracker+0x68..+0x88`, level 0 and factor 1.0 (`0x4592b0`). Byte `tracker+0x188` and the trial
flag give `0x149 + 4 * byte` (`leal 0x149(,%rax,4)` at `0x3c1861c`) before the converter runs.

**Admission.** VIP rows (`tracker+0x08`, stride `0x30`) are scanned for cross `+0x00` and spot
cross `+0x10` equal to request lanes 0 and 2; such a row sets `dil` and is an exact match when
`+0x08`/`+0x18` equal lanes 1 and 3. Without an exact match but with `dil`, an MM row
(`tracker+0x20`, stride `0x10`) whose `+0x08` equals lanes 1 and 3 admits; otherwise `0x14a`.

**Cooldown and end.** The second lookup `0x3c186a7` does not test the active byte: dword `+0xc0`
of any value, when nonzero, goes through slot `0x64e0aa8` with 90 (RELA -> `0x1506a00`, a 42-byte
`NaiveDate + Days` that panics with "`NaiveDate + TimeDelta` overflowed",
`chrono/src/naive/date/mod.rs:1909:38`), and `jg` refuses with `0x14c` when the result is after
today. Slot `0x64e0aa0` (RELA -> `0x16290d0`, 556 B) adds 14 days to today; zero panics.

**Gate `0x3c18754..0x3c187eb`.** The stake scan leaves the discount of the last row before the
first row whose threshold exceeds the level (`ja` on the first row, `jbe` in the loop, so a NaN
threshold never stops it). Request lanes above zero are multiplied by `1 - discount`
(`cmpltpd` mask at `0x3c18764`/`0x3c1879c`). Then, per lane, `maxpd(current - adjusted, 0.0)`
(`0x3c187c7`, `0x3c187cb`), `cmpneqpd 0.0`, `shufps 0x88`, `movmskps`: when no lane is nonzero,
`cmove` clears the end date in `esi` and `je 0x3c18a5c` stores `0x14b`. MAXPD returns its second
operand (0.0) for a NaN difference and for equal zeros, so a lane passes only when
`current - adjusted > 0.0`.

**Write.** Per lane the value gets `minpd(current, adjusted)` unless the adjusted rate is NaN
(`cmpunordpd`), in which case the current rate. `0x3c189e0..0x3c18a46` stores qword 1 at `+0x00`,
those rates at `+0x08`, the level at `+0x28`, the request at `+0x30..+0x50`, the current rates at
`+0x50..+0x70`, the end date as a dword at `+0x70` and the factor at `+0x78`; bytes
`+0x74..+0x78` and `+0x80..+0xd0` are not written. The linked-user run `0x3c188b0..0x3c1891b`
is byte-identical (107 B), so each linked user receives the same value.

**Interpreted cases** (`cases.tsv`, 285 of the 382 instructions reached; all 64 instructions of
`0x3c186e9..0x3c187f1` and the `0x14b` exit):

| status | cases |
|---|---|
| `0x14b` | 5: equal rates at level 0; lane 1 one ulp below; all-NaN current rates; level 10 holding the discounted request; the all-`fe` user (its stored record ignored) with an all-positive request |
| `0x1a2` | 11: one ulp above in lane 0; in lane 1; in lane 3; a NaN current lane (takes the adjusted rate); level 10 with the raw request (NaN row passed, discount 0.07); level 100 (equal last threshold kept, 0.1); no value; an inactive value; a 90-day cooldown; the MM fallback tuple; the all-`ff` user (zero state, rebate lanes pass) |
| `0x14c` | 2: a cooldown one day short; an inactive value's `+0xc0` date |
| `0x149` | 1: a trial date in the value |
| `0x14d` | 2: disabled with a trial date; disabled without a value |
| `0x14a` | 2: a request outside every row; an MM fallback whose cross lane matches no VIP row |

Every one of the 15 mutations changes some output: both `cmpneqpd` predicates made `nlt`,
`maxpd` made `minpd`, `cmove` inverted, the `0x14b` branch inverted, the first stake test made
inclusive, the stake loop made to stop on equality, the positive mask inverted, the NaN blend test
made `eq`, the stored factor read from the level slot, the trial flag inverted, the cooldown made
inclusive, the active-byte test inverted, the VIP cross-pair flag never set, and the `shufps`
immediate at `0x3c187dc` made `0x80`. That last one changes only the lane-1 case (`0x1a2` becomes
`0x14b`); immediates `0x08`, `0x8a` and `0xa8` change the lane-3, lane-0 and NaN-lane (lane 2)
cases instead, so each lane of the gate has a case where it alone passes.

### Inferences

- The date dwords are chrono packed dates (`year << 13 | ordinal << 4 | flags`); their signed
  order is calendar order, so the hooks model them as day counts, as the Rust model does.
- `0x36a5540` converts the request's four decimal strings; `src/node115-fee-trial` reconstructs
  that parser and is not used here.

## Implementation and comparison

`src/node115-fees/src/lifecycle.rs` `FeeLifecycleTracker::start_fee_trial` is unchanged; it
already followed these semantics. The new test
`trial_gate_matches_the_interpreted_0x3c18390_cases` in
`src/node115-fees/tests/tier_selection.rs` reads `cases.tsv` with `include_str!`, builds the
schedule from its `base`/`vip`/`mm`/`stake` rows, runs every case and compares the status word
(and `FeeTrialRatesAlreadyMet` for `0x14b`), the unchanged state for refusals, and the written
rates, level, eight words, end day and factor bit for bit. It also requires the six boundary
labels (equal rates, one ulp above in lanes 0, 1 and 3, one ulp below in lane 1, NaN) with their
statuses. Mutants run on the box: `current.rates[i] - adjusted[i] >= 0.0` and
`!(current.rates[i] - adjusted[i] <= 0.0)` each fail this test, while `tests/integration.rs`
(11 tests) still passes both. The gate over lanes `[0, 2, 3]` only (lane 1 dropped) also fails
it (107 of 108 crate tests pass; this one fails with an assertion).

## Results and limitations

- Metrics: 1 function, 382 instructions decoded, 285 interpreted, 23 cases, 15/15 controls,
  10 locally decoded sites; Rust `tier_selection` 15/15 pass.
- Not covered: the linked-user loop (`r9` non-null: SipHash `0x4717440`, lookup `0x3ee6280`), the
  converter and its error copy, the date helper bodies, the overflow panic, and disabled bytes
  other than 0 and 1 (native `0x149 + 4 * byte`; the lifecycle model keeps a `bool`).
- No progress gate is requested.
- Next question: which writer fills the per-account `+0x20`/`+0x28` volume rows that the
  daily selection reads, starting from `0x44859a0`, and which lane does it credit to the maker?
