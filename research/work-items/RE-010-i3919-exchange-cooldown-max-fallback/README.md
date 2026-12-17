# RE-010 (#3919): exchange HIP-3 deploy cooldown at 0x2c59360 and its `NaiveDateTime::MAX` fallback

- Component ID: `exchange` (issue #3919), `l1/src/exchange/stake_requirement.rs` closure row `StakeRequirement::disabled_cooldown_183d`
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the binary facts below; source shape is an inference; byte identity is **unresolved** (negative result)
- Scope: one FDE, `0x2c59360..0x2c59471` (273 B), plus the shared `.rodata` constant it reads. No registry window, gate or counter changes.

## Why this function

`0x2c59360` is the only `.text` call target of the HIP-3 stake counter `0x292deb0`
(`research/work-items/RE-010-node115-exchange-hip3-count`), whose sole residual relocation
is that `PLT32` call. A byte-matched window at `0x2c59360` would let the caller displacement be
derived independently, which would make `0x292deb0` raw-equal and add a new exchange window to
the denominator. Neither `0x2c59360` nor `0x2c59480` is in `research/byte-windows.json` today.

## Observations (checked by `verify.py`)

- Exact FDE `0x2c59360..0x2c59471`, 273 B. `mov edx, 0xf14280` (15,811,200 s = 183 days) at +0x32, `ecx = 0` nanoseconds.
- `0x2c5939c call [rip]` reads GOT slot `0x64e0f78`, whose `R_X86_64_RELATIVE` addend is `0x162a9a0`.
  `0x2c59407` reads slot `0x64e0aa0`, addend `0x16290d0`. Both destinations are existing foundation registry
  windows (`node115-ovf-vendor-162a9a0`, chrono `NaiveTime::overflowing_add_signed`;
  `node115-ovf-vendor-16290d0`, chrono `NaiveDate::add_days`, chrono 0.4.38/0.4.41 identical bodies).
- Between the calls are the `TimeDelta::try_seconds` range check (`0xffdf3b645a1cac08`/`0xffbe76c8b4395810`, `jbe`)
  and the i32-days check (`0xffff574000000000`/`0xfffeae7ffffeae81`). Seconds are divided by 86,400
  (`imul 0x1845c8a0ce512957`, `shr 13`).
- Failure path `0x2c59428` stores `0` to `[rsp+8]` (the `None` niche of `Option<NaiveDate>`) and then points
  three registers at `.rodata` `0x4679d0` (date), `0x4679d4` (secs) and `0x4679d8` (frac). That constant holds exactly
  `NaiveDateTime::MAX` = (`0x7fffd6de`, 86,399, 999,999,999). The success path points the same registers at
  stack scalars. The result is the branchless lexicographic `(i32 >, u32 >, u32 >)` of owner `+0x60/+0x64/+0x68`
  against those pointers. The owner words are loaded into `ebp/r14/r15` before the first call.
- The constant is shared: **449** RIP-relative `lea` sites in executable segments point into `0x4679d0..0x4679dc`.
  **194** of them address the date field, and they sit across **133** FDEs (sample in `observations.json`), for example
  `0x239afd0`, which repeats the same `checked_add_signed` -> `add_days` -> `None` store -> MAX `lea` sequence.

## Inferences (not proven)

- Source shape: `owner.now > at.checked_add_signed(TimeDelta::days(183)).unwrap_or(NaiveDateTime::MAX)`,
  with `checked_add_signed` inlined and its two chrono callees out of line (cross-crate LTO).
- The MAX fallback survives as memory loads through pointers, not as folded immediates. Together with 133 FDEs
  sharing one constant, this suggests a common inlined l1 time helper and/or an optimizer view in which the
  constant is opaque (for example a promoted constant in another CGU or crate). This is not established.

## Implementation and comparison (negative result)

`probe/` is an independent MIT crate (`rustc 1.95.0`, chrono `=0.4.41`, `opt-level=3`,
`overflow-checks`, 16 CGUs) with eight source shapes and extra chrono callers, so that the helpers
are not single-use. `probe/run.sh` builds it under thin and fat LTO. `probe/compare.py` normalizes
RIP displacements and relative branch targets and reports the first differing instruction. The archived
output is in `probe/results.txt`.

| Shape | Best length (target 273) | First diff |
| --- | ---: | --- |
| value `unwrap_or(MAX)` (`v_val`, `v_cmp`, `v_lt`) | 220 (thin) | insn 3: 4 vs 6 pushes; MAX folded to immediates |
| `as_ref().unwrap_or(&MAX)` (`v_ref`) | 222 (thin) | insn 3 |
| owner copied first (`v_copy_*`) | 242 (thin) | insn 6: frame `0x18` vs `0x28`; MAX folded |
| `map_or(false, ...)` | 167 | insn 3 |

Also tried, outside the archived set (all also mismatched): no LTO (keeps `checked_add_signed` out of
line); `codegen-units=1` with thin LTO; chrono 0.4.38 (vendored); a `static` in a separate crate
(still folded under thin LTO); and `DateTime<Utc>` with `MAX_UTC`. None reproduces the pointer-select
fallback, so no byte credit is claimed.

## Second witness: BTreeMap `extract_if` iterator at 0x239afd0 (negative result)

Observations (static disassembly of the target):

- FDE `0x239afd0..0x239b31b` (843 B, 199 instructions) is one of the 133 FDEs that share the MAX constant.
  Its only direct caller is `0x2dcf9d6`, inside FDE `0x2dcf770..0x2dcfb59` (1,001 B). That caller is not attributed
  to any component yet, so this window gives no exchange credit.
- The body has the shape of `ExtractIf::next` for a `BTreeMap` whose leaf has 20-byte slots at `+0x8`, 12-byte
  `NaiveDateTime` slots at `+0xe4`, `parent_idx` at `+0x168`, `len` at `+0x16a` and edges at `+0x170`. Its result
  is a 32-byte `Option<([u8; 20], NaiveDateTime)>` with the `None` niche at `+0x14`. The iterator state holds a single
  predicate pointer at `+0x0`, and the leaf edge is at `+0x18..+0x30`.
- The predicate loads `&f64` and `&NaiveDateTime` from one environment pointer. It calls GOT slot `0x64e0f70`
  (`R_X86_64_RELATIVE` addend `0x15ed960`, a 545-byte `f64 -> Duration` helper that falls back to a millisecond
  path through a GOT call). The predicate then saturates `as_nanos()` to `i64`, inlines `checked_add_signed`
  (GOT slots `0x64e0f78` and `0x64e0aa0`, as in the cooldown) and makes the same pointer select into
  `.rodata 0x4679d0`. The entry is removed when `deadline > now` is false.

Probe (`probe2/`, MIT, same toolchain and profile as `probe/`, symbol mangling v0) compares 13 source shapes. Results are in `probe2/results.txt`:

- Shape `prune_b`/`prune_c` (an outer closure capturing `secs`/`now`, wrapped by `|_, t| expired(t)`) reproduces
  the iterator-state layout and the instruction count (199/199). This identifies the predicate as a closure that
  captures another closure by reference (an inference).
- Making the `f64 -> Duration` call opaque (`extern "Rust"`) and passing `*t` by value (`prune_d`/`prune_e`) moves
  the key copy ahead of the call, as in the target.
- No shape reproduces the MAX pointer select. This was tried with `unwrap_or(MAX)`, `as_ref().unwrap_or(&MAX)`, an
  explicit `match` to `&MAX`, `map_or(&MAX, ..)`, `cmp::max`, `Ord::cmp`, `now < ..`, an in-crate `static` in
  another module, opt-level 2/s/3, `debug=2` and `-C debug-assertions`. MAX is always folded to immediates (`rip_leas=0`).
  The diff-line column counts unaligned lines and is only a rough ranking.
- Remaining residuals are the frame size (`0x78` vs `0x88`), register assignment, the `try_seconds` range-check form
  (`jb`/`0x...811` with a materialized bool vs `jbe`/`0x...810`) and the MAX fallback. Matched windows: 0.

Inference: the pointer-select form is a property of the original build or source that is shared by all 133 FDEs.
The likeliest candidate is a phi of field pointers that survives because the `checked_add_signed` failure edges stay
as branches. Finding that one property is likely to unlock many windows at once. The cause is still unknown.

Reproduce: `bash probe2/run.sh` (needs `rustfilt`, chrono 0.4.41 in the cargo cache).

## Third probe: helper crate restores the MAX pointer select at 0x239afd0 (partial)

Superseding note: the cooldown body 0x2c59360 from the first section is already matched by
[RE-010-node115-exchange-three-bodies](../RE-010-node115-exchange-three-bodies/). There,
`checked_add_signed(..).unwrap_or(NaiveDateTime::MAX)` sits in a separate helper crate and ThinLTO inlines it.
That explains the negative results of `probe/` and `probe2/`, which kept the expression in the calling crate.

`probe3/` (MIT, rustc 1.95.0, chrono 0.4.38 from `src/node115-base/vendor`, opt-level 3, overflow checks,
16 codegen units, thin LTO, mangling v0) applies the same split to the `extract_if` witness. `cmp3.py` compares
normalized instructions (relative branch, call and RIP operands masked). Output is in `probe3/results.txt` and
`probe3/offline.log`:

| Shape | Size (probe/target) | Instructions | Diff lines | RIP leas |
| --- | ---: | ---: | ---: | ---: |
| `s_local`: MAX in the calling crate | 822/843 | 201/199 | 134 | 0 |
| `s_deadline`: whole deadline in the helper crate | 779/843 | 184/199 | 161 | 0 |
| `s_flat`: one closure, `saturating_add` in the helper crate | 826/843 | 195/199 | 98 | 3 |
| `s_sat_ref`: inner closure, helper takes `t` by reference | 834/843 | 199/199 | 92 | 3 |
| `s_sat_copy`: inner closure, `let t = *t` first | 878/843 | 203/199 | 46 | 3 |
| `s_sat_byval`: inner closure, local helper takes `t` by value | 878/843 | 203/199 | 42 | 3 |

Control: `single/` `w_deadline` against 0x1570f30 gives 286/286 bytes, 69/69 instructions and 0 diff lines.
0x1570f30 is already registered by RE-001-node115-foundation-observer, so it earns no credit here.

Observations:

- With only `saturating_add(&NaiveDateTime, TimeDelta)` in another crate, the three field-pointer leas into
  `.rodata` (target: 0x4679d0, 0x4679d4, 0x4679d8) and the `try_seconds` range check (`jbe`) appear, as in the
  target. With MAX in the calling crate, or with the whole deadline in the helper crate, they fold away.
- `!(deadline > now)` gives the target's `setg`. `deadline <= now` gives `setle` (seen in scratch runs, not kept).
- Remaining residual in the best shapes: the target loads the 12-byte timestamp once, before the
  `f64 -> Duration` call, into the slot that `overflowing_add_signed` reads (`rsp+0x20`). `s_sat_ref` loads it
  after the call. `s_sat_copy` and `s_sat_byval` load it before the call, but then copy it a second time
  (4 extra instructions, frame `0x98` instead of `0x88`).
- `-C llvm-args=-inline-threshold=205` (used by some foundation packets) makes every shape worse (403 to 834 bytes,
  scratch run only).

Ownership (observation, `probe3/callers.py` and `probe3/offline.log`): the only direct caller of 0x239afd0 is
0x2dcf9d6 in FDE 0x2dcf770. The only direct caller of 0x2dcf770 is 0x2bea088, inside FDE 0x2bdf8f0..0x2beafa1.
That FDE is the begin-block body that `src/exchange/src/begin_block.rs` already attributes to `exchange`. So the
earlier statement that the caller is unattributed is superseded. 0x2dcf770 is a begin-block hook of the exchange.
Which named hook it is remains unknown.

Inference: the predicate is an inner closure that captures `&secs` and `&now` and calls a cross-crate saturating
add. The exact source form of the timestamp copy is unknown. Matched windows: 0. No byte credit is claimed.

Reproduce: `bash probe3/run.sh` (needs Python capstone; chrono 0.4.38 is vendored in the repository).

## Reproduce

```bash
make fde-index
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-i3919-exchange-cooldown-max-fallback/verify.py --self-test
bash research/work-items/RE-010-i3919-exchange-cooldown-max-fallback/probe/run.sh
bash research/work-items/RE-010-i3919-exchange-cooldown-max-fallback/probe3/run.sh
(cd research/work-items/RE-010-i3919-exchange-cooldown-max-fallback && sha256sum -c MANIFEST.sha256)
```

`verify.py` maps lea sites to `work/index/node-115-fde.tsv`, so `make fde-index` must run first. `probe/run.sh`
needs chrono 0.4.41 in the cargo cache. The self-test flips one byte of the MAX constant and requires the
`NaiveDateTime::MAX words` check to fail.

## Results and limitations

- Matched windows: 0. Raw-equal: 0. Gate requested: none. `identity` stays false.
- Unknown: the exact source/helper and build context that keeps the MAX loads opaque. The owner type at `+0x60`
  is unknown beyond three `NaiveDateTime` words. The 133 sharing FDEs are not attributed to components.
- Next question: disassemble a few of the 133 sharing FDEs from other components to recover the shared
  helper signature (its argument order and whether it returns `bool` or `&NaiveDateTime`), then rebuild that
  helper in a separate crate called from the exchange probe.
