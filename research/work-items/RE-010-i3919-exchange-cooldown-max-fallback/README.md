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

## Reproduce

```bash
make fde-index
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-i3919-exchange-cooldown-max-fallback/verify.py --self-test
bash research/work-items/RE-010-i3919-exchange-cooldown-max-fallback/probe/run.sh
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
