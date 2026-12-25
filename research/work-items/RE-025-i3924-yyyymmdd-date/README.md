# RE-025 i3924: foundation packed yyyymmdd date helpers (2 windows, 856 B)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **foundation**. Static analysis only; the node binary was never run.

## Result

`crate/` is an MIT workspace of two crates built with rustc 1.95.0 (opt-level 3, overflow checks, thin LTO, 16 codegen
units, chrono 0.4.38 and anyhow 1.0.86 from `src/node115-base/vendor`, `--emit-relocs`). Both node FDEs equal the rebuilt
functions outside their relocation fields (`offline.log` is the raw output of `verify.py --write` and `--build`):

| node window | bytes | rebuilt symbol | relocation fields | unproven destinations |
|---|---|---|---|---|
| 0x1506a30..0x1506b9d | 365 | `pdate::date::from_yyyymmdd` | 11 | 1 (anyhow `Error::msg` 0x14cbdd0, a different monomorph in the rebuild) |
| 0x150d330..0x150d51b | 491 | `yyyymmdd_date::date::parse_yyyymmdd` | 2 | 0 |

```rust
pub fn from_yyyymmdd(v: u32) -> anyhow::Result<NaiveDate> {
    if v <= 20101234 || v >= 29991234 {
        return Err(anyhow::Error::msg(format!("{}", LimitedDisplay(format_args!("date out of range: {v}")))));
    }
    NaiveDate::from_ymd_opt((v / 10000) as i32, v / 100 % 100, v % 100)
        .ok_or_else(|| anyhow::anyhow!("invalid date: {v}"))
}
pub fn parse_yyyymmdd(s: &str) -> anyhow::Result<NaiveDate> { let v: u32 = s.parse()?; from_yyyymmdd(v) }
```

## Observations

- 0x1506a30 is reached only through GOT slot 0x64e0ab0 (R_X86_64_RELATIVE 0x1506a30), called at 0x150d4d0 inside 0x150d330.
  0x150d330 is reached only through GOT slot 0x64e0b80, called at 0x44921c3 inside 0x4491d50, the outcome question-template
  parser (strings `invalid date template values`, `%Y%m%d-%H%M`, `template keywords do not match`).
- Both functions sit in the foundation address band and use the foundation `LimitedDisplay` adapter (0x14ce760, 10,000-byte
  budget and `[...]`), so the windows are attributed to **foundation**. 0x1506a30 was allocated to action-dispatch-p01 and
  0x150d330 to abci by address proximity only.
- The accepted range is decoded from `lea ecx,[rsi-0x1c9a142]; cmp ecx,0xff691730; jbe err`: valid iff 20101235 <= v <= 29991233.
  The spelling `!(20101234 < v && v < 29991234)` gives `lea ecx,[rsi-0x132b873]; cmp ecx,0x96e8cf; jae` instead.

## Build devices (negative results from probe builds in this run; not part of offline.log)

- With `parse_yyyymmdd` and `from_yyyymmdd` in one crate the call is direct (`call rel32`) and the loop padding differs; the
  node calls through the GOT, which the rebuild reproduces only with `from_yyyymmdd` in a separate crate (`pdate`).
- `anyhow::__private::format_err` is constant-specialised (only `&args` in rdi) unless a second `anyhow!` user with another
  template sits in the same module (`pdate::date::other`, a companion only).

## Unknowns

- The real crate, module and function names are not established; the names here are ours.

Reproduce: `python3 research/work-items/RE-025-i3924-yyyymmdd-date/verify.py --build`.
