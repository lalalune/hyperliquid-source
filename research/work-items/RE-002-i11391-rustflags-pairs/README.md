# RE-002 / #11391: five more compiler flags; symbol mangling is legacy

- Component ID: `foundation` (build provenance, build plan fields `profile.rustflags` and
  `profile.symbol_mangling_version`).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: diagnostic. Static analysis only: the harness is compiled and parsed, never run. Nothing was
  downloaded and no byte window is registered here.

## Method

rustc sorts the functions of a codegen unit by symbol name, and the linker keeps that order. The names
are gone from #115, but the order is not. This packet builds the harness of
[RE-002-i11391-unset-codegen-units](../RE-002-i11391-unset-codegen-units/README.md) (98 rustc calls,
`codegen-units` not set) with one flag added at a time and compares:

- **order**: pairs of functions in 14 dependency windows of #115 that the build places the other way round;
- **code**: functions of #115 (32 bytes or more) whose masked body occurs in the build.

```
p=research/work-items/RE-002-i11391-rustflags-pairs
SOURCES=... bash $p/build.sh OUT all
python3 -B $p/measure.py OUT              # records.json, results.json
python3 -B $p/verify.py v0=OUT/v0         # recomputes, controls; a rebuilt root must give the same record
```

## Result

| Build | Misplaced pairs | Functions of #115 | Lost | New |
| --- | ---: | ---: | ---: | ---: |
| `base`, and built `again` | **1 of 395** | 2,318 | | |
| `-C symbol-mangling-version=v0` | **114 of 395** | 2,322 | 0 | 4 |
| `--cfg tokio_unstable` | 68 of 337 | 2,184 | 135 | 1 |
| `-C link-dead-code` | 74 of 168 | 1,666 | 814 | 162 |
| `-C no-redzone` | 1 of 383 | 2,298 | 20 | 0 |
| `-C force-unwind-tables=no` | 0 of 391 | 2,313 | 5 | 0 |

- **#115 has legacy symbol names.** With v0 the pairs are wrong in 10 of the 14 windows (tokio 51 of 147,
  chrono 28 of 91, rayon-core 10 of 21). v0 names contain a hash for every crate, and those of #115 are
  unknown. `verify.py` therefore draws other hashes 200 times: 114 to 115 pairs stay misplaced.
- This corrects `profile.symbol_mangling_version` in the
  [build plan](../RE-002-node115-build-plan/README.md), which said that stripped code cannot tell.
  [RE-002-i11391-extended-codegen-pairs](../RE-002-i11391-extended-codegen-pairs/README.md) compared the
  set of matched functions, and that hardly changes here either (4 more with v0).
- `tokio_unstable` is not set: 67 of 89 tokio pairs are misplaced.
- `link-dead-code` and `no-redzone` are not supported: each loses functions, and what `link-dead-code`
  gains does not repair the order. `force-unwind-tables=no` loses 5 functions and gains none; its order is
  as good as that of the default, so the evidence against it is only those 5.

Control: in every build at most 2 of its own functions (of 1,011 to 2,675) stand outside the order that its
names and units predict.

## What stays open

- The flags hold for the published crates in the harness. Cargo gives RUSTFLAGS to all crates alike, so a
  flag for single crates (a rustc wrapper) is not excluded.
- `debug` 0, `line-tables-only` and 1 were not built again here; see
  [RE-002-i11391-dependency-unit-order](../RE-002-i11391-dependency-unit-order/README.md).
- RUSTFLAGS is not stored in the file. Pairs can exclude candidates but cannot show that no other flag was set.
