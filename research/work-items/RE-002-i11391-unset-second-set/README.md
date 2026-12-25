# RE-002 / #11391: codegen-units also changes code; features of clap, k256, log4rs, h2 and sysinfo

- Component ID: `foundation` (build provenance, build plan field `profile.codegen_units`).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: diagnostic. Static analysis only. The harness is compiled and parsed, never run. Nothing was
  downloaded: missing crate archives were copied from other project machines, and each of the 147
  crates.io checksums in `harness/Cargo.lock` also stands in a `Cargo.lock` that this repository
  already had.
- `RE-002-i11391-unset-codegen-units` found from function order that `codegen-units` was not set. This
  packet repeats the test on seven more dependencies, and corrects its statement that the setting
  hardly changes code.

## Reproduction

```
p=research/work-items/RE-002-i11391-unset-second-set
export SOURCES=...   # a cargo directory source with the 147 packages of harness/Cargo.lock
bash $p/build.sh OUT fit:unset fit16:16
CONFIG=profile.release.package.tracing.codegen-units=16 bash $p/build.sh OUT tracing16:unset
CONFIG=profile.release.package.tracing-core.codegen-units=16 bash $p/build.sh OUT core16:unset
HARNESS=harness-k256-0.13.3 bash $p/build.sh OUT k133:unset
python3 -B $p/code.py fit=OUT/fit fit16=OUT/fit16 tracing16=OUT/tracing16 core16=OUT/core16 --write
python3 -B $p/compare.py --write
python3 -B $p/verify.py fit=OUT/fit fit16=OUT/fit16
```

rustc 1.95.0, opt-level 3, ThinLTO, overflow checks on.

## Result 1: an explicit 16 loses functions of #115 (`code.json`)

Functions of #115 whose masked body occurs in the build, same features in all four:

| Build | Functions of #115 | Bytes | Lost against the first | New |
| --- | ---: | ---: | ---: | ---: |
| `fit`: `codegen-units` not set | **3,069** | 1,070,904 | | |
| `fit16`: `codegen-units = 16` | 2,959 | 960,759 | **116**, 87 of them in h2 | 6 |
| `tracing16`: 16 only for `tracing` | 2,983 | 970,002 | **86**, all in h2 | 0 |
| `core16`: 16 only for `tracing-core` | 3,068 | 1,070,668 | 1 | 0 |

Cause: without the setting `tracing` is 2 units, with 16 it is 13. In the first case
`tracing::__macro_support::__is_enabled` stays a call, in the second it is inlined into the
functions that hold tracing call sites. #115 has the call: h2 `Recv::recv_reset` at `0x177ee80` tests
the callsite interest with `lea -1; cmp 2; jae` and calls through the slot `0x64df760` at
`0x177ef45`. Its body equals that of `fit` (0x217 bytes); with 16 it has 0x234 bytes.

So a harness for a function with tracing call sites must leave `codegen-units` out. 45 harness
directories in this repository set 16 and have `tracing-core` in their lock file.

## Result 2: function order (`results.json`)

Misplaced pairs of all pairs, and units of the crate, as in the first packet:

| Crate | `fit`, not set | `fit16` |
| --- | ---: | ---: |
| clap 2.34.0 | 0 of 63, 16 units | 0 of 63, 16 units |
| h2 0.3.26 | 1 of 201, 16 units | 1 of 149, 16 units |
| log4rs 1.3.0 | 0 of 60, 16 units | 0 of 60, 16 units |
| sysinfo 0.29.11 | **1** of 66, 16 units | 0 of 66, 16 units |
| k256 0.13.4 | **0 of 27, 9 units** | 12 of 26, 16 units |
| crossbeam-epoch 0.9.20 | **0 of 11, 2 units** | 1 of 5, 11 units |
| blake3 1.7.0 | **0 of 16, 3 units** | 4 of 15, 15 units |

### The expectation failed at first

`compare.py` states the expectation that was written before any build: 0 misplaced everywhere, judged
for crates with at least 20 pairs. With the first guess of features (`first`) crossbeam-epoch and
blake3 had 0, but they are below that limit. The five judged crates had 15, 42, 29, 1 and 10. The
features were then searched: five builds, `r1` to `r5`, each with one or more changes per crate.
`fit` joins the choices that fitted. So the fit of clap, h2, log4rs and k256 was found by search,
not predicted. What was not searched is the difference between `fit` and `fit16`.

### Features, one change per crate from `fit`

| Crate | Change | Misplaced |
| --- | --- | ---: |
| clap | `suggestions` / `color` / `vec_map` | 21 of 61 / 9 of 64 / 12 of 34 |
| k256 | without `schnorr` | 10 of 27 |
| k256 | without `pkcs8` / with `serde` / with `ecdh` | 0 / 0 / 0 of 27 |
| k256 | release 0.13.3 | 0 of 27 |
| log4rs | `file_appender` / `config_parsing` and `yaml_format` / `all_components` | 24 of 60 / 27 of 54 / 29 of 55 |
| h2 | `unstable` | 42 of 195 |
| h2 | tracing without `log` | 73 of 143 |
| h2 | log without `max_level_off` | 1 of 149, and 52 pairs fewer |
| sysinfo | without `multithread` (`r4`) | 19 of 52 |

Inference:

- clap 2.34.0 was built without its three default features. `RE-002-i11389-feature-witnesses` had
  found `suggestions` and `color` off from strings of #115; `vec_map` was open. That packet also
  agrees with the serde_json features of the first packet. This is an independent check of the method.
- k256 was built with `schnorr`, a default feature. #115 has no schnorr code, because it is not used,
  but it still takes part in dividing the crate. The releases 0.13.3 and 0.13.4 stay undistinguished.
- log4rs was built with `compound_policy`, `console_appender`, `fixed_window_roller`,
  `pattern_encoder`, `rolling_file_appender` and `size_trigger`, and without `file_appender` and
  config files. Whether each of the six is needed was not tested.
- h2 was built **without** `unstable`. `RE-002-i11387-crate-version-table` lists `unstable` as evidenced,
  from Locations at `src/frame/data.rs` lines 29 and 153. Those are ungated `assert!`s. h2 declares
  `mod frame` twice, under `not(feature = "unstable")` and under `feature = "unstable"`; the
  table seems to have read only the second as the gate. That table is being changed for #11387, so it is not edited here.
- sysinfo was built with `multithread`, a default feature.

## Limitations

- Two pairs stay misplaced. In sysinfo, the rayon callback at `0x5ccfd60` is in unit 11 of `fit`, but
  #115 has it between units 13 and 14. In `fit16` it is in unit 14, which fits. This one pair speaks
  against the inference, k256, blake3 and the code of h2 speak for it. In h2, `<&T as Display>::fmt` at
  `0x17aaba0` is one unit off in both.
- clap, h2, log4rs and sysinfo have 16 units either way, so their order does not test the setting.
- Several changes share one build. They touch different crates, and each crate is judged by its own
  units.
- `first`, `first16` and `r1` to `r5` were made with earlier feature names in `harness/Cargo.toml`.
  `first` and `first16` also predate the log4rs builder calls in `main.rs`.
- `fit` and `fit16` were built twice with equal records, the others once.

Next question: 86 h2 functions depend on the unit count of `tracing`. hyper, tower and the
first-party crates also hold tracing call sites, and their open functions may close once the
harness leaves `codegen-units` out.
