# RE-002 / #11391: codegen-units was not set in the build of node #115

- Component ID: `foundation` (build provenance, build plan field `profile.codegen_units`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `32716a78cc`.
- Claim status: observation (function order of 14 dependency windows, 17 controlled builds) and
  scoped inferences: no `codegen-units` for these dependencies, and three dependency features.
  No byte window, coverage or gate is added.
- Question: `RE-002-i11391-dependency-unit-order` found the order of a 16-unit build in tokio and
  chrono, but no build gave the order of http, rust_decimal and rayon-core. Why?
- Answer: its builds set the count. `codegen-units = 16` in the profile and no `codegen-units`
  at all both mean 16 for a large crate, but not for a small one. Without the setting rustc
  joins small units. http then has 9 units instead of 16, and #115 has the order of those 9.

## Reproduce

From the repository root, offline, Python 3.12 with capstone and numpy:

```sh
p=research/work-items/RE-002-i11391-unset-codegen-units
q=research/work-items/RE-002-i11391-dependency-unit-order
python3 -B $p/compare.py               # table from builds.json and #115
python3 -B $p/verify.py                # recompute, controls, manifest
# builds (rustc 1.95.0, no downloads; one to two minutes and 250 MB each)
LOCK=$p/harness/Cargo.lock python3 $q/sources.py work/dp/src2 /srv/cargo/registry/cache/* /usr/local/cargo/registry/cache/*
SOURCES=work/dp/src2 bash $p/build.sh work/dp/u unset:unset u16:16
SOURCES=work/dp/src2 bash $p/build.sh work/dp/u decimal-serde:unset:raw_value,preserve_order,inline_more,decimal_serde
python3 -B $p/verify.py unset=work/dp/u/unset u16=work/dp/u/u16
# second harness
bash $p/requests.sh work/dp/rq && python3 -B $p/requests.py work/dp/rq
```

Neither #115 nor a harness is executed.

## Method

The pairing and the count of misplaced pairs are those of `RE-002-i11391-dependency-unit-order`:
functions are paired by masked code, and `misplaced` is the number of pairs outside the longest
chain ordered by (unit, symbol name). `harness/` is that harness with a Cargo feature for every
question and more crates in the program. `build.sh` builds it with a count or without one.
The Cargo logs show the difference: 67 of 98 rustc calls carry `-C codegen-units` in the first
case and none in the second.

One fix to the count: names are compared with the `17h` that precedes the hash, as rustc does.
Without it `refill_wide` sorts before `refill_wide10impl_sse41`. The builds' own order shows the
error (rand_chacha 1 of 6 out of order, 0 with the fix). No other crate changes.

## Results (`results.json`)

Misplaced pairs of all pairs, and the number of units in the build:

| Crate | unset | 16 | 8 | 9 | 12 | 15 | 17 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| tokio 1.53.1 | **0 of 147** (16) | 0 of 147 (16) | 71 | 72 | 81 | 74 | 96 |
| chrono 0.4.38 | **0 of 91** (16) | 0 of 91 (16) | 34 | 32 | 27 | 21 | 12 |
| serde_json 1.0.152 | **0 of 25** (12) | 4 of 24 (16) | 9 | 3 | 3 | 4 | 2 |
| http 0.2.12 | **0 of 20** (9) | 8 of 20 (16) | 5 | 8 | 9 | 8 | 8 |
| rust_decimal 1.36.0 | **0 of 26** (8) | 7 of 24 (16) | 7 | 7 | 7 | 7 | 7 |
| rayon-core 1.12.1 | **0 of 21** (8) | 5 of 18 (16) | 5 | 5 | 3 | 5 | 4 |
| bytes 1.11.1 | **0 of 15** (4) | 1 of 15 (14) | 1 | 1 | 1 | 1 | 1 |
| url 2.5.4 | 0 of 19 (8) | 0 of 19 (16) | 0 | 0 | 0 | 0 | 0 |

`unset` is the only build that fits all eight. An explicit 8 or 9 does not fit http, rust_decimal
or rayon-core either, although http then has as many units as in the unset build (9), and the
other two as well (8): the contents of the units differ. So these three crates and serde_json have
no `codegen-units` override of 8, 9, 12, 15, 16 or 17.

The paired functions show what happens to http. Unit 2 of the unset build holds functions of the
units 9, 12 and 13 of the 16-unit build, and unit 5 those of 11 and 15. The rest keep their
company. In tokio all 16 units are the same in both builds.

The finding began with a blind step. The first unset build used the unchanged harness of
`RE-002-i11391-dependency-unit-order` (rust_decimal with `serde` and `std`, serde_json with
`raw_value` and `unbounded_depth`). It gave 0 for http, rayon-core and bytes, and 2 each for
rust_decimal and serde_json. The features were then searched, see below.

### Crates added afterwards

For these the expectation "0 misplaced when unset" was written in `compare.py` before the first
measurement. They are small, so they weigh little:

| Crate | unset | 16 |
| --- | ---: | ---: |
| memchr 2.8.2 | 0 of 8 | 0 of 8 |
| parking_lot 0.12.3 | 0 of 10 | **3 of 10** |
| parking_lot_core 0.9.12 | 0 of 3 | 0 of 3 |
| rand_chacha 0.3.1 | 0 of 6 | 0 of 6 |
| idna 1.0.3 | 0 of 1 | 0 of 1 |
| sha2 0.10.9 | 1 of 3 | 0 of 3 |

Only parking_lot tells the two apart, and it agrees. rand_chacha was 1 of 6 before the fix of the
name comparison. sha2 is not judged: the window holds releases 0.9.9 and 0.10.9, whose bodies are
partly identical, and a pair may belong to the other release.

### Features

One feature changed at a time, count unset. Every other crate keeps its result.

| Change to the reference (`raw_value`, `preserve_order`, hashbrown `inline-more`) | Crate | Misplaced |
| --- | --- | ---: |
| none | serde_json, rust_decimal | 0 of 25, 0 of 26 |
| rust_decimal `serde` | rust_decimal | **2 of 28** |
| rust_decimal `serde` and `std` | rust_decimal | **2 of 27** |
| rust_decimal `std` | rust_decimal | 0 of 28 |
| serde_json without `raw_value` | serde_json | **5 of 23** |
| serde_json without `preserve_order` | serde_json | **2 of 22** |
| serde_json `arbitrary_precision` | serde_json | **4 of 21** |
| serde_json `float_roundtrip` | serde_json | **1 of 23** |
| serde_json `unbounded_depth` | serde_json | 0 of 25 |
| hashbrown without `inline-more` | serde_json | **2 of 25** |

- `rust_decimal` was built without its `serde` feature, which is a default feature. So the
  default features were off. This agrees with `RE-002-i11389-p20-decimal-display`, which found
  `std` off from the body of `Display`; the order does not show `std`.
- `serde_json` was built with `raw_value` and `preserve_order`. #115 also holds `RawValue` and
  IndexMap code, so this is no surprise.
- hashbrown 0.15.2 with `inline-more`: here it was found after about twelve feature sets had been
  tried, and it only moves two serde_json units of nearly equal size. `RE-001-node115-unit-sweep`
  had found the same feature independently, from the body of h2 `recv_headers` (`0x170d720`).

### Second harness (`requests.json`)

The probe of `RE-002-node115-deps-wave-requests` was built with 16 and without the setting. Both
reproduce the same 229 of its 250 records. Against all of #115 the unset build matches 28,994
functions, one more (in serde_json), and loses none. In this probe the setting changes where
functions of small crates lie, but hardly their code. This does not hold in general:
`RE-002-i11391-unset-second-set` loses 116 functions of #115 with an explicit 16, 87 of them in h2,
because `tracing::__macro_support::__is_enabled` is then inlined. Harness results obtained with
`codegen-units = 16` stay valid for crates without tracing call sites as far as this probe goes.

## Inference

- `codegen-units` was not set for http, rust_decimal, rayon-core, serde_json, bytes and
  parking_lot, neither for the crate nor for the profile. The profile of #115 has no
  `codegen-units` line, or one that only names other packages. tokio, chrono and the first-party
  crates are too large to show the difference; their 16 units are the default.
- A build that has to reproduce the function order of #115 must leave the setting out. Writing 16
  is not the same.

## Limitations

- Several packets already call default codegen units part of the node profile, and
  `RE-001-node115-overflow-event-identity` notes that rustc joins tiny units then. None of the ones
  found here tests the setting against #115.
- `src/hl-node/Cargo.toml` still sets `codegen-units = 16`. `RE-002-i11391-hl-node-link-layout` checks
  that line and records a build made with it, so removing it needs that build again.
- That rustc joins small units only without the setting is observed here on the unit counts (http
  9 against 16). The rule and its size limit were not read from the compiler source, which is not
  on the box.
- `unset`, `u16` and `decimal-serde` were built twice with equal records, the others once. Builds with 4 and 32
  units were planned and dropped because the box was overloaded.
- bytes and url have little weight: one pair and none.
- Versions that are not on the box stand in for those of #115 in a few places (crossbeam-epoch
  0.9.21, smallvec 1.16.6, arrayvec 0.7.8, iana-time-zone stand-in). They do not disturb the
  order of the crates that use them.
- tracing-core and blake3 were planned as further crates. The box lacks `valuable`, and the
  vendored blake3 has no build script.

Next question: `debug` 0 against 1 and the remaining RUSTFLAGS leave no trace in the unit order.
The unset default can now be used to test features of other small dependencies, which #11387 lists
as unrecovered.
