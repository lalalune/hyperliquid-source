# RE-002 / #11391: tokio and chrono in node #115 were built with 16 codegen units and without full debug info

- Component ID: `foundation` (build provenance, build plan fields `profile.codegen_units`
  and `profile.debuginfo`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `0322ece646`. The builds of the records were made at `b12ef1344a`; those at
  15 and 16 units and with `debug = 2` were repeated at the new base with equal records.
- Claim status: observation (function order of eight dependency windows, 38 controlled
  builds, `.eh_frame` record order of 779 objects) and scoped inferences: units = 16 and
  `debug` not `2` for tokio and chrono, and a corrected reading of the padding mark. No byte window,
  coverage or gate is added.
- Question (#11391 "Find independent discriminators for codegen units, per-package
  options"): `RE-002-i11391-object-order` inferred 16 units for four first-party crates.
  Did a profile override give the dependencies another value?
- Answer: not tokio or chrono. Their functions stand in #115 in exactly the order that a
  build with 16 units gives, and no other tested count comes close. The same test rules out
  `debug = 2`, a setting that leaves no other trace in a stripped file.

## Reproduce

From the repository root, offline, Python 3.12 with capstone and numpy:

```sh
p=research/work-items/RE-002-i11391-dependency-unit-order
python3 -B $p/order.py                 # results from builds.json and #115
python3 -B $p/verify.py                # recompute, controls, manifest (about 30 s)
# builds (rustc 1.95.0, no downloads; about 30 s and 250 MB each)
python3 $p/sources.py work/dp/src /srv/cargo/registry/cache/* /usr/local/cargo/registry/cache/*
SOURCES=work/dp/src bash $p/build.sh work/dp/out 15 16
python3 -B $p/verify.py work/dp/out/15=15 work/dp/out/16=16
# other settings at 16 units, e.g.
CARGO_PROFILE_RELEASE_DEBUG=2 SOURCES=work/dp/src bash $p/build.sh work/dp/debug2 16
EXTRA="-C metadata=m1" SOURCES=work/dp/src bash $p/build.sh work/dp/m1 16
python3 -B $p/order.py --variants debug-2=work/dp/debug2/16 metadata-m1=work/dp/m1/16
```

Neither #115 nor the harness is executed.

## Method

rustc splits a crate from its own source, so the same release with the same settings gives
the same numbered units, whatever program uses it. Inside a unit the functions are sorted by
symbol name, and the linker keeps the order of the objects. (Unit, name) of a build
therefore predicts the order in #115.

`harness/` calls the public API of eight dependencies. `build.sh` builds it with thin LTO,
opt-level 3 and overflow checks, and changes only `codegen-units`. `order.py` pairs functions
by code: the body with masked relocations must occur once in the #115 window of the crate and
once in the crate of the build. Names are not used for the pairing. `misplaced` is the number
of pairs outside the longest correctly ordered chain.

Rules set before the script was first run: at least 20 pairs in every build, and a count is
supported when it alone has the smallest share of misplaced pairs and that share is at most
15 %. For chrono this was not blind: an earlier exploration on another box had already pointed
to 16. That exploration left tokio undecided.

Versions come from `RE-002-i11387-crate-version-table`. `Cargo.lock` holds the checksums of the
57 crates taken from the local caches; the rest are the vendored sources of this repository.
Not on the box: sysinfo 0.29.11, k256 0.13.4 (both dropped here) and iana-time-zone, which
chrono calls once. `harness/iana-time-zone` is a stand-in with the same signature. The manifests
in `harness/chrono` and `harness/rust_decimal` compile the unchanged vendored sources without
the optional or foreign-platform dependencies that are missing.

## Results (`results.json`)

Misplaced pairs of all pairs. "Any order" is the lowest count found when the units may stand
in any order.

| Units | tokio | any order | chrono | any order |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 38 of 55 | 38 | 30 of 55 | 30 |
| 4 | 69 of 101 | 64 | 46 of 77 | 33 |
| 8 | 72 of 98 | 60 | 34 of 81 | 20 |
| 12 | 81 of 105 | 56 | 29 of 86 | 13 |
| 14 | 74 of 108 | 62 | 24 of 90 | 9 |
| 15 | 74 of 108 | 57 | 19 of 87 | 5 |
| **16** | **0 of 147** | **0** | **0 of 89** | **0** |
| 17 | 96 of 129 | 53 | 12 of 90 | 5 |
| 18 | 82 of 125 | 58 | 11 of 89 | 1 |
| 20 | 88 of 123 | 64 | 13 of 88 | 3 |
| 32 | 92 of 118 | | 16 of 87 | |
| 256 | 98 of 124 | | 14 of 87 | |

The other builds (2, 3, 5, 6, 7, 9, 10, 11, 13, 24, 64) lie in the same ranges. The 147 tokio
pairs lie in all 16 units, the 89 chrono pairs in 15. The best of 200 shuffles still misplaces 121 and 69.

Controls: in every build the functions of each crate follow (unit, name) in the build's own
address order, with at most 1 exception. Any swap of two neighbouring pairs in #115 is seen.

The other six windows do not decide:

| Crate | Pairs at 16 | Misplaced at 16 | Why it does not decide |
| --- | ---: | ---: | --- |
| url 2.5.4 | 19 | 0 | too few pairs; 0 misplaced at every count from 3 up, 3 to 5 at 1 and 2 |
| serde_json 1.0.152 | 21 | 2 | 1 misplaced at 10 to 13, 2 from 14 up: one pair of difference |
| bytes 1.11.1 | 15 | 1 | too few pairs; same from 7 up |
| http 0.2.12 | 20 | 8 | no build gives the order |
| rust_decimal 1.36.0 | 25 | 7 | no build gives the order |
| rayon-core 1.12.1 | 18 | 5 | no build gives the order |

In the last three most units appear as closed runs, but the runs stand in another order than
the unit numbers of any build. Units are numbered by size, so some item in these
crates probably differs from the harness (a feature or a dependency version). Trials of
rust_decimal without `std`, without `serde`, and with `maths` or `serde-with-str` at 16 units
gave the same order of runs; they are not recorded here.

### Other settings (`variants.json`)

The settings were changed one at a time against the 16-unit build. Pairs, then misplaced pairs:

| Build at 16 units | tokio | chrono | Fits #115 |
| --- | ---: | ---: | --- |
| reference (`debug = 0`) | 147, 0 | 89, 0 | yes |
| `debug = 1` | 147, 0 | 89, 0 | yes |
| `debug = "line-tables-only"` | 147, 0 | 91, 0 | yes |
| **`debug = 2`** | 130, **101** | 88, **10** | **no** |
| `-C metadata=m1`, `m2`, `m3` | 147, 0 | 89 to 91, 0 | yes |
| `opt-level = 2` | **71**, 0 | **40**, 0 | order yes, half the bodies missing |
| `overflow-checks = false` | 118, 79 | 52, 9 | no |
| `debug-assertions = true` | 60, 45 | 60, 12 | no |
| `panic = "abort"` | 48, 30 | 70, 12 | no |
| `-C link-dead-code` | 48, 35 | 50, 19 | no |

`debug = 2` at 14, 15, 17 and 18 units does not fit either (73 to 100 of 105 to 131 tokio
pairs misplaced). The metadata builds show that the crate hash does not influence the partition.

## Correction: what the `.eh_frame` padding mark says

`RE-002-i11364-fde-object-boundaries` lists 457 functions whose FDE has four extra padding
bytes, and takes each as the last function of its object. Two of the nine marks in the tokio and
chrono windows contradict that: `0x5ce09a0` lies between two functions of tokio unit 2, and
`0x161ffc0` between two of chrono unit 1.

`padding.py` reads the 779 ThinLTO objects of the builds with 1, 4, 16 and 64 units:

| | Objects |
| --- | ---: |
| with FDEs | 779 |
| FDEs without personality all before those with personality | 779 |
| with a padding mark | 411 |
| mark on an FDE other than the last record | 0 |
| marked function is the last function of the object | 299 |
| functions with personality after the marked function | 0 |

So the mark is on the last record, and the records are grouped by CIE. When the marked
function has a personality, functions without one can still follow it in the same object. The
object ends after the mark and before the next function with a personality. This concerns 260 of
the 457 marks; for 205 of them the next function has no personality, so the border is not fixed.
The other 197 marks keep their meaning. The marks themselves and the compiler rule stand.

With the corrected reading:

- All 9 marks in tokio and chrono separate two different units (7 of 9 before).
- `RE-002-i11391-object-order` found a pass start near 29 of 33 marks, with a tolerance of 7
  named functions chosen after the fact, and four misses 9 to 47 functions away. Without any
  tolerance, 30 of 33 marks now have a pass start in the stretch where the object must end;
  the other three are 1, 1 and 5 functions away. Equally long stretches placed at random
  would give 0.6.

## Inference

- `codegen-units = 16` for tokio 1.53.1 and chrono 0.4.38. Together with the first-party
  result this leaves one global value, the release default, as the only reading that needs no
  override. A `[profile.release.package."*"]` override with another count is excluded, because
  it would cover tokio and chrono.
- `debug = 2` (`true`, `"full"`) was not set for tokio and chrono. Without debug info,
  `debug = 1` and line tables cannot be told apart by this test. The file is stripped, so this
  setting was open so far.
- For these two crates `opt-level = 3`, overflow checks on, debug assertions off and
  `panic = "unwind"` hold as well. The build plan had left overrides of these settings open.
- The tokio features and dependency versions of the harness (`full`, mio 1.2.5) are close
  enough to #115 that not one unit changes its number.
- The object borders inside the two windows are known to within a few functions
  (`at_16.units` in `results.json`: first pair, last pair and number of pairs of each unit).

## Limitations

- An override for one single other dependency is not excluded. For http, rust_decimal and
  rayon-core the partition of #115 is not reproduced at any count.
- 249 of the 396 tokio functions in the window are not paired (body not unique, or not built
  by the harness). They are not tested.
- "Any order" comes from a local search, so the true minimum may be lower. It favours high unit
  counts and is not used for the verdict. It was not computed above 20 units.
- `own_misplaced` was 30 of 435 for tokio in the first run, because names that several objects
  define were counted. They are now skipped. The #115 results did not change with that fix.
- The variants were built once each, at 16 units except for `debug = 2`. The pair (15, 16) of
  the main series was built twice with the same result.
- That LLVM groups the records by CIE is observed on these objects, not taken from its source.

Next question: which feature or version changes the unit order of http, rust_decimal and
rayon-core? The correct one must give 0 misplaced pairs, so this order is also a test for the
dependency features that #11387 lists as unrecovered.
