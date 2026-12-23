# RE-002 #11391: LLVM inliner and ThinLTO-import options, one knob at a time, against node #115

- Component ID: `foundation` (build provenance; build plan fields `profile.rustflags` and the new
  `profile.llvm_inliner_options`).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: the project-authored (MIT) `RE-002-node115-deps-wave-requests`
  probe and its `Cargo.lock`, vendored crates from `src/*/vendor` only. Base `origin/main` at the
  `base_commit` of `knob-census.json`. Nothing was downloaded; nothing was executed.
- Claim status: observation (60 controlled offline builds, two independent sets of 30, compared with
  #115 under relocation masks) and the scoped inferences stated below. No byte window, coverage or
  progress gate is added.
- Scope included: the five LLVM options that #115 harness packets pass with `-C llvm-args`
  most often, plus five of the next most frequent ones, given to every crate, to the final crate only, or to one non-final crate through a
  `RUSTC_WRAPPER`. Scope excluded: other LLVM options and PGO.

## Question

Many registered #115 windows come from harnesses that set LLVM inliner options:
`-inline-threshold` (317 packets), `-import-instr-limit` (212),
`-inline-cold-callsite-threshold` (65), `-inlinehint-threshold` (40) and `-inlinecold-threshold`
(20). The values range from 0 to 735 (`knob-census.json`). Lane i11388 proposed
`-inline-threshold=180` for the whole build. Round 6 of this lane tested only that threshold
(`RE-002-i11391-package-override-pairs`).

The question here is whether any of these options was set for the #115 build itself. It could be
set in RUSTFLAGS for every crate, only for the final binary crate (`cargo rustc -- ...`, the
stable way to pass a flag to one crate), or for one other crate through a rustc wrapper.

## Method

`knob_build.sh` builds the requests probe at the inferred #115 profile: opt-level 3, thin LTO,
16 codegen units and overflow checks on. It makes 23 variants. Each one adds one
`-C llvm-args=-<knob>=<value>` against `base`. The values are the ones packets use most, plus
explicit restatements of the defaults:

- `it`: `-inline-threshold` 250, 225, 100, 300
- `iil`: `-import-instr-limit` 100, 70, 50, 200
- `icc`: `-inline-cold-callsite-threshold` 60, 90
- `ihint`: `-inlinehint-threshold` 480, 205
- `icold`: `-inlinecold-threshold` 45, 120
- `x-`: the next options of the census, verbatim: `-inline-instr-cost=7` (default 5),
  `-simplifycfg-sink-common=false` (default true), `-force-import-all`,
  `-rotation-max-header-size=4` (default 16) and `-inline-call-penalty=25` (default 25).
- `bin-it180`, `bin-it225` and `bin-iil70` give the knob to the final `requests` crate only.
  With thin LTO, that rustc process also runs the ThinLTO import and backend over every crate's
  modules. The dependencies' pre-link optimisation keeps the defaults.

`iil100`, `icold45` and `x-inline-call-penalty=25` restate LLVM defaults and serve as no-op
controls. `it250` restates the
threshold that LLVM uses at O3 when the option is unset (OptAggressiveThreshold).

`wrapper_build.sh` gives one knob to one non-final crate only, through `knob_wrapper.sh` as
`RUSTC_WRAPPER`, in seven variants (`w<crate>.<knob>`):

- `-inline-threshold=225` for each of `serde`, `serde_core`, `serde_json`, `chrono` and
  `deps_requests`. `deps_requests` is the probe's library crate, which instantiates the generic
  serde code.
- `-inline-threshold=100` and `-import-instr-limit=70` for `serde`.

`wrapper_compare.py` scores these variants with the same test. It also records whether the
target crate's own pre-link bitcode changed, which shows that the knob reached that invocation.

`knob_compare.py` reuses the FDE test of `RE-002-i11391-codegen-units-sweep`. It counts the 250
registered records of the probe packet (complete #115 FDEs) and every whole-image FDE that a
linked post-ThinLTO function of the same length matches under its own relocation masks. It also
runs a corrupted-first-byte control and hashes each variant's linked code.

`knob_census.py` scans the `*.sh`, `*.py` and `*.toml` recipes of all work items for these knobs.
It joins them to the registry windows that cite each packet.

## Results (`knob-pairs.json`, `knob-census.json`)

| Variant (flag added) | Records (of 250) | lost / gained | #115 FDEs matched | base-only / variant-only |
| --- | ---: | ---: | ---: | ---: |
| base (none) | **229** | | **28,993** (9,679,337 B) | |
| `iil100` (default restated) | 229 | 0 / 0 | 28,993, code byte-identical to base | 0 / 0 |
| `icold45` (default restated) | 229 | 0 / 0 | 28,993, code byte-identical to base | 0 / 0 |
| `-inline-threshold=250` (O3 value restated) | 39 | 190 / 0 | 7,264 | 21,729 / 0 |
| `-inline-threshold=225` | 28 | 201 / 0 | 6,930 | 22,194 / 131 |
| `-inline-threshold=100` | 13 | 216 / 0 | 24,174 | 5,016 / 197 |
| `-inline-threshold=300` | 27 | 202 / 0 | 5,792 | 23,277 / 76 |
| `-import-instr-limit=70` | 225 | 4 / 0 | 28,101 | 1,053 / 161 |
| `-import-instr-limit=50` | 56 | 181 / 8 | 26,834 | 2,389 / 230 |
| `-import-instr-limit=200` | 227 | 2 / 0 | 28,977 | 36 / 20 |
| `-inline-cold-callsite-threshold=60` | 28 | 201 / 0 | 26,648 | 2,345 / 0 |
| `-inline-cold-callsite-threshold=90` | 28 | 201 / 0 | 12,420 | 16,573 / 0 |
| `-inlinehint-threshold=480` | 227 | 2 / 0 | 28,942 | 51 / 0 |
| `-inlinehint-threshold=205` | 186 | 43 / 0 | 28,575 | 436 / 18 |
| `-inlinecold-threshold=120` | 47 | 182 / 0 | 26,580 | 2,413 / 0 |
| final crate only, `-inline-threshold=180` | 28 | 202 / 1 | 7,069 | 22,062 / 138 |
| final crate only, `-inline-threshold=225` | 37 | 192 / 0 | 6,995 | 22,131 / 133 |
| final crate only, `-import-instr-limit=70` | 225 | 4 / 0 | 28,101, code byte-identical to global `iil70` | 1,053 / 161 |
| `-inline-call-penalty=25` (default restated) | 229 | 0 / 0 | 28,993, code byte-identical to base | 0 / 0 |
| `-inline-instr-cost=7` | 35 | 203 / 9 | 6,807 | 22,296 / 110 |
| `-simplifycfg-sink-common=false` | 39 | 190 / 0 | 26,523 | 2,542 / 72 |
| `-force-import-all` | 190 | 40 / 1 | 28,506 | 546 / 59 |
| `-rotation-max-header-size=4` | 229 | 0 / 0 | 28,355 | **638 / 0** |

No corrupted record target is reproduced. A second, independent build set gives an identical
`knob-pairs.json`.

The records lost by the near-default variants are serde `ContentDeserializer` and
`AdjacentlyTaggedEnumVariantSeed` bodies:

- `iil70`: 0x204ab30, 0x20794b0, 0x3a02f80, 0x56a8630
- `iil200`: 0x20794b0, 0x211a450
- `ihint480`: 0x2666a60, 0x364c6d0

The only records any variant gains are:

- `iil50`: eight 536-byte alloc `DedupSortedIter` bodies (0x266ab90 ... 0x4d5c510)
- `bin-it180` and `-force-import-all`: one serde body, 0x5692a20
- `-inline-instr-cost=7`: the same nine

The probe packet registered all nine from its own 5-unit (`u5`) and 2-unit (`u2`) builds. Its
`build.sh` passes no `-C llvm-args`, so the default options reproduce every gained record at
another unit count. `verify.py` re-qualifies all 16 lost or gained records against the pinned
binary.

One crate only, through `RUSTC_WRAPPER` (`wrapper-pairs.json`, same base, both build sets identical):

| Variant | Target crate's pre-link bitcode changed | Records (of 250) | #115 FDEs matched | base-only / variant-only |
| --- | --- | ---: | ---: | ---: |
| `serde`: `-inline-threshold=225` | yes | 229 | 28,993, code byte-identical to base | 0 / 0 |
| `serde`: `-inline-threshold=100` | yes | 229 | 28,993, code byte-identical to base | 0 / 0 |
| `serde`: `-import-instr-limit=70` | no | 229 | 28,993, code byte-identical to base | 0 / 0 |
| `serde_core`: `-inline-threshold=225` | no | 229 | 28,993, code byte-identical to base | 0 / 0 |
| `serde_json`: `-inline-threshold=225` | yes | 229 | 28,989 | 4 / 0 |
| `chrono`: `-inline-threshold=225` | yes | 229 | 28,992 | 1 / 0 |
| **`deps_requests`** (instantiating crate): `-inline-threshold=225` | yes | **50** | 8,530 | 20,464 / 1 |

Census: 823 of 12,885 work items pass some `-C llvm-args`, many only `-threads`. Packets that
name one of the five main knobs back 1,700 of 128,093 registered #115 windows
(1,188,366 of 69,505,768 bytes, 1.7%). For `-inline-threshold` alone the figures are 317 packets
and 1,019 windows (487,838 B). The most frequent literal is 225 (120 occurrences), which is
below the O3 default of 250, not equal to it.

## Inferences

- **None of the ten options is set globally in #115.** Each tested value changes the dependency
  code and matches fewer #115 FDEs than the default. All but one also reproduce fewer records;
  the smallest loss is 2 records (`iil200`, `ihint480`). `-rotation-max-header-size=4` keeps all
  229 records. It is excluded only on the whole image: it loses 638 FDEs that base matches and
  gains none. The default build is never beaten on records or on whole-image FDEs.
  Every record that a variant gains is also reproduced by a default-option build at another unit
  count. Since one global RUSTFLAGS value applies to every crate, the default LLVM options are
  inferred for the dependency code this harness models.
- **Restating a default is not neutral for `-inline-threshold`.** `it250` loses 190 records,
  while `iil100` and `icold45` are byte-identical to base. Inference from LLVM's
  `getInlineParams`: an explicit `-inline-threshold` also drops the default cold-callee (45) and
  size thresholds. Any explicit `-inline-threshold` therefore moves away from #115, whatever its
  value, including the frequent 225.
- **Passing a knob to the final crate only is also excluded.** With thin LTO, the import limit acts
  only in the final process (`bin-iil70` code is byte-identical to global `iil70`). The
  inline-threshold effect comes mostly from the ThinLTO backend, which runs in that process
  (`bin-it180` 28 records, `bin-it225` 37). A knob given only to the binary crate would therefore
  change every crate's post-link code, and #115 shows no sign of that.
- **A knob on one crate is visible only where the code is instantiated.** Given only to the crate
  that instantiates the generic serde code, `-inline-threshold=225` loses 179 of 229 records. In
  #115 the matching code is instantiated in the first-party crates that the probe's library stands
  in for. A per-crate knob on those crates is therefore excluded for this code.
- **The same knob on a crate that only supplies generic code changes almost nothing.** It reached
  `serde`, `serde_json` and `chrono`, since their pre-link bitcode changed. The linked code changed
  by at most 4 FDEs and lost no record. The ThinLTO backend in the final process re-optimises their
  code with the defaults. On such crates this harness cannot exclude a per-crate knob.
- **Consequence for harness packets (inference).** The thresholds that harness packets set
  compensate for missing context: callers, call counts and partition content that a small harness
  lacks. They are not evidence of #115 flags. Their windows stand on their byte comparisons, not on
  the flag values.

## Unknowns and limitations

- One harness models dependency crates (serde, serde_json, rmp-serde, bytes, chrono and
  const-hex) and one instantiating crate. A per-crate knob on a #115 crate whose code this harness
  does not instantiate is not excluded. On crates that only supply generic or library code, the
  effect is nearly invisible, 0 to 4 FDEs here.
- Options outside the ten are not tested, for example `-force-attribute`,
  `-tail-dup-placement-threshold` and `-likely-branch-weight`. Each appears in 17 or fewer recipes,
  and many recipes pass only `-threads`. PGO is not tested either. RUSTFLAGS is not embedded, so the full set stays unresolved.
- The 21 records the 16-unit base misses come from the probe's other unit counts and feature
  set. They are a partition effect recorded by `RE-002-i11391-codegen-units-sweep`, not a knob
  effect.

## Reproduce

```sh
p=research/work-items/RE-002-i11391-llvm-knob-pairs
bash $p/knob_build.sh && OUT=$PWD/work/i11391-knob2 bash $p/knob_build.sh      # 2 x 23 builds, ~40 s each, 16 vCPUs
bash $p/wrapper_build.sh && OUT=$PWD/work/i11391-knob2 bash $p/wrapper_build.sh  # 2 x 7 builds (base shared)
python3 -B $p/knob_compare.py work/i11391-knob work/i11391-knob2 --write          # second root must be identical
python3 -B $p/wrapper_compare.py work/i11391-knob work/i11391-knob2 --write
python3 -B $p/knob_census.py --write
python3 -B $p/verify.py [--rebuild-root work/i11391-knob2]
```

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, cargo 1.95.0, `--offline --locked`, with
`RUSTFLAGS=-C save-temps --remap-path-prefix=<root>=/src` plus the variant flag. The raw output is in
[offline.log](offline.log).

`verify.py` needs only the committed files and the pinned binary. It checks:

- the claims above, asserted on `knob-pairs.json` and `wrapper-pairs.json`;
- the 16 lost or gained records, compared again with the #115 FDE bytes, with a one-byte
  mutation control for each;
- a fresh census, which keeps the recorded proportions as main grows;
- `MANIFEST.sha256`.

Given `--rebuild-root`, it also re-scores an independent build set.

Next question: does a first-party harness that instantiates its own code reproduce its
registered windows only at the default options? A candidate is the crate that holds the l1
Location window. This would test the per-crate path on a #115 first-party crate rather than on the
probe's stand-in.
