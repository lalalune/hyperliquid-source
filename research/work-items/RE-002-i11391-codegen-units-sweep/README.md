# RE-002 / #11391: node #115 codegen-units, controlled thin-LTO sweep

- Component ID: `foundation` (build provenance, build plan field `profile.codegen_units`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `77f62e5459`.
- Claim status: observation (eight builds that differ only in codegen-units) and a
  scoped inference (not 1; 4 or more for the code this harness instantiates). No byte
  window, coverage or gate is added. `profile.codegen_units` stays unresolved as a
  single value.
- Question (#11391 "Narrow codegen-units"): which matched functions depend on the
  value, and which values does each allow?
- Answer: 1 unit is excluded for this code and 2 is strongly disfavoured. From 4 to
  256 units the results form a plateau that does not single out one value; 16 is
  consistent with 97.8 % of the value-dependent FDEs, and 32, 64 and 256 with 98.7 %.
  Within single dependency crates the per-FDE constraints conflict, so no uniform
  value reproduces every value-dependent FDE.

## Reproduce

From the repository root, offline (all crates are path dependencies of the harness;
nothing is fetched), rustc/cargo 1.95.0, Python 3.12, GNU nm, c++filt only for reading:

```sh
p=research/work-items/RE-002-i11391-codegen-units-sweep
bash $p/cgu_build.sh                                 # work/i11391-cgu/{1,2,4,8,16,32,64,256}
OUT=$PWD/work/i11391-cgu2 bash $p/cgu_build.sh       # second, independent build set
python3 -B $p/verify.py                              # both roots, cgu-sweep.json, manifest
```

`cgu_build.sh` runs `cargo build --release --offline --locked` on
`RE-002-node115-deps-wave-requests` eight times. Only
`CARGO_PROFILE_RELEASE_CODEGEN_UNITS` changes. LTO is `thin`, opt-level 3, overflow
checks on, `RUSTFLAGS="-C save-temps --remap-path-prefix=…"`. Each build takes about
one minute on 16 cores. Nothing is executed, neither #115 nor the harness.

## Method

- **Linked post-ThinLTO code.** With thin LTO the final `rustc` invocation writes one
  object per module of every crate, named
  `requests-<h>.<crate>-<h>.<crate>.<h>-cgu.N.rcgu.o.rcgu.o`. The comparison reads
  those objects (every such file must parse) and keeps functions whose symbol is
  defined in the linked `requests` executable. The object name gives the crate whose
  module emitted the function. Crates whose `name-hash` stem matches an rlib of the
  rustc 1.95.0 sysroot are labelled `(sysroot)`: their bitcode is precompiled at one
  unit and does not follow the profile.
- **Whole image.** Every linked function with at least 36 unmasked bytes and only
  PC32/PLT32/GOTPCREL(X) relocation fields is compared with every #115 FDE of the same
  length using `tools/byte_progress.compare`, masking the function's own relocation
  fields (the same rule as `RE-002-i11391-lto-mode-pair`). For each matched FDE the
  packet records the set of unit values that reproduce it.
- **Registered records.** The 250 complete FDEs in the harness's `census.json` are
  compared the same way. The 16-unit build reproduces 229, the figure that
  `RE-002-i11391-lto-mode-pair` obtained for thin LTO from a different object
  selection.
- **Controls.** Flipping the low bit of the first byte of every record FDE reproduces
  0 records at every value. The second build set (`work/i11391-cgu2`) must give an
  identical `cgu-sweep.json`.

## Results (`cgu-sweep.json`)

| codegen-units | Harness crate units | Linked functions | Records (of 250) | Whole-image FDEs | Bytes | Value-dependent FDEs admitted (of 27,349) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 3,468 | 5 | 2,412 | 646,883 | 161 |
| 2 | 2 | 4,146 | 103 | 12,550 | 4,797,215 | 10,299 |
| 4 | 4 | 4,554 | 216 | 27,173 | 8,839,493 | 24,922 |
| 8 | 8 | 4,486 | 218 | 28,275 | 9,297,410 | 26,024 |
| 16 | 16 | 4,711 | 229 | 28,993 | 9,679,337 | 26,742 |
| 32 | 30 | 4,740 | 232 | 29,240 | 10,026,482 | 26,989 |
| 64 | 34 | 4,741 | 232 | 29,243 | 10,037,391 | 26,992 |
| 256 | 34 | 4,740 | 232 | 29,240 | 10,026,482 | 26,989 |

29,600 FDEs match at some value; 2,251 match at every value. Origins of the matched
FDEs: 406 sysroot-only (all value-independent), 28,907 from the harness crate
(1,673 independent, 27,234 dependent), 110 from dependency crates (77 independent, 33
dependent) and 177 shared between origins. The pattern histogram over
1/2/4/8/16/32/64/256 is in `whole_image_patterns`; the largest groups are
`00111111` (13,689 FDEs, 4 units or more) and `01111111` (10,123, 2 or more).

Dependency-crate FDEs whose match depends on the value (non-generic code emitted in the
dependency's own modules; full list in `dependent`):

| Crate | FDEs | Values that reproduce them |
| --- | --- | --- |
| bytes | 7 | 2..256 (6), 4..256 (1) |
| bytes | `<Bytes as From<Vec<u8>>>::from` `0x161cc70` | 1, 2 only |
| chrono | 11 | 2..256 (7), 8..256 (4) |
| chrono | `IsoWeek::from_yof` `0x162ab10` | 1, 2, 4, 8 only |
| serde_json | `make_error` `0x5c53f00` | 16..256 |
| serde_json | `drop_in_place<ErrorImpl>` `0x5c548e0` | 8..256 |
| serde_json | `SliceRead::ignore_str` `0x5c56dd0` | 2, 8..256 |
| serde_json | `JsonUnexpected` `Display::fmt` `0x5c55110` | 1 only |

The remaining 9 are copies of `RawVecInner` growth helpers placed in serde_json modules
at 1 and 2 units; identical bodies occur in other #115 crates, so they do not say which
crate the #115 copy belongs to.

## Inference and limitations

- **Not 1.** With one unit the harness reproduces 5 of 250 records and 8 % of the
  whole-image FDEs that the plateau values match. Code that #115 holds as separate
  functions is merged or inlined differently when the instantiating crate is a single
  module. This excludes `codegen-units = 1` for the crates that instantiate the
  serde/rmp-serde/serde_json code this harness models. 2 units reproduce 103 records
  and 43 % of the plateau FDEs and are strongly disfavoured.
- **No single value from 4 up.** 4 to 256 differ by about 7 % of whole-image FDEs.
  Values of 32 and above reproduce three records and about 250 FDEs more than 16, but
  the harness crate stops splitting at 34 units, so the harness cannot separate those
  values from each other. Its partitioning also differs from the larger #115 crates.
- **Conflicting per-crate constraints.** chrono alone would allow only 8 (`from_yof`
  needs 8 or fewer, four others need 8 or more). bytes allows none: `From<Vec<u8>>`
  needs 1 or 2 and `shallow_clone_vec` needs 4 or more. serde_json needs 1 for
  `JsonUnexpected::fmt` and 16 or more for `make_error`; these two #115 FDEs are 4,624
  bytes apart, so no uniform value fits. ThinLTO import and inlining depend on the
  whole program, and #115 enables crate features that this harness does not. A
  dependency's partitioning in the harness is therefore not a faithful model of its
  partitioning in #115.
- The default of 16 remains consistent with all records this harness registered at
  16 and with 97.8 % of value-dependent FDEs, but the test does not distinguish it
  from 4, 8, 32, 64 or 256. Duplicate-copy counts per crate (the falsification test in
  the issue) are not examined here: #115 carries no symbols, so copies cannot yet be
  attributed to crates.

## Cross-check: one generic function in three shapes (round 3)

Lane i11389 (open PR #12101, `research/work-items/RE-002-i11389-tokio-dealloc-cgu4`)
rebuilt tokio 1.53.1 `runtime::task::raw::dealloc` in one harness at 1, 2, 4, 5, 8, 12
and 32 units. It reported a 68-byte out-of-line body at 1 and 2 units, a 346-byte body
that calls `<Box<dyn Any> as Drop>::drop` (0x15e7650) out of line at 4 units, and a
379-byte body that inlines that release at 5 to 32 units. `tokio_dealloc_check.py`
confirms from the pinned binary that #115 holds all three shapes at once: 30 complete
68-byte FDEs (0x2b2ca40..0x2b2d5d0, 0x3d175d0, 0x5a977e0..0x5a97bf0), 14 of 346 bytes
and 2 of 355 bytes that each call 0x15e7650 (0x15e36b0..0x15e5750), and 38 of 379 bytes
without that call (0x146c650..0x1473ff0, 0x16a3db0..0x16bf470). The address lists are
the windows registered with `raw::dealloc` labels; the check also rejects a 346-byte
body with its call byte replaced.

Inference: `raw::dealloc` is generic, so each copy is emitted in the crate that spawns the
future, and its shape follows that crate's partitioning. Read through the i11389 harness,
the three shapes would need 1 or 2, exactly 4, and 5 or more units at the same time. So
this function, like chrono, bytes and serde_json above, does not give one global value;
it is one more per-function conflict. The 4-unit result applies to that harness, not to
the #115 crates. (i11389's own README reaches the same conclusion.) `profile.codegen_units`
stays unresolved.

Next question: find a first-party #115 crate large enough to split into more than 16
units, register several private helpers it duplicates, and count distinct copies.
Alternatively, rebuild one dependency with #115's own feature set and repeat this sweep.
