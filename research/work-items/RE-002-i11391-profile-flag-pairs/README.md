# RE-002 / #11391: node #115 debug-assertions and panic strategy from one-setting build pairs

- Component ID: `foundation` (build provenance; build plan fields `profile.debug_assertions`
  and `profile.panic_strategy`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `5de5e7f0fb`.
- Claim status: observation (three controlled harness builds compared with #115) and a
  scoped inference (the two profile values below). No byte window, coverage or gate is
  added.
- Question (#11391 closing rule: every build setting exact, or inferred with a pair of
  builds): the build plan inferred `debug-assertions = off` from one absent message, which
  it called weak evidence, and `panic = "unwind"` from the size of `.gcc_except_table`.
  Neither had a pair of builds that differ in that setting alone.
- Answer: both are now inferred from pairs. Turning on debug assertions or switching to
  `panic = "abort"` loses 215 and 219 of the 229 harness records the inferred profile
  reproduces. Each variant emits standard-library panic Locations of its own (49 and 1),
  and none of them occurs in #115. All 163 that the inferred profile emits occur in #115.

## Reproduce

From the repository root, offline (Rust 1.95.0, the cached crates of the harness lockfile,
pyelftools, binutils `readelf`/`nm`):

```sh
p=research/work-items/RE-002-i11391-profile-flag-pairs
OUT=$PWD/work/i11391-pairs  bash $p/pair_build.sh     # base, debug-assertions, panic-abort; ~40 s each
OUT=$PWD/work/i11391-pairs2 bash $p/pair_build.sh     # second, independent build
python3 -B $p/pair_compare.py work/i11391-pairs work/i11391-pairs2   # --write refreshes pairs.json
python3 -B $p/verify.py                               # recorded checks, #115 checks, replay if roots exist
```

`pair_build.sh` builds the `RE-002-node115-deps-wave-requests` harness with the inferred
#115 profile (opt-level 3, overflow checks, thin LTO, 16 codegen units, `-C save-temps`),
as `RE-002-i11391-codegen-units-sweep/cgu_build.sh` does, and changes one Cargo setting
per variant: `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true` or
`CARGO_PROFILE_RELEASE_PANIC=abort`. Nothing is executed: neither #115 nor the harness.

## Method

1. **FDE matching.** `pair_compare.py` reuses `sweep` of the codegen-units sweep packet:
   a #115 FDE is matched when a linked post-ThinLTO function of the same length is
   relocation-qualified equal to it (`tools/byte_progress.compare`, the function's own
   relocation fields masked, at least 36 unmasked bytes). The 250 registered records of
   the harness packet are counted apart, with a corrupted-first-byte control.
2. **Panic Locations.** `census.locations` of `RE-002-i11391-location-copy-census` reads
   every Location record of the linked harness executable and of #115. Only records whose
   file is a standard-library source (`/rustc/59807616e.../library/...`) are compared,
   because #115 links the same published 1.95.0 sources (`RE-002-node115-rust-sysroot-identity`).
   A record that only a variant emits is a panic site that this setting adds.

## Results (`pairs.json`, equal from both build roots)

| Variant | Records reproduced (of 250) | #115 FDEs matched | Matched by base, not by the variant | Matched by the variant, not by base | std Locations | ... of them in #115 | Variant-only std Locations in #115 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| base (inferred profile) | **229** (703,657 B) | 28,993 | | | 163 | **163** | |
| debug-assertions = true | 14 (5,271 B) | 21,546 | 7,448 | 1 | 212 | 163 | **0 of 49** |
| panic = abort | 10 (2,127 B) | 21,718 | 7,288 | 13 | 164 | 163 | **0 of 1** |

The base row equals the 16-unit row of the codegen-units sweep (229 records, 28,993 FDEs).
No corrupted record target is reproduced in any build.

**Debug assertions.** The 49 Locations only the debug-assertions build emits are checks in
inlined `alloc` and `core` code: `btree/node.rs` (8), `str/validations.rs` (6),
`raw_vec/mod.rs` (6), `vec/mod.rs` (5), `slice/sort/shared/pivot.rs` (3) and 17 more
files. The standard library itself is precompiled in both builds, so these records are
emitted where the harness crates, compiled with the setting, inline that code
(inference). 23 of the 49 are in files from which #115 has other Location records
(#115: 361 distinct standard-library Location contents in 110 files). The one FDE that only this variant matches,
`0x2f0e4f0` (167 B, `<BTreeMap as Drop>::drop` in the harness), contains no added check: it
calls `IntoIter::dying_next` and `drop_key_val` out of line, which the base build inlines.

**Panic strategy.** The only Location the abort build adds is `panic_abort/src/lib.rs:28:5`;
#115 does not have it. The 13 FDEs that only the abort build matches are a 294-byte
`chrono::format::scan::nanosecond_fixed` (inlined in the base build) and twelve 79-byte
`drop_in_place` bodies of harness stand-in types. For the same types the base build
emits 110-byte (and one 348-byte) bodies whose CIE has an LSDA (`zPLR`), so they have
landing pads. In #115 all 14 variant-only FDEs use a CIE without an `L`
augmentation, so they have no LSDA and no landing pad. An unwinding build emits the same
code for a function that needs no cleanup. #115 has 52,682 FDEs whose CIE has an LSDA.

## Inference and limitations

- `debug-assertions = false` and `panic = "unwind"` for the crates the harness models,
  each inferred from a pair that changes only that setting. Per-package overrides remain
  possible and are not tested.
- The debug-assertions variant also turns on the `ub_checks` of inlined standard-library
  code, which Cargo ties to the same setting. The test therefore rejects both together.
  It does not test `-Z ub-checks` or `-C debug-assertions` passed by other means.
- The variant-only matches are explained by inlining in a small harness and by stand-in
  types: none contains the code a variant adds. They are listed in `pairs.json`.
- This changes no window: the 229 records were already registered by their packet.

Next question: `profile.rustflags` (other `-C` options) and `profile.codegen_units` stay
unresolved; `codegen_units` needs an upper bound that Location records cannot give
(`RE-002-i11391-location-copy-census`).
