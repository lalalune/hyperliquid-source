# RE-002-i3929-harness-same-extent-wave2

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Source builds**: rustc 1.95.0 ThinLTO objects of 51 committed `RE-002-*` harness directories (every
  `research/work-items/RE-002-*/<dir>/` with a Cargo.toml and Cargo.lock in the rust-vendor waves 5-8, thinlto waves 2/3/5,
  rust-tls-runtime, zforks waves 1-4, wave17/18/19/20 vendor censuses), all built with one generic recipe:
  `CARGO_TARGET_DIR=/tmp/hbt-<slug> RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
  --target x86_64-unknown-linux-gnu` (after `cargo fetch --locked`), objects kept in `/tmp/hbo/<slug>`. The exact
  51 `--build` triples are in `offline.log`. This recipe can differ from each source packet own build flags.
- Wave 2 of `RE-002-i3929-harness-same-extent-census` (its windows are occupied here, so nothing is counted twice).
  It also excludes every crate that is a workspace member of the source harness (`cargo metadata`), so types the
  harness itself defines never get dependency credit.
- **Attribution**: `component = "foundation"`; `dependency` is `vendored-crates`, `rust-core`, `rust-alloc` or `rust-std`
  from the candidate symbol (Self-type crate for impl blocks, pointee crate for drop glue). No first-party credit, no gate change.
- **Claim status**: observation for the byte comparisons; inference for type identity (see Limits).

## Result

625 previously unregistered lower-half `.text` FDEs (180,983 B) now have a same-extent comparison window:

| Outcome | Windows | Bytes |
| --- | ---: | ---: |
| Relocation-qualified match (equal outside relocation fields) | 195 | 47,984 |
| Unmatched same-extent candidate | 430 | 132,999 |

Only 0 window is raw-equal; the rest differ in PC-relative relocation fields (the 430 unmatched also elsewhere).
Raw-equal bytes over all 625 windows: 154,658. Every number is in `offline.log`.

Largest: clap `Help::write_args` 0x1642c90 / 0x1641950 / 0x16422f0 (2,464-2,466 B, unmatched) and axum
`PathRouter::call_with_state` 0x2a8e250 (1,926 B, unmatched). Details in `offline.log`.

## Selection rule (census.py)

1. Target FDE: complete `.eh_frame` `.text` FDE, start below the midpoint 0x3c04e80, at least 64 B, not overlapping any
   registered window or work-item extent (registry shards included).
2. Candidate: a harness-object function of exactly the same length, not from a harness crate (`hl_*`, `main`).
   The candidate with the most equal non-relocation bytes is chosen.
3. Accepted when the capstone mnemonic sequence equals the target one, or at least 90% of non-relocation bytes are
   equal, and the target body has no `lea` to a first-party panic Location. 16,347 same-length pairs failed this rule.
4. `byte_progress.compare` decides raw / relocation-qualified equality. Unmatched candidates are registered as unmatched.

## Limits (unknowns)

- Short bodies (228 windows under 128 B) can be identical code for different generic instantiations. Equality
  shows identical machine code, not that the target instance has the candidate type; labels name the candidate symbol only.
- Relocation targets are not compared (as in all relocation-qualified windows).
- Unmatched candidates from generic functions (for example serde `ContentDeserializer` or `serde_json::from_str`) may be
  instantiated over first-party types in the target; the window records the comparison only and credits no first-party code.

## Reproduce

Build each listed harness with the recipe above, then run the `census.py` command recorded at the top of
`offline.log` (51 `--build LABEL DEPS_DIR HARNESS` triples) and:

```
python3 research/work-items/RE-002-i3929-harness-same-extent-wave2/census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-harness-same-extent-wave2
```

Static analysis and local rebuilds only; the captured binary is never executed.
