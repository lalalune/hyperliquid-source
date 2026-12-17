# RE-002-i3929-harness-same-extent-wave3

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Source builds**: rustc 1.95.0 ThinLTO objects of 86 further committed `RE-002-*` harness directories (the
  remaining Rust `RE-002-*/<dir>/` harnesses with Cargo.toml and Cargo.lock after wave 2: the `*-link` probes,
  serde/rmp-serde monomorph censuses, btree/collections/sysroot censuses and others; native C/C++ library builds and
  the reth workspaces are excluded), built with the generic wave-2 recipe
  `CARGO_TARGET_DIR=/tmp/hbt-<slug> RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
  --target x86_64-unknown-linux-gnu`. The exact 86 `--build` triples are in `offline.log`.
- Wave 3 of `RE-002-i3929-harness-same-extent-census`; windows from waves 1 and 2 are occupied here. Harness
  workspace-member crates are excluded (`cargo metadata`), as in wave 2.
- **Attribution**: `component = "foundation"`; `dependency` is `vendored-crates`, `rust-core`, `rust-alloc` or `rust-std`
  from the candidate symbol (Self-type crate for impl blocks, pointee crate for drop glue). No first-party credit, no gate change.
- **Claim status**: observation for the byte comparisons; inference for type identity (see Limits).

## Result

247 previously unregistered lower-half `.text` FDEs (70,426 B) now have a same-extent comparison window:

| Outcome | Windows | Bytes |
| --- | ---: | ---: |
| Relocation-qualified match (equal outside relocation fields) | 43 | 14,048 |
| Unmatched same-extent candidate | 204 | 56,378 |

Only 0 window is raw-equal; the rest differ in PC-relative relocation fields (the 204 unmatched also elsewhere).
Raw-equal bytes over all 247 windows: 62,152. Every number is in `offline.log`.

Largest: rmp-serde `Deserializer::any_inner` candidates at 0x18f56d0 and 0x3183510 (2,365 B each, unmatched; generic over the
visitor, so the target instances may use first-party visitors) and serde `Serializer::collect_seq` 0x2572c40 (1,851 B, unmatched). Details in `offline.log`.

## Selection rule (census.py)

1. Target FDE: complete `.eh_frame` `.text` FDE, start below the midpoint 0x3c04e80, at least 64 B, not overlapping any
   registered window or work-item extent (registry shards included).
2. Candidate: a harness-object function of exactly the same length, not from a harness crate (`hl_*`, `main`).
   The candidate with the most equal non-relocation bytes is chosen.
3. Accepted when the capstone mnemonic sequence equals the target one, or at least 90% of non-relocation bytes are
   equal, and the target body has no `lea` to a first-party panic Location. 16,012 same-length pairs failed this rule.
4. `byte_progress.compare` decides raw / relocation-qualified equality. Unmatched candidates are registered as unmatched.

## Limits (unknowns)

- Short bodies (121 windows under 128 B) can be identical code for different generic instantiations. Equality
  shows identical machine code, not that the target instance has the candidate type; labels name the candidate symbol only.
- Relocation targets are not compared (as in all relocation-qualified windows).
- Unmatched candidates from generic functions (for example serde `ContentDeserializer` or `serde_json::from_str`) may be
  instantiated over first-party types in the target; the window records the comparison only and credits no first-party code.

## Reproduce

Build each listed harness with the recipe above, then run the `census.py` command recorded at the top of
`offline.log` (86 `--build LABEL DEPS_DIR HARNESS` triples) and:

```
python3 research/work-items/RE-002-i3929-harness-same-extent-wave3/census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-harness-same-extent-wave3
```

Static analysis and local rebuilds only; the captured binary is never executed.
