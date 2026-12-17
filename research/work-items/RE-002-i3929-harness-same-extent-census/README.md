# RE-002-i3929-harness-same-extent-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Source builds**: rustc 1.95.0 ThinLTO objects (`-C save-temps`) of eleven committed `RE-002-i3929-*` harnesses:
  `h2-tracing-log-census` (h2t), `hyper-fork-tracing-log-census` (hft), `hyper-fork-tls-tracing-log-census` (hft2),
  `ruint-serde-census` (rus), `alloy-rlp-vendor-census` (al), `hashbrown-indexmap-tls-census` (hi),
  `http-h2-hyper-tls-census` (hh), `idna-icu-smallvec-impl-serde-census` (is), `revm-alloy-ruint-tls-census` (ra),
  `serde-vec-seq-deserializer-census` (vs), `tokio-rayon-crossbeam-wave2-census` (tr2).
- **Attribution**: `component = "foundation"`; `dependency` is `vendored-crates`, `rust-core`, `rust-alloc` or `rust-std`
  from the candidate symbol (Self-type crate for impl blocks, pointee crate for drop glue). No first-party credit, no gate change.
- **Claim status**: observation for the byte comparisons; inference for type identity (see Limits).

## Result

1,482 previously unregistered lower-half `.text` FDEs (370,491 B) now have a same-extent comparison window:

| Outcome | Windows | Bytes |
| --- | ---: | ---: |
| Relocation-qualified match (equal outside relocation fields) | 1,014 | 235,626 |
| Unmatched same-extent candidate | 468 | 134,865 |

Only 1 window is raw-equal; the rest differ in PC-relative relocation fields (the 468 unmatched also elsewhere).
Raw-equal bytes over all 1,482 windows: 321,020. Every number is in `offline.log`.

Largest: hyper `Client::encode` 0x2e7a850 (5,470 B, unmatched), h2 `DynStreams::recv_push_promise`
0x2498810/0x24991c0 (2,480 B, matched), futures-util `Map<MapErr<..>>` drop glue x3 (2,407 B, matched),
h2 `recv_eof` x2 (1,906 B, matched).

## Selection rule (census.py)

1. Target FDE: complete `.eh_frame` `.text` FDE, start below the midpoint 0x3c04e80, at least 64 B, not overlapping any
   registered window or work-item extent (registry shards included).
2. Candidate: a harness-object function of exactly the same length, not from a harness crate (`hl_*`, `main`).
   The candidate with the most equal non-relocation bytes is chosen.
3. Accepted when the capstone mnemonic sequence equals the target one, or at least 90% of non-relocation bytes are
   equal, and the target body has no `lea` to a first-party panic Location. 16,802 same-length pairs failed this rule.
4. `byte_progress.compare` decides raw / relocation-qualified equality. Unmatched candidates are registered as unmatched.

The earlier census packets matched only exact relocation-qualified bodies under a narrow per-crate symbol filter
(no drop glue, no sysroot, no hyper in some); this pass widens the symbol filter and admits unmatched candidates.

## Limits (unknowns)

- Short bodies (550 windows under 128 B) can be identical code for different generic instantiations. Equality
  shows identical machine code, not that the target instance has the candidate type; labels name the candidate symbol only.
- Relocation targets are not compared (as in all relocation-qualified windows).
- Unmatched candidates from generic functions (for example serde `ContentDeserializer` or `serde_json::from_str`) may be
  instantiated over first-party types in the target; the window records the comparison only and credits no first-party code.

## Reproduce

Build each harness as its packet README describes, with `CARGO_TARGET_DIR=/tmp/h2t`, `/tmp/hft`, `/tmp/hft2`, `/tmp/rus`
for the first four and `CARGO_TARGET_DIR=/tmp/hb-<packet suffix>` plus `--target x86_64-unknown-linux-gnu` for the other seven.
The exact census command (all eleven `--build LABEL DEPS_DIR HARNESS` triples), its output, `--verify`, the registration
and the overlap check are the first lines of `offline.log`. Then:

```
python3 research/work-items/RE-002-i3929-harness-same-extent-census/census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-harness-same-extent-census
```

Static analysis and local rebuilds only; the captured binary is never executed.

### Historical overlap check for PR #11149

On 21befe919a the original verifier stopped at 0x14f0200 before it
could check the Hyper placements. Four reports also compare 31 registered
FDEs covering 3,828 bytes. The compiler bytes agree between submissions for
eight. The other 23 retain the original negative results. The two sets of
compiler candidates match 3,236 and 3,287 target positions respectively.
None of the 31 is credited a second time. Historical verification checks
the four report digests, source slices, target digests and full extents.
The occupancy scan for new registrations still reserves these ranges.
