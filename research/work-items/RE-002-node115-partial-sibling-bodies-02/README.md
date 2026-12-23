# RE-002 #11389 · Second qualified-sibling-body pass, scoped to vendored crates

- Component ID: `foundation` (research allocation only); dependency: `vendored-crates`.
- Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Selection base: `04788d7bdfbc2ef606fea3adceac4e153ba5a396`; independent Linux
  reproduction began at `34a2c822fa` with the same registry result.
- Claim status: observation for extents, bytes and relocation fields; inference for
  the generic function identity. The concrete key/value types remain unresolved.
- Scope: only the issue's unchecked partial-window item for `vendored-crates`.
  No first-party implementation, component gate or whole-node equivalence is claimed.

## Bounded question and result

Did a qualified window added since the first 52-window sibling-body pass contain the
correct compiler body for a still-partial Serde window?

Yes, for one complete `.eh_frame` `.text` FDE:

| Target ELF VA | Bytes | Generic function | Qualified sibling | Source body SHA-256 |
| --- | ---: | --- | --- | --- |
| `0x2ebb420..0x2ebb6a8` | 648 | `serde_core::ser::SerializeMap::serialize_entry` | `0x5099cd0` | `0834b9b6674bad9e1d00f5dc6d9f23a959794bbc38036e0b56ca21b1d0591089` |

The target body SHA-256 is
`3f1f397b60a2d2e22e5fb1196b07af447428e5d1992ecfa4810a0b9a69f9cbae`.
The replacement body comes from offset 18,227 of the independently compiled
`RE-008-node115-staking-record-writers/bodies.bin`, not from target bytes.
The previous candidate remains under `prior_candidate`; it had seven differing
non-relocation bytes and was not relocation-qualified.

The new comparison has 596 non-relocation bytes, all equal, plus 13 four-byte
relocation fields. Eleven bytes inside those fields are coincidentally raw-equal,
giving 607/648 raw-equal bytes and relocation-qualified equality. Only 1 of 13
resolved static destinations equals the corresponding sibling destination; the
other destinations are not claimed equal. No instruction relaxation is used.

## Selection denominator and exclusions

The scan examined all 463 partial node #115 windows visible at the selection base:

- 447 had no equal qualified sibling body;
- 15 had a new sibling match outside this packet's `vendored-crates` scope and were
  deliberately left unchanged (14 `rust-core`, one `rust-alloc`);
- one was the in-scope Serde replacement above.

A candidate must be a complete FDE of equal length, have at least 24 literal bytes,
and compare equal outside compiler relocation fields. The implementation reuses the
first packet's comparison routines, adding only the explicit dependency scope.
This is a partial-window follow-up, not a new census of all node functions.

## Evidence and limitations

`census.json` stores the original VAs, source and target hashes, prior-body hash,
seven-byte prior mismatch count, all relocation offsets/kinds/addends, and destination
comparison count. `offline.log` records the independent Linux registration,
catalogue generation and focused controls.

Not established: concrete generic type arguments, original caller ownership, the
12 unequal/open relocation destinations, helper/data/vtable closure, exception-table
equality, wire behavior, or any full-scope acceptance gate. Equal compiler code does
not identify the original map's key/value types. Generated catalogue differences also
refresh pre-existing generated drift; this packet itself changes one window, adds
seven raw-equal bytes and moves that window from partial to relocation-qualified.

## Replay

From repository root, with Python 3 and the authenticated target present:

```sh
p=research/work-items/RE-002-node115-partial-sibling-bodies-02
python3 "$p/census.py"
python3 -m unittest tests/test_partial_sibling_bodies_02_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

`python3 "$p/census.py" --select` repeats selection only on a checkout where the
window is still partial; it overwrites `census.json`, so use a transient work copy.
`--register` was run once before `make catalogue`. Static/offline analysis only: the
captured node was read as bytes and never executed; no network, keys or signing were
used. The four focused tests reject seven record corruptions, recompute the old
candidate's seven differences, verify the registered prior candidate, and prove that
the new source also qualifies at its sibling rather than being transplanted target
code.

Next question: identify the map key/value types and resolve the remaining 12
relocation destinations before assigning caller or behavioral ownership.

## Correction of 2026-12-23

`tools/byte_progress.require` now refuses conditions that are not exact bools. `census.py` passed it the
result tuple of `match(...)` and an `re.Match`, so it stopped with `ValueError: requirement condition must be exact
bool` on correct records. Every record then raised, edited or not, so the edited-record control passed without
testing anything. Both conditions are now `is not None`. The stored records, comparison rules and registry rows are
unchanged and verify again. Before and after are at the end of [offline.log](offline.log).
