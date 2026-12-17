# RE-002: POSIX recurrence offset selection in node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Earlier [POSIX timezone offset parsing](../RE-002-node115-chrono-posix-tz-offset/README.md)
and [transition syntax](../RE-002-node115-chrono-posix-tz-transition/README.md)
packets verify inputs to the rule selector, not its behavior around a gap,
fold, or UTC transition. The [published-crate comparison](../RE-002-node115-vendor-overflow-census/census.json)
matches most bytes of the linked Chrono 0.4.38 selection routines;
this packet resolves both direct consumer paths and reconstructs their
pure arithmetic over typed recurring rules.

The local-time cache at `0x162b390` directly calls the UTC selector
`0x1626890` at `0x162b75f`, and the civil-time selector `0x1626a70`
at `0x162b63c`. The UTC selector's recurrence handoff is
`0x16269c5 → 0x16239c0`. It converts the two transitions with their
**pre-transition** offsets, handles northern and southern seasons,
and checks previous/current/next-year dates (calls at
`0x1623b64`, `0x1623ba0`, `0x1623be8`, `0x1623d52` and elsewhere).
The civil-time path calls `0x1623e50` at `0x1626bf6`, separately
classifying gaps and folds using the local rule and change in offset.
The inclusive upper fold bound at `0x1624074` is intentional, as is
the branch-specific ownership of the first second of a spring gap.

The civil helper orders seasons by nominal month. Equal months follow
the same local branch even when the transition days are reversed.
For example, both March week-two/week-four orders report daylight time
for January 1 as a local value. UTC distinguishes the two rules by
their actual transition instants. The reference probe covers both
same-month orders and samples each transition boundary.

The Rust API uses seconds east of UTC and the existing packed calendar
range (Gregorian years −262143 through 262142) for requested seconds.
It checks rule and offset bounds at construction. It does not parse a
TZ string or file, reproduce the cache, resolve filesystem paths, or
provide a local-zone default. Synthetic TZif v3 bytes are generated in
a temporary directory only to select fully specified rule inputs for
the independently compiled reference. They are not replay fixtures.

## Reproduce

With Capstone 5 and the checksum-locked reference crates in the Cargo
cache, run from the repo root:

```sh
python3 -B research/work-items/RE-002-node115-posix-recurrence/verify.py
python3 -B research/work-items/RE-002-node115-posix-recurrence/compare.py
cargo test --locked --offline --manifest-path src/node115-base/Cargo.toml
```

The verifier checks the target hash and indexed FDEs, direct calls and
decision operands, with negative controls for the UTC ordering, fold
boundary and consumer dispatch. The comparison runs Chrono's public
local-zone API in one process per test timezone and mode, compares
with the Rust implementation, and rejects UTC fallback. Cases span
1899–2108 including start/end ±1 s, month-weekday and both Julian
notations, signed/extended transition hours, unequal offsets of both
signs, southern/northern seasons and transitions that move across UTC
year boundaries. Chrono supplies the expected local result, not an
assumption that the civil classification inverts UTC selection.
Neither verifier executes or emulates captured node code.
