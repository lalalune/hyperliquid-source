# RE-004 #3908 · Which spot pricing paths propagate index failures?

Component assets. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base e999513030659281676ea1e3abb07c1d63403410. MIT Rust.
Observed call and source-location records, inferred value semantics.

## Reproduce

From repository root with work/ present

```sh
cargo test --locked --offline -q --manifest-path src/node115-assets/Cargo.toml
python3 -B research/work-items/RE-004-i3908-spot-meta-and-px-diff/indexed-spot-pricing/replay.py
python3 -B research/work-items/RE-004-i3908-spot-meta-and-px-diff/metadata-ticks/replay.py
```

Offline, Linux x86-64. Versions and fixture hashes in offline.log. Same
release Cargo.lock and rustc --edition=2024 -O probe settings as
../fixed-tick-index. Only reconstructed code runs. The third command
rechecks both caller families against the earlier metadata models.

## Evidence

Change types: non-ui
Test results: tests.log has 24 passing tests. Before adding the two
methods, tests/indexed_spot.rs gave E0599 on each. The regression replay
passed 188,496 cases, two twin comparisons and four mutation controls.
Runtime logs: offline.log records 36,750/36,750 matching outcomes across
6,125 table fixtures and six price/offset/flag choices. 12,822 returned
both prices and divisors, 23,928 returned matching errors on both paths.
Proof of change: src/node115-assets/src/meta/relative.rs now passes
lookup errors through both indexed methods while preserving callback
semantics. The test distinguishes pair bounds, candidate bounds, token
bounds on a miss, and successful fixed ticks with an empty token array.

ELF VAs. See ../metadata-ticks/comparison.log for full FDE hashes and
extents and ../fixed-tick-index for the lookup oracle. At 0x2891d93
and 0x5a010a3 rel32 selects 0x2892150 and 0x5a01310 respectively.
Each calls via 0x64e6a78 (RELATIVE 0x3d1a200) and returns a nonzero
override immediately. Misses take the decimal path. The model combines
the instruction-derived hash and independent bit-mask lookup with the
RE-001 scale model and exact binary64 ratio rounding.

The raw location triples in offline.log give the pointer relocation,
string length and u32 line/column. Paths are reduced to source suffixes.
At 0x3d1a28b the pair failure references spot_meta.rs 590:25.
The 0x3ed2254 candidate failure uses indexmap map/core.rs 59:35 and
0x3d1a29e uses map.rs 762:26. All three call through 0x64df620.
The three checked probe additions instead reference hashbrown raw/mod.rs
and slot 0x64df520. Each of the six locations rejects a changed column.

## Limits

No new registration or gate. Static model comparison only. No two-build
identity, assembly masks, native panic body or object allocation claim.
The projected table rejects malformed slices as in ../fixed-tick-index.
Next compare a compiled 0x3d1a200 caller using the observed IndexMap
access pattern and independently check all six relocation operands.
