# RE-011: which revm release node 115 vendors

- Component: `evm` (dependency evidence), issue 3918.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the Locations, inference for the version. No gate, owner or window changes.

## Question

The byte census names revm 41.0.0 and the fork audit places the private `revm-precompile` in the 40.0.3 era. Which is it?

## Result

**revm 41.0.0 fits every Location. 40.0.3 does not.** The node holds 120 panic Locations in six vendored revm crates.

| Crates of revm | Locations that fit |
| --- | ---: |
| 40.0.3 | 100 of 120 |
| 41.0.0 | **120 of 120** |
| 43.0.3 | 45 of 120 |

- `revm-context-interface` separates 40.0.3 and 41.0.0 best: 44 and 58 of 58. `revm-bytecode` (2 and 6 of 6) and
  `revm-interpreter` (27 and 29 of 29) agree.
- The 34 Locations of the private `revm-precompile` fork fit 36.0.3 and 41.0.0 equally. The fork audit
  names only 36.0.0 and 36.0.1, so its result does not contradict 41.0.0.
- `alloy-eip7702` 0.6.3 fits both of its Locations. 0.6.1 and 0.6.4 fit neither.
- `alloy-primitives` has three Locations, and they fit all seven versions tried (1.4.1 to 1.8.1). Its version stays open.

## Method

[check.py](check.py) reads the Locations from `.data.rel.ro`. A Location fits a release when its column starts a token of
code and the rest of that line holds an expression that can panic. [excerpts.tsv](excerpts.tsv) holds the cited lines.
[make_excerpts.py](make_excerpts.py) copied them from the published crates after checking each archive against the
checksum in a committed lockfile ([crates.sha256](crates.sha256)).

```sh
python3 research/work-items/RE-011-node115-revm-version-locations/check.py
python3 -m unittest tests.test_revm_version_locations_115
```

Output is in [offline.log](offline.log). Controls: the same lines shifted by one fit fewer than 40 of 120, and a
comment and a column inside a word are rejected.

## Limits

- Releases between 41.0.0 and 43.0.3 were not tried, because no lockfile pins them.
- Fitting is a line-and-column test. It does not show that the vendored files are unmodified.
- Registered windows built from 40.0.3-era crates keep their version in the label. An equal body does not prove a version.

The excerpts are from revm (MIT) and alloy-eip7702 (MIT or Apache-2.0).

## Next

Build the open opcode handlers and the execution loops from 41.0.0 only.
