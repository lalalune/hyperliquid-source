# RE-007 · Leverage comparison of two margin tables

Issue #3916, component `risk`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
original ELF virtual addresses. The captured node was only read, never executed.

## Result

Two previously unregistered `.text` FDEs, 962 bytes, match independently written Rust
outside the recorded relocation fields.

| FDE | Search | Raw equal | Equal outside relocations |
| --- | --- | ---: | ---: |
| 0x37c1b60..0x37c1d41 | first table higher, at its own tiers | 453/481 | 449/449 |
| 0x37c0890..0x37c0a71 | first table lower, at its own tiers | 453/481 | 449/449 |

## Observations

- `margin_table.rs:145:105` is the panic location of both bodies and of the maintenance
  lookup 0x38b54b0. Both call the bounded map range 0x3cd80d0 with the bounds
  (unbounded, included(notional)) and take its last row.
- They loop over 40-byte ring rows or a B-tree, read the leverage byte at row offset 24,
  and stop at the first pair that satisfies the branch at body offset 0x34 (`ja` or `jb`).
  That branch is the only difference between the two compiled bodies.
- 0x38b5600 (873 bytes) is the only direct caller of both. It also calls 0x37c0bf0 and
  0x37c0de0, which walk the second table's tiers. It returns 0 when no pair is higher,
  1 when some pair is higher and none lower, and 2 when both occur.

So 0x38b5600 compares the leverage two tables allow at every tier boundary of either.

## Inference

The names `compare_leverage` and `LeverageChange`, and the meaning given to 0, 1 and 2
in terms of the caller's needs, are mine. A tier lookup with no covering row panics, as
in the target. Offsets 0 to 15 of a tier are not read here and stay unnamed.

## What does not match

None of these is registered.

| FDE | Size | Rebuilt | Remaining difference |
| --- | ---: | ---: | --- |
| 0x37c0bf0, 0x37c0de0 | 481 | 481 | two registers are swapped (`rbp` and `r13`) |
| 0x38b5600 | 873 | 876 | the rebuild passes one unused argument; registers differ |
| 0x3cd80d0 | 450 | 438 | tag stores are merged and one bound test is ordered differently |

The unused argument suggests that the target compiled the caller and the loops in one
codegen unit with external linkage. The harness does not reproduce that split.

The four-byte fields for the map iterator, the range call, three locations and three
panic slots stay masked. `comparison.json` lists where each one points in the target;
those values were read from the target and are not predictions.

## Build

`src/node115-alt-trading-first-party` with the harness here, rustc 1.95.0,
`opt-level=3`, overflow checks, ThinLTO, `codegen-units=6`. Two build settings matter:

- The unit count must be explicit. Otherwise rustc merges the small units and LLVM
  inlines the loops into their caller.
- `range` is `#[inline]`, so it shares a unit with the loops. With `#[inline(never)]` it
  is exported and reached through the GOT, which the target does not do.

```sh
P=research/work-items/RE-007-alt-margin-table-compare
python3 $P/rebuild.py                      # replay bodies.bin
python3 $P/rebuild.py --build work/margin  # compile again and require the same result
python3 tests/test_alt_margin_table_compare_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-first-party/Cargo.toml
```

The test file rejects flipped instruction bytes, truncated bodies, missing relocations
and the two bodies exchanged. [offline.log](offline.log) has the output.

## Evidence

Change types: non-ui

Proof of change: both FDEs had no registered window before. No acceptance gate changes.
