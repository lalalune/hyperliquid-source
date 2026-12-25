# RE-004 #3913: the volume and fee writer of a spot fill, `0x3c10000`, compiled from source

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Component: fees. No owner, denominator or gate changes.

## Question

`RE-004-i3913-spot-fill-writer` describes what `0x3c10000` does. No window compared a compiled body with it. Which Rust source gives this code?

## Result

`Spot::book` in [harness/l1/src/spot.rs](harness/l1/src/spot.rs), built by `cargo` with rustc 1.95.0 (ThinLTO, 16 codegen units, overflow checks):

| | |
| --- | ---: |
| bytes, compiled and in #115 | 4,750, 4,750 |
| bytes that differ outside the 66 relocation fields | 0 |
| compiled constants that #115 has at that place | 17 of 17 |
| unwind program, exception table | equal, equal |
| called functions, and their places in #115 | 29, 27 |

The two pairs of functions with one place are instances of `IndexMap::hash` for different values. The harness compiles each pair to equal
bytes; that #115 keeps one copy of them is an inference from this.

The first-party Locations are `l1/src/qtys/impl_ntl.rs:682:1` (sums), `l1/src/qtys/mod.rs:847:1` (`u64` to `i64`) and
`l1/src/spot_meta.rs:590:25` (index of a pair, one place for all its uses).

## What the source says

1. The raw volume is price times size, converted when the quote token is not one of record, else size times the value of a valued base token, else 0.
2. The volume is the raw one, a fifth of it, or the raw one times the outcome rate, by the class of the pair. Both are divided by 1,000,000.
3. With a fee record: the extra credit goes to the party, and for an outcome token to both parties, but only when the fee after the
   referral exceeds the builder's amount. The record is then distributed with its amounts unchanged.
4. The volumes are added to the party, or for an outcome token with such a fee to both. A fill without counted volume adds only its raw volume.
5. The exchange's day gets the fill once: for the second side, or for an outcome token with such a fee.

Details of the form that the code depends on, each found by compiling the alternatives:

- The amounts of the cloned fee go through a function that returns them unchanged. A plain clone gives other code.
- What is left after the referral is an assignment to a variable that starts as the gross fee, with 0 on underflow.
- The rows of point 4 are a borrowed slice of (user, aggressive) pairs, and the update of one user is a function that returns early.
- The pairs are borrowed as a slice before the test for a fee.

## Observed, inferred, arranged

- **Observed**: bytes, extent, unwind data, constants, and the file, line and column of each Location.
- **Inferred**: all names, the types where the code does not show them, and the split into functions. Equal code does not make them the node's.
- **Arranged**: the files are padded so that an operation stands at the line and column that #115 names. `weight` in `ledger.rs` and the `remove`
  functions are build conditions: they keep a codegen unit apart and callees out of line. They reconstruct nothing.
- **Not compared**: the callees. `convert`, `class`, `unit_value` and `overflow` are placeholders that only provide a call.
  Callees are bound by address in `RE-004-i3913-fees-spot-volume-relocations-final`. The harness was not linked or run, and the interpreted
  cases of `RE-004-i3913-spot-fill-writer` were not run against this source.

## Reproduce

```sh
P=research/work-items/RE-004-i3913-fees-spot-volume
$P/build.sh /path/to/objects        # one to two minutes
python3 -B $P/compiled.py --objects /path/to/objects
python3 -B $P/compiled.py --check
python3 -m unittest tests.test_fees_spot_volume_115
```

[offline.log](offline.log) is the output of `--check`. Compiled names carry a hash of the checkout's path, so `records.json` changes in the names alone.
