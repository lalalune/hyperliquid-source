# RE-009 #3923 · Stake-weighted median (0x41f9720)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no captured binary was run.
Task: the open #3923 inventory entry `0x41f9720`. No gate changes.

## Result

| Function | FDE extent | Size | Equal outside relocations | Relocations |
| --- | --- | ---: | ---: | ---: |
| `weighted_median` | `0x41f9720..0x41f9b14` | 1,012 | 932/932 | 20 |

The exception table is equal too.

## What the function does

Input: a slice of (validator, price) rows. Output: an optional price.

1. Copy the rows and read the current stake by validator (`0x4224130`).
2. Drop a row whose price is infinite, NaN or negative, or whose validator has no stake entry.
3. Sort by price, then by stake.
4. Add up the stakes. If the sum overflows or is zero, there is no result.
5. Walk the rows and add the stakes again. Return the first price at which the sum exceeds `total / 2`, rounded down. At
   exactly half the walk goes on, so the higher of two equally weighted prices wins.

An overflow in step 5 is reported with the place `l1/src/qtys/mod.rs:835` and saturates. After step 4 it cannot occur.

## Findings about the source

- The sort of the rows is compiled in another crate than the median.
- The sum in step 4 runs over an iterator of `Option` values, unwrapped inside `checked_add`. The compiler then keeps
  "overflow is unlikely" as a branch weight, which places the two exits of the walk. A plain `try_fold` or loop over the
  stakes gives equal instructions in another block order.

These describe the source that reproduces the bytes. Another source may do so too.

## Limits

- The collector of step 2, `0x3d6c790` (1,033 B), had no byte window on 2026-12-25. The probe calls a collector at the same
  place, but its own body differs from the node's. Step 2 is therefore read from the disassembly, not proven here.
- The place of the overflow report is checked in the node. The probe's place names the probe's own file.
- The order in step 3 is that of the probe's row type. The two sort functions are matched by other packets; only the calls
  are compared here.
- Names are ours. `far_stakes` and `far_overflow` are declared without behaviour.
- The inventory lists the function for abci; the place above lies in the `l1` crate's quantity module.
- The unit count reproduces the node's inlining and says nothing about its real unit layout.

## Reproduce

Needs the node artifact and rustc 1.95.0 (59807616e). [offline.log](offline.log) holds the output.

```sh
python3 -B research/work-items/RE-009-i3923-abci-dec25-weighted-median/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_abci_i3923_dec25_weighted_median_115.py
```

The probe has no registry dependency and builds with an empty `CARGO_HOME`. The declarations in `probe/jem` replace the
jemalloc build.
