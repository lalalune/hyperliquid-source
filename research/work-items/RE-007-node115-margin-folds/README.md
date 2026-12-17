# RE-007 Margin summed over positions

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does Rust source reproduce the functions that sum a user's margin over
positions and list what is lacking? Addresses are ELF virtual addresses in hex.

| Function | Bytes | Equal outside relocations | Operands |
| --- | --- | --- | --- |
| 3beb390 `deficits` | 880 | 828 of 828 | 13 |
| 3beb700 `available` | 626 | 570 of 570 | 14 |
| 3beb980 `totals` | 994 | 946 of 946 | 12 |

Each operand is checked against its target destination in
[records.json](records.json), messages by value.

[An earlier packet](../RE-007-node115-risk-available-margin/README.md) gives
the behavior. Its source matched 568 of 570 bytes of 3beb700 and had other
sizes for the two others. This packet replaces those three comparisons. Its
fourth function, 3bebd70, stays an extent mismatch there.

## The tree step stays out of line

The earlier packet could not keep 37c5ba0, the step of the standard B-tree
iterator, out of line while the tree search is inlined. Codegen units decide it:

* In a unit of its own, the step is small enough for ThinLTO to import, and
  the loops inline it.
* In one unit with its helpers, they are inlined into it first. It then has
  the target's 548 bytes and is too large to import.

The [positions crate](harness/rows/src/lib.rs) has four codegen units for this.
The verifier requires its step to equal 37c5ba0 outside relocations. That
address is registered elsewhere and not claimed here. How the node's own units
are divided is unknown.

## Source

* [totals.rs](harness/margin/src/totals.rs): the loop carries the sums by
  value through a filtered step. Updating them from a closure does not store
  them before the bounds panic as the target does. One closure with the filter
  inside loads the asset before the test.
* The filter copies the leverage. Through a reference, the tag test is one
  byte wide instead of four.
* [available.rs](harness/margin/src/available.rs): the position is looked up
  through a function that takes the asset by value. The key then has the
  target's stack slot, the two bytes that the earlier packet missed.
* [deficits.rs](harness/margin/src/deficits.rs): a helper notes each negative
  value. Written out twice, the code is six bytes shorter and keeps other
  values in registers.
* The functions are public in a library crate, as calls through slots need.

## Limits

* Names are inferred, and so is the shape of the summary result beyond the
  offsets used here.
* The functions it calls are stand-ins, except the tree step and the deque
  search 455cb20. Neither those nor the position summary 448b800, saturation
  event 4524e40 and vector growth 43bc3d0 are claimed here.
* The source `Location`s have their own paths and lines. Only their places in
  the operand table are compared.

## Reproduce

Needs rustc 1.95.0. Dependencies are vendored in this repository. No target
code is executed.

```sh
python3 research/work-items/RE-007-node115-margin-folds/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/folds \
  --manifest-path research/work-items/RE-007-node115-margin-folds/harness/Cargo.toml
```

[offline.log](offline.log) is the verifier output.
