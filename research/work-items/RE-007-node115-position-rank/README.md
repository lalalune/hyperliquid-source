# RE-007 Ranking a position by leverage times profit

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does Rust source reproduce the function that scores one user's position on
one side of an asset? Addresses are ELF virtual addresses in hex.

446b840 is 1,008 bytes. All 908 bytes outside relocation fields are equal.
The other 100 bytes are 25 operands, each checked against its target
destination in [records.json](records.json), constants by value. It is called
from 3913f74 and 3914ebf.

[An earlier packet](../risk-position-ratio-115/README.md) gives the behavior
and tests it against the target bytes. This packet adds compiled source.

## Source

[rank.rs](harness/src/rank.rs) holds the function. Without a position of the
asked side it returns `None`. Otherwise it returns the user with the product
of two ratios, each at least 1e-8:

* the notional over the account value, which is the notional plus the
  balance for an isolated position and comes from 3beb980 for a cross one;
* the profit over the entry value.

These details decide the code:

* The position is looked up twice, first by reference and then as a copy.
  Reading fields through the reference moves their loads past the calls.
* The isolated value is computed twice. An overflow reports two saturation
  events, and both stay. The source puts the second in a summary field that
  nothing reads, next to a maintenance margin that is also unused.
* The operations on notionals come from one macro expansion, so their events
  share the `Location` `l1/src/qtys/impl_ntl.rs:70:1`.
* The ratio evaluates its numerator only for a positive denominator.

## Limits

* Names are inferred. The product suits an auto-deleveraging order, but the
  callers are not examined here.
* The functions it calls are stand-ins, except the two position searches.
  None is claimed here: tiers 3c43150, maintenance margin 38b54b0, account
  summary 3beb980, saturation event 4524e40, tree search 35be560 and deque
  search 455cb20.
* The source `Location`s have their own paths and lines. Only their places in
  the operand table are compared.

## Reproduce

Needs rustc 1.95.0. Dependencies are vendored in this repository. No target
code is executed.

```sh
python3 research/work-items/RE-007-node115-position-rank/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/ranking \
  --manifest-path research/work-items/RE-007-node115-position-rank/harness/Cargo.toml
```

[offline.log](offline.log) is the verifier output.
