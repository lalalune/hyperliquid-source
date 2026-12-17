# RE-007 Resting and releasing perp orders in the margin index

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does Rust source reproduce the function that decides whether an order may
rest and adds it to the margin index, and the one that removes it? Addresses
are ELF virtual addresses in hex.

| Function | Source | Bytes | Equal outside relocations | Slot | Called from |
| --- | --- | ---: | ---: | --- | --- |
| 44875a0 | `rest` | 865 | 805/805 | 64e5ad8 | 23ee00b, 5903d7b, 590badb |
| 4487db0 | `release` | 490 | 434/434 | 64e5a48 | 23d029c |

The other 116 bytes are 29 operands, each checked against its target
destination in [records.json](records.json).

RE-010 already gives the behavior of [both](../RE-010-node115-exchange-perp-rest-risk/README.md)
[functions](../RE-010-node115-exchange-perp-release/README.md) and tests it
against the target bytes. This packet adds compiled source. [The earlier
4487db0 packet](../RE-007-node115-risk-user-pos-apply/README.md) has a
553-byte body with the tree search inlined; this one replaces its registered
body.

## Source

[rest.rs](harness/src/rest.rs) holds both functions. These details decide the
code:

* A product is refused with `checked_mul(b)?` and then a comparison. Other
  spellings have the same instructions but no branch weight on overflow, and
  other registers are spilled.
* The limit and the mark share a type with a niche. Fields are then stored in
  declaration order and laid out with those two last, as in the target.
* Both account lookups take their own copy of the user. In `rest` it lives
  until the row is added.
* `release` reads the mark inside the row it passes on, by indexing the
  `Vec`. `rest` reads it earlier, through a slice. Each choice fixes where the
  length is loaded.
* The tree search 35be560 stays a call because it is four calls deep. ThinLTO
  lowers its import limit at each level, to 34 at the fourth, and the search
  has size 41. The position, map and tree lookups are the levels between.
  Each type needs its own module and codegen unit.

The mark is read at `l1/src/clearinghouse/oracle/oracle.rs:433:18`. The
account used for an unknown user is a `LazyLock` at 64fda80, 128 bytes, with
its state at +78.

## Limits

* Names and field meanings are inferred. The niche type is written as
  `NonZeroU64`; the target's price type is unknown.
* The functions it calls are stand-ins, except the two position searches.
  None is claimed here: limits 447fe90, account lookup 4716be0, tree search
  35be560, deque search 455cb20, default leverage 420adb0 and index update
  4483bb0.
* The initializer 44e9f40 of the default account is not reproduced. It sets
  fields that the source leaves opaque.
* The source `Location` for the mark has its own path and line. Only its place
  in the operand table is compared.

## Reproduce

Needs rustc 1.95.0. Dependencies are vendored in this repository. No target
code is executed.

```sh
python3 research/work-items/RE-007-node115-rest-order/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/resting \
  --manifest-path research/work-items/RE-007-node115-rest-order/harness/Cargo.toml
```

[offline.log](offline.log) is the verifier output.
