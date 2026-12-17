# RE-007 Adding margin to reach a leverage

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does Rust source reproduce the function that works out how much margin an
isolated position needs and has it moved? Addresses are ELF virtual addresses
in hex.

447e810 is 990 bytes. All 874 bytes outside relocation fields are equal. The
other 116 bytes are 29 operands, each checked against its target destination
in [records.json](records.json), constants by value. It has nine call sites
through slot 64e7b30, in 2c2f930, 556f580 and 556fdf0.

[An earlier packet](../risk-position-family-115/README.md) gives the behavior
and tests it against the target bytes. This packet adds compiled source.

## Source

[state.rs](harness/src/state.rs) holds the function:

* The leverage must be in 0.5 to 1, else error 46. Not-a-number passes. The
  asset's byte at +1c must be 2, else error 14e.
* A position with notional N is worth N plus its balance, and needs |N|
  divided by the leverage. If the difference is positive, 447d1d0 moves it.
* Without a position, or with a cross one, nothing happens.

These details decide the code:

* A cross position needs zero and takes the last test like any other. Only a
  missing position returns early, so its store is separate.
* The difference is taken in a closure. Subtracting directly recomputes the
  value after a saturation, four bytes longer.
* The account is fetched in its own statement, which frees the copied user's
  stack slot for later buffers.

## Limits

* Names are inferred. The error type is a list of 0x1a2 variants named by
  tag; only that count and its size of 112 bytes are established here.
* The functions it calls are stand-ins, except the two position searches.
  None is claimed here: account lookup 4716be0, transfer 447d1d0, saturation
  event 4524e40, tree search 35be560 and deque search 455cb20.
* The source `Location`s have their own paths and lines. Only their places in
  the operand table are compared.

## Reproduce

Needs rustc 1.95.0. Dependencies are vendored in this repository. No target
code is executed.

```sh
python3 research/work-items/RE-007-node115-add-margin/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/topping \
  --manifest-path research/work-items/RE-007-node115-add-margin/harness/Cargo.toml
```

[offline.log](offline.log) is the verifier output.
