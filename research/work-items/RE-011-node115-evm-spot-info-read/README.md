# RE-011: node #115 spot pair info read precompile `0x080b` (`0x38e23a0`)

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** what does the read callback `0x38e23a0..0x38e2e0a` compute?

**Result:** it returns the display name and both tokens of one spot pair.
`execute_spot_info_precompile` in `src/evm/src/address_reads.rs` implements it from
the disassembly. **It does not compile to the target's bytes**: the closest scratch
build, which is not committed, has 1,939 bytes against 2,666. This packet registers
no byte window and credits no identity bytes.

## Observations

- The argument is `(uint32)`, decoded by `0x3896ec0`.
- The index must be below 10,000 and below the pair count at spot `+0x20`.
  Otherwise the result is node error tag `0x66` with the index.
- A pair row has 0x20 bytes. Its first two words are the tokens in the output.
- `0x3c087b0` looks up the first token as an outcome and returns an id and a side.
  Side 0 or 1 gives the name `#n`, where `n` is `10 * id + side`. Every step
  saturates, and 100,000,000 is added and then taken off again.
- Any other result, including a failed lookup, gives `PURR/USDC` for index 0 and
  `@index` for the rest.
- The output is the ABI encoding of `(string, uint64[2])`: a `0x20` tuple offset, a
  `0x60` name offset, both tokens, the name length and the padded name.

## Inferences and limits

- All names are descriptive.
- The outcome lookup and the text of the node error are parameters of the Rust
  function, not reconstructions.
- `verify.py` checks instruction bytes, call targets, the dispatch row and texts. It
  does not check the control flow between them; that was read by hand.
- Nothing was executed. The `evm` identity gate stays false.

The same source file implements `0x0811`. Its evidence is
[RE-004-bole-user-reply-115](../RE-004-bole-user-reply-115/README.md);
`src/evm/tests/lending_position.rs` checks the Rust against 330 of that packet's 361 vectors. The other 31 force an
output length that the function cannot produce.

## Reproduce

```sh
(cd research/work-items/RE-011-node115-evm-spot-info-read && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-evm-spot-info-read/verify.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/evm/Cargo.toml
```
