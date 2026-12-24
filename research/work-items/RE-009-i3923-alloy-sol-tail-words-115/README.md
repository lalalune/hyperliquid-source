# RE-009 #3923 · alloy-sol-types tuple tail_words count on node #115 (0x37be710)

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static offline analysis only; no captured code ran.

This packet registers one window, `[0x37be710, 0x37be78e)` (126 bytes, the full FDE), as dependency code:
component `foundation`, dependency `vendored-crates` (alloy-sol-types 1.6.1, `z_vendor/alloy-sol-types` in #115).
It is not first-party abci credit. The function was on the abci-p02 part list by address proximity only; its two callers
(0x38e9bb0 and 0x38e9cca) are in the evm encoder FDE 0x38e93e0.

## Source

The compiled body comes from
[RE-002-node115-dep-vendored-crates-alloy-sol-types-proof](../RE-002-node115-dep-vendored-crates-alloy-sol-types-proof/README.md)
(commit b54df99f7c), which built it with rustc 1.95.0 from the vendored alloy-sol-types 1.6.1 and committed it as
`rebuilt.hex`, but registered no window. The source there is:

```rust
type Input<'a> = (PackedSeqToken<'a>, DynSeqToken<W>, W, W, W, W, W, W);
#[inline(never)]
fn count(input: &Input<'_>) -> usize { input.tail_words() }
```

LLVM promotes the reference argument to two scalars: RDI is the dynamic sequence length (a sum of single-word
elements) and RSI is the packed byte length. The result is (words_for(len) + 2) + (n + 2) + 6 with checked additions.

## What check.py checks

* `check.py` (no arguments, fast, used by the test): rebuilt.hex against #115 outside the six disp32 fields listed in
  records.json; each of the three PC32 fields resolves in #115 to a `core::panic::Location` whose path is
  `/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-sol-types/` + src/abi/token.rs 702:1, src/utils.rs 28:5 and
  src/abi/token.rs 90:9; each of the three GOTPCREL fields reaches slot 0x64df520, whose relative relocation is the
  addition-overflow panic 0x1681da0.
* `check.py --object work/sol-count/probe.o` (after the RE-002 build.sh): the fresh object section equals rebuilt.hex, its
  relocations equal records.json, its three Location records name the same alloy-sol-types-1.6.1 files and lines,
  and its three GOT references name `panic_const_add_overflow`.

## Result (offline.log)

126 bytes, 102/102 non-relocation bytes equal, 102 raw-equal, 24 relocation bytes (six disp32 fields). The
relocation fields are compared by destination meaning (Location file and line, GOT slot), not by linked bytes.
This is a relocation-qualified match of the function, not a linked one.

## Unknowns

The Solidity call type behind the tuple and the full caller behaviour are not resolved here (see the RE-002 packet).

## Replay

```sh
bash research/work-items/RE-002-node115-dep-vendored-crates-alloy-sol-types-proof/build.sh
python3 research/work-items/RE-009-i3923-alloy-sol-tail-words-115/check.py --object work/sol-count/probe.o
python3 -m unittest tests.test_alloy_sol_tail_words_115
```
