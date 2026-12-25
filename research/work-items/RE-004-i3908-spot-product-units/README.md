# RE-004 #3908: price units from the product of two floats (0x369f730)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x369f730..0x369f950` be rebuilt from independent Rust? No gate changes.

## Result

One first-party FDE, 544 B, no difference outside relocation fields (498 B raw-equal). All 12 relocation
fields refer to the expected destination. No other FDE of the node has this body.

## Registration

Not registered. `research/byte-windows/re-010-node115-exchange-decimal-votes.json` registered this function first, so its
window counts the bytes. This packet stays as a second, independent rebuild and adds nothing to the coverage.

## Observed

- Arguments: token index, metadata pointer, two floats. The result is one word in `rax`.
- The floats are multiplied, then converted to a 96-bit decimal through `0x5c43c60`. If that fails, the error with
  tag 176 is dropped and the result is 0. This happens before any metadata is read.
- The token's pair list (`+0x50` of the 0x158-byte token row) is scanned for the first pair whose second word is 0.
  Without one the result is 0. An unknown token panics at `l1/src/spot_meta.rs:119:33`, an unknown pair at `590:25`.
- The digits are byte `+0x49` of token 0 minus byte `+0x48` of the pair's first token; underflow panics at `1055:9`.
- The shared scaler `0x421e9d0` (GOT slot `0x64e6468`) is called with mode 2. A refused scale is dropped and gives 0.
  Unlike `0x3c476a0`, a scaled value of 0 is not treated separately.
- The only direct calls come from `0x369a480` (3,805 B, not rebuilt): `0x369aa3b`, `0x369aaab`, `0x369ac84`.

## Source shape

The decimal goes by value into an inlined method. The node keeps a second copy of it on the stack (`+0x30`); without
that call the same logic gives 542 B. Error, scaler and lookup models come from
[RE-004-spot-price-115](../RE-004-spot-price-115/). `spot_meta.rs` is padded so that the panic locations match.

## Inferred or unknown

Names are inferences, including "size" and "wei" digits. The scaler, the decimal conversion and the error drops
are call boundaries; the scaler here implements only mode 2 and is a stand-in. What the two floats mean is not
established.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-spot-product-units/replay.sh   # two clean offline builds and unit tests
python3 research/work-items/RE-004-i3908-spot-product-units/census.py --verify
python3 -m unittest tests.test_assets_i3908_spot_product_units_115
```

[offline.log](offline.log) is the replay output. The lockfile has no registry entries and the builds use an empty
`CARGO_HOME`. The test flips one bit outside and inside the relocation fields as negative controls. The captured
node was only read, never executed. MIT.
