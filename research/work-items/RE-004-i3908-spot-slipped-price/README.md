# RE-004 #3908: spot price moved by a fraction and rounded to the tick (0x3695f00)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x3695f00..0x36961da` be rebuilt from independent Rust? No gate changes.

## Result

One first-party FDE, 730 B, no difference outside relocation fields (672 B raw-equal). All 15 relocation
fields refer to the expected destination, and the seven floating-point constants compiled into the rebuild equal
the node's.

## Observed

- Arguments: result pointer, a state with a sorted map at `+0x58`, token index, a flag, spot metadata, a float.
- The map is a deque of 0xb8-byte pairs or a B-tree with 0xb0-byte values. The price is the word at `+0x10` of the
  token's row. A missing row returns tag 9.
- The pair is the first in the token's list whose second word is 0 (panics at `l1/src/spot_meta.rs:119:33` and
  `590:25` for an unknown token or pair). No such pair returns tag 10.
- With the flag set the fraction is negated. `price * (1.0 + fraction)` is rounded with `round` (`0x63efe40`),
  clamped to zero from below, set to 0 when not finite, saturated at 2^64, and raised to at least 1.
- The tick comes from `0x3be2a50` with the pair and that value. The value is divided by the tick. With the flag set
  the quotient goes up by one, saturating, even if the division was exact. The product with the tick saturates and
  is at least 1.
- The result is 16 bytes: pair index and price, or the tag with a zero second word.
- There is no direct call to `0x3695f00` in `.text`; its caller was not found.

## Inferred or unknown

Names are inferences. The node does not test the tick for zero before dividing, so the tick is modelled as
`NonZeroU64`; with a plain `u64` the body has one more check (752 B). The deque search `0x4556410` and the tick
size are call boundaries with stand-in bodies. The meaning of the flag, and which side of a trade it stands for,
is not established.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-spot-slipped-price/replay.sh   # two clean offline builds and unit tests
python3 research/work-items/RE-004-i3908-spot-slipped-price/census.py --verify
python3 -m unittest tests.test_assets_i3908_spot_slipped_price_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and builds with an empty
`CARGO_HOME`. The test flips one bit outside and inside the relocation fields as negative controls. The captured
node was only read, never executed. MIT.
