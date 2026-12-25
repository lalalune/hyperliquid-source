# RE-004 #3908: both sides of a lending position as decimals (0x2f0f090)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x2f0f090..0x2f0f3a6` be rebuilt from independent Rust? No gate changes.

## Result

One first-party FDE, 790 B, with no difference outside relocation fields (720 B raw-equal). All 18 relocation fields
refer to the expected destination. The eight constant-pool references and the two references to the table of powers of
ten hold the same bytes in the rebuild and the node.

## Observed

- Arguments: a token index, a pair of (`u64`, `u64`) amounts, a structure with a map at `+0x58`, and the metadata.
- The map is a sorted ring or a tree with rows of 0xb0 bytes. The first pair uses the row's word at `+0x58`, the second
  pair the word at `+0x78`.
- The second amount of a pair is multiplied by that word in 128 bits and divided by 1e14. Without a row, or if the
  quotient does not fit a `u64`, that side is `None`.
- Otherwise both amounts of the pair are converted to `f64` and divided by a power of ten. The exponent is the byte at
  `+0x49` of the token's 0x158-byte row (`l1/src/spot_meta.rs:119:33`).
- The powers come from the 256-entry table `0x7cab68`. Its bits are those of repeated multiplication by ten: 195
  entries differ from the correctly rounded literals.

## Source shape

- The division by 1e14 is a function in another codegen unit that is inlined at link time. Inlined earlier, the
  division moves behind the range check.
- The power is bound to a variable before the amount is converted. This decides the order of the table address.
- The map is passed to the helper as an argument after the amounts. This decides when the key is stored.
- `-import-instr-limit=70` keeps the search in the tree (`0x35bf460`) out of line, as in the node. With the default
  limit of 100 ThinLTO inlines it into this small harness. Limits of 30, 45 and 70 give the same bytes. The flag is
  only a means for the harness, not a claim about how the node was built.

## Inferred or unknown

Names are inferences, including "lending", "basis" and "index". They follow from the shape (a basis and a scaled amount
per side, one index per side) and from the related function in `RE-004-bole-halves-115`. No direct caller was found.
The other fields of the rows are unknown. The two searches, `__udivti3` and jemalloc are boundaries.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-lending-sides-shown/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-lending-sides-shown/census.py --verify
python3 -m unittest tests.test_assets_i3908_lending_sides_shown_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile. The test flips
one bit outside and inside the relocation fields and in each constant as negative controls. The captured node was only
read, never executed. MIT.
