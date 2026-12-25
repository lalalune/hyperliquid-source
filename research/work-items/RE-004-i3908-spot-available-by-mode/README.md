# RE-004 #3908: available spot balance by mode (0x57cbe30, 0x269b140)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDEs `0x57cbe30..0x57cc17a` and `0x269b140..0x269b48a` be rebuilt from independent
Rust? Neither had a registered window. No gate changes.

## Result

Two first-party FDEs, 842 B each, with no difference outside relocation fields (768 B and 750 B raw-equal). One rebuilt
function matches both copies. All 23 relocation fields of each copy refer to the expected destination, and the four
jump table entries lead to the same arms as in the rebuild.

## Observed

- Arguments: a mode from 0 to 3 and a pointer to three pointers: a state, a 20-byte address and a 64-bit token number.
- Modes 0 and 3 return only their tag. Modes 1 and 2 return their tag and an amount, computed by the same steps.
- The address is copied and looked up in the map at state `+0x370` (`0x4716cc0`). If it is missing, a lazily built
  default at `0x64fd958` is used.
- The token is then looked up in the user's small ring (`0x45584b0`) or B-tree with 24-byte values. A missing token
  counts as zero.
- The amount is the first word less the second. If that underflows, `0x4524e40` is called with kind 0 and the
  location `l1/src/qtys/impl_wei.rs:6:1`, and the amount is 0.

## Source shape

- The token is passed by reference and read after the user lookup. The address copy belongs to an accessor that returns
  the user by reference, so its stack slot is reused for the token but not for the initialisation of the default.
- The subtraction is written in the two arms. Inside the shared accessor it makes that function too large to inline.

## Inferred or unknown

Names are inferences, including "total" and "hold". What the four modes mean is unknown, and so is what the callers do
with the amount. The callers are not rebuilt here. The map lookup comes from indexmap 2.7.1; the ring search, the default
value and `0x4524e40` are stand-ins and are not compared.

## Reproduce

From the repository root, with rustc 1.95.0, binutils and Python 3:

```sh
bash research/work-items/RE-004-i3908-spot-available-by-mode/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-spot-available-by-mode/census.py --verify
python3 -m unittest tests.test_assets_i3908_spot_available_by_mode_115
```

[offline.log](offline.log) is the replay output. All dependencies are vendored copies under `src/*/vendor`. The test
flips one bit outside and inside the relocation fields as negative controls. The captured node was only read, never
executed. MIT.
