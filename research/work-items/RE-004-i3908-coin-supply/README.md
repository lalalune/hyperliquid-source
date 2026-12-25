# RE-004 #3908: circulating supply of a spot token

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x3c47b60..0x3c484ee` be rebuilt from independent Rust? No gate changes.

## Result

2,446 B with no difference outside relocation fields (2,348 B raw-equal). All 26 relocation fields refer to the expected
destination.

## Observed

- `0x3c47b60(out, meta, token, spot, staking)` reads the token's record of 0x158 bytes. A token outside the list panics
  at `l1/src/spot_meta.rs` 119:33.
- The maximum and an amount to take off it come from two maps at `spot + 0x510` and `spot + 0x530`, each zero when
  absent. The total is their difference, not below zero.
- The holders are the set of addresses in the token's record, the zero address, the address ending in `dead`, and, when
  the token is in the index map at `spot + 0x58`, its system address: 0x32, eleven zeros, the token in big-endian order.
- Each holder counts with its spot balance. For the token at `spot + 0` the three amounts returned by `0x3c3ae00` are
  added. Holders with a nonzero amount are listed, and their sum is taken off the total, not below zero.
- Token 1 reports a maximum larger by 40,000,000,000,000. For the token at `spot + 0` the word at `staking + 0x90`, if
  the flag at `+0x88` is set, is also taken off, through the subtraction that reports at `l1/src/qtys/impl_wei.rs` 6:1.
- A sum over 64 bits returns the error with tag 0xc3.

## What closed the gap

- The index map lookup is its own accessor, which takes the token by value. Its temporary then ends before the address is
  built. With both in one function the two zero stores of the address change places.
- The address goes to the staking summary by value; the three amounts are added in a loop with an early return.
- An insert into the same index map type elsewhere in the harness keeps the hash and the probe as two calls.

## Inferred or unknown

All names are inferences, among them "native", "fund" and "future". The error enum is a layout stand-in, and the staking
summary is a stand-in with an opaque result; the unit tests use one that returns words of its state. The code size
depends on that stand-in, because it changes how rustc splits the harness crate. Exception tables are not compared.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-coin-supply/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-coin-supply/census.py --verify
python3 -m unittest tests.test_assets_i3908_coin_supply_115
```

[offline.log](offline.log) is the replay output. Dependencies are the vendored `indexmap` 2.7.1, `hashbrown` 0.15.4 and
`equivalent` 1.0.2 of `src/node115-risk-spot-hold-*`. The test flips one bit outside and inside the relocation fields as
negative controls. The captured node was only read, never executed. MIT.
