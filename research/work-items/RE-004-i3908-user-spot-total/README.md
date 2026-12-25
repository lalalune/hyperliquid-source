# RE-004 #3908: total value of a user's spot balances (0x3bf4cb0)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x3bf4cb0..0x3bf4f9f` be rebuilt from independent Rust? No gate changes.

## Result

One first-party FDE, 751 B, no difference outside relocation fields (692 B raw-equal). All 15 relocation fields
refer to the expected destination.

## Registration

Not registered. `research/byte-windows/re-004-node115-fees-spot-value.json` registered this function first, so its
window counts the bytes. This packet stays as a second, independent rebuild and adds nothing to the coverage.

## Observed

- Arguments: a ledger, a 20-byte user, prices. The user's balances come from the map at ledger `+0x370`
  (`0x4716cc0`). Without an entry a shared value at `0x64fd958`, built on first use, takes its place.
- The balances start with a map of 32-byte rows: token index, then 24 bytes of which only the first word is read.
  The map is a ring or a B-tree.
- Token 0 counts as amount / 100. For another token the price comes from `0x3bf61d0` and the value from
  `0x434f790`, called with amount, token, price, 0 and ledger `+0x10`. A missing price or value counts as 0.
- The value of one balance is capped at 10^16, except for token 1 and for a token named `HYPE`. An unknown token
  panics at `l1/src/spot_meta.rs:119:33`, after both calls.
- On overflow of the sum the sink `0x4524e40` is called with 0 and `l1/src/qtys/mod.rs:833:1`, and the sum saturates.

`RE-004-i3908-b6-user-totals` found the same valuation inlined in six functions that keep running totals.

## Source shape

The map's iterator is an enum inside a wrapper struct, and the total is an iterator `sum()`. Without the wrapper,
or with a `for` loop, the length is right or close but the stack slots and iterator setup differ. The tree step is
a function of its own (`0x37c4880`).

## Inferred or unknown

Names are inferences, including that the result is a dollar value. The second map or words of the balances are not
read here, so the harness only reserves their space. Map lookup, price, value and the overflow sink are boundaries
with stand-in bodies.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-user-spot-total/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-user-spot-total/census.py --verify
python3 -m unittest tests.test_assets_i3908_user_spot_total_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile. The test flips
one bit outside and inside the relocation fields as negative controls. The captured node was only read, never
executed. MIT.
