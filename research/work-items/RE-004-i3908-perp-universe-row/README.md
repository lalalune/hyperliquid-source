# RE-004 #3908: row of the perp universe reply

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x2f18430..0x2f186aa` be rebuilt from independent Rust?
[RE-012-info-market-universe-115](../RE-012-info-market-universe-115/README.md) reached the length, with 41 bytes
different in the order of ten instructions, and left the types of the setting open. No gate changes.

## Result

634 B with no difference outside relocation fields (618 B raw-equal). All 4 relocation fields refer to the expected
destination.

## Observed

- `0x2f18430(out, asset, token, dex)` moves a 32-byte token record into a 64-byte row. It asks `0x3c43150` for the
  margin table and takes the byte at +0x18 of the first tier, or 3 if the table has no tier.
- It looks the asset up in the B-tree set at `dex + 0x4c8`, and calls `0x449d7f0` with `dex + 0x378` and the asset.
- That result is 32 bytes. Byte +8 is 3 if there is no setting: then the word at +0x2c of the row is 0, the byte at
  +0x3b is 1 and the option at +0 is absent. The eight bytes behind the word at +0x2c are copied in both cases.
- The row is written in the order name, +0x3d, +0x3c, +0x28, +0x38, +0x39, +0x3a, +0x3b, +0x2c, +0.
- The only direct caller is `0x2eddfa0`, which passes 10,000 times the dex index plus the position as the asset.

## What closed the gap

- The setting is an `Option` of a struct with a scalar and a three-value tag in a nested struct, then an `Option` of 12
  bytes whose first word is never zero. The absent case of the outer option is then stored in the tag, as in the node,
  and the eight bytes after the word are the rest of the inner option. That answers the question the older packet left.
- The three uses of the setting are separate `map` or `and_then` calls; the inner option is taken before the row literal.
- The flag at +0x38 is written as a match on two of the three modes, not as "not the first mode". Either way gives the
  same values, but only this form gives the order of the load of the scalar.

## Inferred or unknown

All names are inferences, and so is the reading of the 12 bytes as a date and time without zone: only the layout and the
zero test are observed. The two callees are stand-ins and are not compared here. Exception tables are not compared.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-perp-universe-row/replay.sh   # two clean builds and a unit test
python3 research/work-items/RE-004-i3908-perp-universe-row/census.py --verify
python3 -m unittest tests.test_assets_i3908_perp_universe_row_115
```

[offline.log](offline.log) is the replay output. The build uses only the standard library. The test flips one bit outside
and inside the relocation fields as negative controls. The captured node was only read, never executed. MIT.
