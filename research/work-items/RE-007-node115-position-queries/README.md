# RE-007 Questions about a user's perp position

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does one Rust lookup reproduce the functions that read a user's position in
an asset? Addresses are ELF virtual addresses in hex.

| Function | Source | Bytes | Equal outside relocations | Slot |
| --- | --- | ---: | ---: | --- |
| 446bcd0 | `size` | 253 | 213/213 | 64e4f90 |
| 44895f0 | `size` | 253 | 213/213 | 64e4e80 |
| 448a370 | `word_30` | 261 | 221/221 | 64e5b48 |
| 44881b0 | `is_exactly` | 335 | 279/279 | 64e5a98 |
| 4488820 | `check_cross` | 452 | 404/404 | 64e5a90 |

The other 224 bytes are relocation fields, each checked against its target
destination in [records.json](records.json). 446bcd0 and 44895f0 are two
copies of one function, compared with the same source body.

[An earlier packet](../RE-007-i3916-clearinghouse-logic-wave1/README.md)
already matched 446bcd0, 44895f0 and 448a370, but their windows are not in
the registry. This packet registers them from the shared source and adds the
linked destinations. 44881b0 and 4488820 had no match; the best earlier shape
for 44881b0 was 416 bytes.

## Observations

* 44881b0 converts a quantity to signed, panicking at
  `l1/src/qtys/mod.rs:848:1` if it does not fit. It returns whether the
  position, or zero, equals the quantity on one side or its negative on the
  other.
* 4488820 returns variant 27 when the word at +378 holds the niche, or when
  the position is isolated. Without a position, the flag at +1c of the asset
  row decides; an unknown asset panics at `l1/src/perp_meta.rs:163:38`.
  Otherwise the last argument decides: 0 returns variant 22, 1 returns 21
  unless the flag before it is set, and 2 returns 27.

[RE-010](../RE-010-node115-exchange-perp-pretrade/README.md) describes the
last two in the order path.

## Source

[state.rs](harness/src/state.rs) holds the four functions. Each is the same
account lookup followed by `Account::position`. That lookup returns a
reference, which makes the ways to miss share a block. The tree search
35be560 stays a call for the reason given in
[RE-007 rest order](../RE-007-node115-rest-order/README.md).

In `check_cross` the two sources of the isolated flag are closures of one
`map_or_else`. As a `match`, the flag is loaded before it is tested.

## Limits

* Names are inferred. The meanings of variants 21, 22 and 27, of the last two
  arguments of 4488820 and of the word at +30 of a position are not shown
  here.
* The account lookup 4716be0 is a stand-in. It, the two searches and the
  default account's initializer 44e9f40 are not claimed.
* The source `Location`s have their own paths and lines. Only their places in
  the operand table are compared.

## Reproduce

Needs rustc 1.95.0. Dependencies are vendored in this repository. No target
code is executed.

```sh
python3 research/work-items/RE-007-node115-position-queries/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/positions \
  --manifest-path research/work-items/RE-007-node115-position-queries/harness/Cargo.toml
```

[offline.log](offline.log) is the verifier output.
