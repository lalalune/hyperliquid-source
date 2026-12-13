# RE-005 · Spot deployment wire and signing

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`.
This packet covers the compact and named bodies of action 27 and their
conversion for standalone and multisig signing.

## Findings

The [action dispatcher](../RE-010-action-serialize-tag-dispatch-115/arms.tsv)
at 0x2bce570 calls 0x28c66b0. At 0x28c66e4 a nonnegative first word
selects 8. Otherwise clearing bit 63 gives the selector. For each of the
16 signed relative offsets at 0x5fbf14, [spot.py](spot.py) checks
membership in the exact FDE, the taken target and the emitted key.
The next entry falls outside this FDE. See [selectors.tsv](selectors.tsv).
Both wire modes keep the two-key outer map. Compact mode changes the
nested structs to arrays. Pairs are arrays in either mode.

Offsets below are decimal and start after the eight-byte Action tag.

* The two token registrations use the name at 8 and unsigned bytes
  at 32 and 33. The second nests those fields under spec and adds maxGas
  from 64. The optional fullName at 40 is omitted for the null sentinel.
* userGenesis uses offsets 8, 32 and 56 for three lists and 80 for token.
  User and amount pairs have stride 48 with the string at 24. Token and
  amount pairs have stride 32 with the string at 8. Blacklist pairs
  have stride 21 with the bool after the address. An absent blacklist
  drops the field. Empty lists remain present.
* genesis omits noHyperliquidity for false. registerSpot uses the pair
  at 8 and 16. registerHyperliquidity reads spot at 72 and nOrders at
  80. The option at 8 carries nSeededLevels at 16. An early test assigned
  nOrders to the wrong offset. Independent values for all three in the
  retained probes distinguish their positions.
* requestEvmContract uses a signed byte at 36 after the address. The
  initial inspection helper failed on 0xff. The raw writer outputs for
  -128, -33, -32 and -1 are d080, d0df, e0 and ff. freezeUser uses the
  same offset as a bool.
* setTokenAnnotation begins with a string. The first attempted layout
  interchanged the keyword list and display name, producing an unmapped
  read at 0x6500090 in the model. The list starts at 48 and the optional
  display name at 72. The writer places displayName before keywords and
  preserves nil. Token is at 96. The remaining selectors use a single
  token, a single label, or a token and a string as shown in the tables.

## Checks and limits

[actions.tsv](actions.tsv) preserves 192 synthetic cases. Each is checked
in both serializer modes with both human-readable flag values, for 768
writer calls. The [static model](../RE-005-node115-action-signing/verify.py)
checks the first Keccak update in both signing paths 0x36c2050 and
0x36c3180. The named map is followed by nonce 0x0123456789abcdef and the
absent vault marker. The payload path prepends the array header and two
hex addresses with bytes 21–40 and 41–60. No expiry is present. The 384
digests are captured before simulated recovery at 0x1536a90 with chain
selector 3. No target process, keys or network were used.

`src/action-wire/src/user/nested.rs` and `user/nested/spot.rs` implement
the observed shapes. `tests/spot_deploy.rs` checks decoded values, omitted
fields, up to 16 entries, integer limits, both exact wires and digests,
all proper prefixes, extra bytes and damaged counts. Signed envelope
and multisig tests cover conversion on the earlier corpora. The decoder
requires canonical writer output. Native parser behavior, execution
rules and byte identity remain open.

Run from the repository root. [validation.txt](validation.txt) contains
the offline results. The probe compares both tables unless explicitly
run with `--write` to regenerate.

```sh
python3 -B research/work-items/RE-005-node115-spot-deploy/spot.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
