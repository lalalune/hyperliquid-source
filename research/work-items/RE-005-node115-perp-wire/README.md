# RE-005 · Perpetual deployment and Star signing

Target Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. This checks action
68 in both signing contexts. No node, private keys or network were used.

## Observations

The [0x2bce570 action dispatcher](../RE-010-action-serialize-tag-dispatch-115/arms.tsv)
calls 0x28c5160. The byte at payload offset 0 indexes 18 signed offsets
at 0x5fbecc. The outer writer always uses a two-key map. The operation
value can be a struct, a string or a sequence of pairs. In particular
setDeployerFees keeps the outer list and the pair as arrays. Its second
element changes between a scale and growthMode map and an array.
[selectors.tsv](selectors.tsv) lists exact in-FDE targets observed at
both jump tables. All offsets below are decimal from the payload start.

* registerAsset and registerAsset2 place an optional schema at 8, asset
  request at 64, dex at 120 and optional maxGas at 144. The request
  contains strings at 64 and 88, u32 margin table ID at 112, bool or
  margin mode at 116 and u8 size decimals at 117. Mode tags 0, 1 and 2
  are normal, noCross and strictIsolated. The schema has a nullable
  oracle updater and omits isStar when false. migrateDexQuoteToken
  uses a required schema at 56.
* setOracle uses split storage at 8 and 40 for oracle and external
  prices. The list of mark-price lists at 96 uses 32-byte ring
  descriptors. The probe fills nonempty rings starting at the last
  slot. Funding updates use pairs of strings at stride 48. The margin
  table ID and mode lists use stride 32 and the cap list stride 40.
  An absent cap produces nil. The fee list has stride 56. A margin
  tier is a u64 and u8 at stride 16.
* The sub-deployer list at 32 has 22-byte records, with allowed, tag
  and 20 address bytes. The first eight tags include a hip3Star map.
  Tags 8 through 22 yield plain strings. A trial tag 23 failed UTF-8
  inspection and provides no extra valid permission. setPerpAnnotation
  places its nullable display name at 8, three strings at 32, 56 and
  80 and a keyword vector at 104.
* At 0x28c5bde the Star operation passes through 0x25c7740 to
  0x28c5ee0. Word 2^63 + 7 at offset 8 selects the setOracle path
  at 0x28c5f85. Otherwise the writer emits proxy with the address at
  96 and a second tagged value. At 0x28c1180 a nonnegative first
  word selects order. The other six proxy operations use bit 63
  plus their index at 0x5fbdd8. The dex string is at 120.
* The [order records](../RE-005-node115-order-signing/orders.py)
  reproduce the nested orders at 8 and cancels at 16. They include
  both absent and populated builders, trigger orders and the optional
  cancellation flag. For cancelAll, a tree assumption faulted at zero.
  A contiguous vector at 16 with u32 entries emitted the distinct
  values 111 and 222 in order. The retained examples distinguish nil,
  empty and nonempty assets. sendAsset reads its amount string at 16
  and destination address at 40.

## Checks and limits

[perp.py](perp.py) varies eight cases on each of 17 direct operations
and eight Star operations. [records.tsv](records.tsv) contains 200
synthetic actions with both wire forms. The four writer calls per case
also check the human-readable flag in each mode. The [static signing
model](../RE-005-node115-action-signing/verify.py) verifies the first
Keccak update on both paths at 0x36c2050 and 0x36c3180. The named map
is followed by nonce 0x0123456789abcdef and the absent vault marker.
There is no expiry. The payload path adds a three-element array header
and addresses containing bytes 21–40 and 41–60. All 400 digests were
captured at the simulated 0x1536a90 recovery boundary on chain selector 3.

`src/action-wire/src/user/nested/perp.rs` uses the struct and label
codecs in `outcome.rs`, the existing order fields and the nested action
dispatcher. `tests/deployment_wire.rs` checks both encodings, fields,
digests, all proper prefixes, trailing data, invalid labels and a
truncated array32 with a maximum declared count. The existing envelope
and multisig corpora exercise index 68 as well. The decoder accepts
canonical writer output. Native parser failure behavior, exchange rules
and byte identity remain open.

Run from the root to compare the retained tables. Only use `--write` to
regenerate them. [validation.txt](validation.txt) records the offline checks.

```sh
python3 -B research/work-items/RE-005-node115-perp-wire/perp.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
