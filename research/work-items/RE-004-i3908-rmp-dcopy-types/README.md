# RE-004: struct names for five assets rmp Serialize copies; the 0x5afb3b0 quantity-sum copy loads only qtys locations (#3908)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis
only; the captured node was never executed. No windows are added and no bytes are newly credited. This packet only
corrects the labels of windows that are already registered.

## Result

| Copy | Source | Struct (from the source label) | Field and newtype strings | Call targets that differ |
| --- | --- | --- | --- | --- |
| 0x3c43780 | 0x2925e40 | `l1::spot_meta::SpotInfo` | tokens, SideMap, deploy_time, Time | 6 of 6 calls |
| 0x5a27f30 | 0x2925e40 | `l1::spot_meta::SpotInfo` | same | 6 of 6 calls |
| 0x44a5da0 | 0x2d3b6c0 | `l1::perp_meta::PerpAssetInfo` | szDecimals, name, marginTableId, marginMode | 10 of 10 calls |
| 0x537f8a0 | 0x2d3b6c0 | `l1::perp_meta::PerpAssetInfo` | same | 10 of 10 calls |
| 0x5a268c0 | 0x2923f90 | `l1::perp_meta::PerpMeta` | universe, pdi, marginTableIdToMarginTable, collateralToken, collateralTokenName | 11 of 11 calls |
| 0x5afb3b0 | 0x22f0280 | quantity sum (exact copy) | none; Locations l1/src/qtys/mod.rs:831:1 and 833:1, as in the source | none |
| 0x5b68120 | 0x3d34b50 | `SpotClearinghouse` field `evm_transfer_escrows` (CGU3) | evm_transfer_escrows | 2 of 2 calls |
| 0x5b683d0 | 0x3d37710 | `SpotClearinghouse` field `token_to_pending_evm_contract` (CGU3) | token_to_pending_evm_contract | 2 of 2 calls |

Some differing call targets carry the same symbol hash as the source's, so they are duplicated
instances of one function. `offline.log` lists each pair of targets with its registry label.

## Observations

- In each pair the copy loads the same field-name strings as its source. Each length is the immediate next to its
  `lea`, and the two bodies agree outside displacements. SideMap (7 bytes) and Time (4 bytes) are the name
  arguments of the serde newtype helpers (0x2271760 and 0x226f130 in the source).
- None of the five rmp copies loads a `core::panic::Location`.
- The differing call targets are rmp 0.8 `write_map_len`, `write_array_len`, `write_str` and `write_uint`, the
  rmp-serde serializer method, serde newtype helpers and the risk enum serializer Fam16. For 0x3c43780 and
  0x44a5da0, `write_map_len` and `write_array_len` have the same symbol hash as the source's callees, and `write_str`
  has another hash. For 0x537f8a0, 0x5a268c0 and 0x5a27f30, every rmp helper has another hash.
- 0x5afb3b0 loads only `l1/src/qtys/mod.rs:831:1` and `833:1`. Their contents equal the source's, at other
  addresses. The next Location in that rodata block is `l1/src/bridge2.rs:477:60`, which the copy does not load.

## Inferences

- Each copy serializes the same struct as its source, through another instance of the rmp encode helpers.
  The writer type `W` of each instance is not established.
- The exact-copy label of 0x5afb3b0 is correct. The issue remark that its panic table names `bridge2.rs` comes from
  that neighbouring Location.

## Names that survive the hourly copy rerun (2026-12-23)

The hourly rerun of RE-001-node115-exact-copy-registration rewrites every dcopy label from `label()` in its
`search.py`, which had replaced this packet's first label fix. The seven names are now entries of `NAMED` in that
`search.py`, so `label()` emits them and `search.py --check differing` accepts the shard (1749 records).
0x5b68120 and 0x5b683d0 (the two copies issue #3908 lists with the rule-h review) are the CGU3 instances of the
wave-4 `SpotClearinghouse` field serializers 0x3d34b50 and 0x3d37710: same key string, callees are other instances
of rmp `write_str` and the rmp-serde map writer, and both are called from the `SpotClearinghouse` writer 0x5aefeb0
(E8 calls at 0x5af01e4 and 0x5af0234). They stay `risk`.

## Unknowns

- The concrete `W`, and so the calling crate, of each helper instance.
- 0x2271760, 0x41a5600, 0x52f7640, 0x3d517e0 and 0x52e8270 are unregistered.

## Reproduce

```
python3 research/work-items/RE-004-i3908-rmp-dcopy-types/check.py
```
