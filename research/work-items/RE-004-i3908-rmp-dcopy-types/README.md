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

## Unknowns

- The concrete `W`, and so the calling crate, of each helper instance.
- 0x2271760, 0x41a5600, 0x52f7640, 0x3d517e0 and 0x52e8270 are unregistered.

## Reproduce

```
python3 research/work-items/RE-004-i3908-rmp-dcopy-types/check.py
```
