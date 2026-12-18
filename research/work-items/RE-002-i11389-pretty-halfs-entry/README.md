# RE-002 (11389): serde_json SerializeMap::serialize_entry with a two-element array value

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF VAs.
Part of issue 11389 (vendored crates and serde). Status: partial; no gate changes.

## Result

7 complete #115 FDEs (6,296 B, 5,776 B raw-equal) are equal to rustc 1.95.0 bodies of
`serde_core::ser::SerializeMap::serialize_entry` outside relocation fields. Every relocation is checked by
destination (see `census.json`). The windows carry the `vendored-crates:serde_core` dependency tag.

| Start | Bytes | Raw-equal | Value written |
| --- | ---: | ---: | --- |
| 0x464be20 | 951 | 864 | `[Levels; 2]`, element writer 0x38ce3e0 |
| 0x4654660 | 951 | 864 | `[Levels; 2]`, element writer 0x38ce1d0 |
| 0x507e2a0 | 951 | 876 | `[Levels; 2]`, element writer 0x5915930; caller `OrderBookBase::serialize` 0x5914090 |
| 0x5090450 | 951 | 875 | `[Levels; 2]`, element writer 0x5915720; caller `OrderBookWithAsset::serialize` 0x5914780 |
| 0x464ccd0 | 951 | 864 | `[T; 2]`, element writer 0x3c05360 (T not established, not Levels) |
| 0x5087f20 | 951 | 873 | `[T; 2]`, element writer 0x4d7b3c0 (exact copy of 0x3c05360) |
| 0x2ec1920 | 590 | 560 | compact JSON, map value written by `collect_map` 0x2eaefc0; caller `SubAccount::serialize` 0x2f13750 |

## Observations

- The six 951-byte functions have one shape. Each writes `": "`, `[` and a newline with the pretty indent, calls
  one out-of-line element writer twice (second element at +0x20), then writes `]`. The key goes through the
  out-of-line `Compound::serialize_key` (0x4713ba0 or 0x510d230).
- For four of them the element writer is a registered `Levels::serialize` window of RE-006 (a struct with the single
  field `levels`). Its compiled body equals our `Levels` writer outside relocations (callee rows in `census.json`).
- 0x3c05360 and 0x4d7b3c0 are not our `Levels` writer (different length), so the label of their two callers names
  only the element writer.
- The 590-byte function came out of the same harness: `serialize_entry` with a compact formatter whose value is a
  `SmallMap`. In #115 its value writer 0x2eaefc0 has a different length from ours, so the map type is not ours.

## Inferences

- The field name is passed by the caller. For 0x507e2a0 and 0x5090450 the callers are the order-book structs whose
  first field is `halfs` (RE-001 serialize-wave4 census), so `halfs: [Levels; 2]`. The callers of 0x464be20 and
  0x4654660 are not identified.

## Method

`harness/` is the RE-006 order-book harness (`RE-006-node115-orderbook-serde-types`, same profile:
`codegen-units = 32`, ThinLTO, overflow checks) plus two structs, `OrderBookBase` and `OrderBookWithAsset`, with
`halfs: [Levels<PriorityKey, Level>; 2]`, pinned for the same three writers. `census.py` reuses the comparison
of `RE-002-i3929-pair-store-json-seq`: every uncompared FDE of the same length is compared with each rebuilt
`serialize_entry` body outside relocation fields, then each relocation is resolved and checked. Non-ELF (bitcode)
objects are skipped.

## Not established

- The element type `T` of 0x464ccd0 and 0x5087f20, and the map type of 0x2ec1920.
- The key and level stand-ins of `Levels` are opaque (see RE-006).

## Reproduce

```sh
python3 research/work-items/RE-002-i11389-pretty-halfs-entry/census.py --verify
CARGO_TARGET_DIR=$TMPDIR/halfs python3 research/work-items/RE-002-i11389-pretty-halfs-entry/census.py --verify --rebuild
python3 tools/run_tests.py --only test_i11389_pretty_halfs_entry_115.py
```
