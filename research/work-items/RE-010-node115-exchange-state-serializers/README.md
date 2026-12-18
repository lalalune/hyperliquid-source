# State record serializers: 19 complete functions in node 115

- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Components: `exchange`, `assets`, `orderbook` (from the uncompared list of exchange, #3919)
- Question: which records do the uncompared functions at `0x27570c0..0x27668a0`, `0x2c680a0` and `0x2d2be70` write?

## Result

`harness/` is a cargo workspace (serde 1.0.229, rmp-serde 1.3.0, serde_json 1.0.154, chrono 0.4.38, thin LTO).
Its 11 distinct serializers equal 19 complete #115 FDEs (12,934 bytes) outside 334 relocation fields.
The 50 constants they point to, which include every field name, have the same bytes in #115.
No body is raw-equal, because the harness is not linked at the node addresses.

## Observations

| Record | Written by | Keys, in the order written |
|---|---|---|
| 22 fields | `Locus` key `blp` | dp du o os pmmt pmmu e pmv pma r p n b bog pmdl pml uobc ubgl ubul bwo mbs u |
| 21 fields | `SpotMeta` key `outr` | nou nqu fs l ndo mut uoa mdo mdod mnd mao mnao mnaq den tem dts utd tto otq ots qts |
| 7 fields | `Locus` key `msc` | apw ape tse mts nts uts scri |
| 3 fields | `TwapTracker` | next_slice_time user twap_id |
| 2 fields | `MultiSigTracker` | authorizedUsers threshold |
| 1 field | not resolved | t, left out when it is 1970-01-01 00:00:00 |

- Offsets of all fields are read from the code and fixed in `harness/l/src/records.rs`.
- `pma` goes through `write_sint`; `nou`, `nqu`, `pmv`, `mbs`, `apw` and `twap_id` match only as one-field
  newtypes. A bare `u64` or `f64` is loaded before the key is written and gives other bytes.
- The writers `0x282e810` (`pmv`) and `0x2830290` (`mbs`) are separate, equal functions in #115. The harness
  folds them into one; `verify.py` accepts that only because both destinations equal the rebuilt callee.

## Inference and limits

- Rust names of records, newtypes and fields are ours. The keys come from the target.
- `Opaque` fields hold the place of types that these functions pass on by address. Their field writers differ,
  as do the address set and the hexadecimal writer: `callee_equal: false` marks them in `records.json`.
- The component follows the nearest caller that names its type. `Locus` and `MultiSigTracker` records are put
  under `exchange`, like their registered neighbours; no source path proves that.
- `0x55e8690` matches when the price newtype sits in the module of its user, `0x2c68460` when it does not.
  This says how the units were merged, not where the type is defined.

## Reproduce

    python3 research/work-items/RE-010-node115-exchange-state-serializers/verify.py
    python3 research/work-items/RE-010-node115-exchange-state-serializers/verify.py --static
