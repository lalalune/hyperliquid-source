# RE-004 #3913 · FeeRateMapSerde MessagePack newtype writers

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node was not run.

## Result

Two complete `.eh_frame` functions are equal to compiled bodies outside their relocation fields:

| Start | Bytes | Function |
| --- | ---: | --- |
| `0x226b810` | 384 | `<&mut rmp_serde::encode::Serializer<W,C> as Serializer>::serialize_newtype_struct::<[f64; 4]>`, `write_f64` out of line |
| `0x2276490` | 772 | the same generic for the owned writer, byte writes inlined with `do_reserve_and_handle` |

Both are rmp-serde 1.3.0 generic code instantiated for the fees type `FeeRateMapSerde([f64; 4])`. They are
registered under `fees` with `dependency: vendored-crates` (rmp-serde 1.3.0), not as first-party fee logic.

## Observations

- `0x226b810` compares the passed name with `_ExtStruct` (length 10) and otherwise writes an array of
  length 4 and four `f64` values (`write_array_len` 0x25e7940, `write_f64` 0x25e85a0, `SerializeTuple::end` 0x22997f0).
- Callers of `0x226b810`: `0x276505f`, `0x27657ee`, `0x28b663b`, `0x28b66c2`, `0x28b8665`. Callers of
  `0x2276490`: `0x2764d30`, `0x28b5f35`, `0x28b5fc9`, `0x28b8137`. These lie in the VipFees, FeeSchedule, DayRates and
  DayParent MessagePack writers (registered windows `0x2764f60`, `0x2765730`, `0x28b64a0`, `0x28b84f0`,
  `0x2764c10`, `0x28b5d90`, `0x28b7fa0`), so the newtype argument is the fee-rate map.

## Source

The base is the trading-state harness of `RE-002-node115-trading-state-encoders` (unchanged in the repository).
`verify.py` copies it into a temporary tree and changes one line of `l/src/exch.rs`:

    impl serde::Serialize for FeeRateMap { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error>
        { FeeRateMapSerde([self.a, self.b, self.c, self.d]).serialize(s) } }

in place of `derive(Ser)` on `FeeRateMap`. So `FeeRateMap` serializes as the newtype `FeeRateMapSerde`, which
matches the 4-element array these functions write. Build: binary target `trading_state_encoders_one`, 16 codegen
units, ThinLTO, rustc 1.95.0, `-C save-temps`, `--offline --locked`.

## Checks

- Two builds in separate temporary trees give the same bodies (`verify.py --build`).
- Every call is bound to the pinned FDE start named above, and the data field to the 21 bytes
  `expected i8 and bytes`. Every one-bit change of each target body is rejected.
- Negative control: the unpatched harness has no newtype writer with these bodies (sizes in records.json and offline.log).
- `tools/byte_window_overlaps.py`: no overlap (offline.log).

The compiled bodies of the callers (VipFees, DayRates, DayParent writers in this crate) still do not match this
build. Main covers them only as copies with differing callees. 0x41a6090 (708 B), the same generic in the 0x3c1/0x41 crate, is not
reproduced here.

## Reproduce

    python3 research/work-items/RE-004-node115-fee-rate-map-newtype-rmp/verify.py          (replay, no build)
    python3 research/work-items/RE-004-node115-fee-rate-map-newtype-rmp/verify.py --build  (three cargo builds, about 10 min)
    python3 tests/test_fee_rate_map_newtype_rmp_115.py
