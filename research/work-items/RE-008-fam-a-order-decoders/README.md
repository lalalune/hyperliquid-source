# RE-008 · Order, TWAP, precompile and order-wire decoders of node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which record definitions make `#[derive(Deserialize)]` produce the
node's large decoders for 21 named records (210 functions, 1,188,786 bytes)?
Issues: orderbook #3915, action-wire #3912, evm #3918, exchange #3919.

## Result

143 complete functions, 585,039 bytes, 546,570 raw-equal, from 44 compiled bodies.

| Component | Record | Functions | Bytes |
|---|---|---:|---:|
| action-wire | TwapOrderAction | 5 of 5 | 20,557 |
| action-wire | ModifyAction | 4 of 5 | 18,566 |
| evm | ReadPrecompileInput | 2 of 2 | 6,594 |
| evm | ReadPrecompileResult | 2 of 2 | 5,730 |
| orderbook | BookOrder | 16 of 16 | 96,284 |
| orderbook | OrderCore | 12 of 16 | 64,452 |
| orderbook | TrailingStopOrder | 16 of 16 | 57,620 |
| orderbook | WaitingTwap | 16 of 16 | 56,556 |
| orderbook | TriggerOrder | 16 of 16 | 49,398 |
| orderbook | TwapSchedule | 15 of 16 | 49,119 |
| orderbook | OrderWireSerde | 5 of 5 | 42,432 |
| orderbook | Slab | 12 of 16 | 40,178 |
| orderbook | TwapWireSerde | 5 of 5 | 32,117 |
| orderbook | PerpData | 7 of 8 | 23,449 |
| orderbook | ModifyWire | 4 of 5 | 14,883 |
| orderbook | TwapState | 6 of 16 | 7,104 |

## What the target shows

- Order, TWAP and trigger wires are read as text records and then converted by a
  fallible `try_from`: 0x3b83d70 converts the order and calls the text parser
  0x3be4ba0 for price and size. Its error has at least 0x1a2 kinds.
- `reduceOnly`, `randomize`, `cloid`, `details`, `grouping` and the order
  action's `builder` may be missing from sequences; the length errors
  name only the other positions.
- A priority rate in the grouping is refused above 100,000,000 (0x241c160).
- Resting orders: `priority_rate` is an optional `PriorityRate`; `tif` must be
  present in sequences. Both side maps of `PerpData` have defaults.
- The market's asset, size and price types are `Copy`. Without that bound the
  compiler treats their locals as possibly droppable, and the JSON and map
  decoders differ from the target in field order and size.
- The four 0x1aeb readers listed under Slab (0x2f49330, 0x2f74830, 0x47ad9e0,
  0x47bdd50) are the `BookOrders` newtype reader with the Slab map reader
  inlined; they equal `deserialize_newtype_struct::<BookOrders>` of this build.
  `plan.json` accepts that name for them (`also`). The 0x1a78 copies are the
  Slab reader itself, called twice from each 0x361f Book reader.
- A duration is accepted in `0.0..infinity` (0x2787b70 and inline in 0x184a3e0).

## Method and limits

`state/` and `wires/` are two small programs whose types were written from the
target's field names, length errors, store offsets and callees, starting from
the types of RE-008, RE-010 and RE-002-node115-deps-wave-content. Both are built
with rustc 1.95.0, ThinLTO and 16 codegen units. `census.py` keeps a function only if it covers
a complete unwind range, equals the target outside relocated four-byte fields,
names the claimed record in its symbol, and every relocated field leads to the
same kind of object, with equal constants and jump tables. Calls are checked
to reach a function start; their identity is not proven. One compiled body is
used for every copy that equals it. The wire decoders are instances of serde's
private `ContentDeserializer::deserialize_struct` with the record's derived
visitor inlined; they are attributed to the record's owner. Type names not
found in the target, and the error type's payload, are stand-ins. The converters and
the text parser in `wires/` only fix call shapes and are not credited.

The 0x3f..0x41 JSON copies come from `build.sh second`: as in RE-010, two extra
functions that drop `io::Error` change how the `serde_json` error-code drop is inlined.

Not matched: the rest of the 210 functions, counted in `census.json`. OrderCore JSON is two
bytes off (0x1da8, target 0x1da6).
The JSON-RPC `Request` (0x1f1ce50) belongs to a dependency and is not in the plan;
the draft in `state/l/src/family.rs` is 28 bytes short.

## Replay

```sh
p=research/work-items/RE-008-fam-a-order-decoders
s=$("$p/build.sh" state); t=$("$p/build.sh" second); w=$("$p/build.sh" wires)
python3 "$p/census.py" --verify --rebuild "$s" "$t" "$w"
python3 -m unittest tests/test_fam_a_order_decoders_115.py -v
```

Builds are offline and use crates vendored in this repository. On a host without
a Linux linker the last link step fails after the compared objects exist.
Results: [offline.log](offline.log).
