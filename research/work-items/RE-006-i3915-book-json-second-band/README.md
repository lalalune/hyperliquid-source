# RE-006 (#3915): JSON `Book` readers 0x4095ef0 and 0x41177d0

- Component: orderbook. Issue: #3915.
- Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: which build setting makes the known `Book` record type produce the second pair of JSON readers?
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

## Result

| Node function | Bytes | Equal without masking | Relocated fields | Exception table |
|---|---:|---:|---:|---:|
| 0x4095ef0..0x409939e | 13,486 | 12,549 | 245 | 500 |
| 0x41177d0..0x411ac7e | 13,486 | 12,546 | 245 | 500 |

One body that rustc 1.95.0 emits for `<&mut serde_json::Deserializer<StrRead>>::deserialize_struct` with the derived
visitor of `Book<M>` inlined equals both functions outside the relocated fields. The unwind program and the exception
table are byte-equal too, and every field is resolved (`records.json`).

The functions read the same record as 0x1f18c40 and 0x1f71600 (RE-006-node115-book-json-readers): eight fields, `halfs`,
`oid_to_key`, `cloid_tracker`, `bod`, `asset`, `user_states`, `last_trade_px`, `total_sz`; seven are required and
`cloid_tracker` has a default. They are 144 bytes longer because the node has a second set of `serde_json` helpers at
0x3ef...-0x3f4..., built with other inlining: the drop of an error code is inlined down to its `io::Error`
(0x3f38b20, called at +0x12a7 and +0x1ce8), and at one of the two sites (+0x1d41) the thread-local key cache of
`RandomState::new` is inlined, while +0x1324 still calls 0x3f13310.

## What decided the match

The record types are those of RE-008-fam-a-order-decoders (`state/` is that harness without its exchange root).
With feature `second` (two more users of the `io::Error` drop) 8, 12, 14, 18, 20, 24, 28 and 32 codegen units gave 13,438 bytes: the thread-local cache was not
inlined at +0x1d41 and one cleanup block was placed elsewhere. The remaining difference was which modules share a
codegen unit with `RandomState::new`. rustc merges the smallest units until the requested count is left, so the result
depends on the sizes of the other units. `state/l/build.rs` writes two modules of 20 long arithmetic functions
(feature `ballast`); at 4 units they take two units and the rest is merged into two, which gives 13,486 bytes.
The ballast stands for the node's own much larger crate. It is a build device: it says nothing about the node's code,
and no ballast function is compared or credited.

## What is and is not checked

`verify.py` is the verifier of RE-006-node115-book-json-readers, unchanged. It requires equal length, equality outside the
relocated fields, equal unwind program and exception table, equal constants, jump-table entries, string slices and panic
locations, and one address per referenced symbol. Its controls corrupt nine properties of both records (opcode, field, binding,
exception table, unwind program, constant, jump table, object, length); all 18 are rejected.

Observation: bytes, unwind data, constants, call destinations. Inference: type names. `Book` and the field names are strings
in the node; the other names are descriptive. Which copy belongs to the perpetual market and which to the spot market is
not known. Both cases use the same compiled body.

Callees whose harness body differs from the one the node calls (`referents` in `records.json`); they are bound only by their
place in the caller and are not credited here:

| Harness function | Node | Built / node bytes |
|---|---|---:|
| `Deserializer::peek_error` | 0x3ef1a90 | 207 / 102 |
| `StrRead::parse_str` | 0x5c56b60 | 1,009 / 619 |
| `SeqAccess::next_element` | 0x3eecd90, 0x3eeedf0 | 72 / 69 |
| price reader | 0x3f0fac0, 0x3f0f350 | 1,558 / 1,638 |
| size reader | 0x4216900, 0x4217050 | 1,626 / 1,729 |
| `L1Map::deserialize` | 0x3c8f250, 0x3c95cf0 | 2,846 / 1,795 |
| `VecDeque::drop` | 0x4591100, 0x458e360 | 278 / 262 |
| `BTreeMap::drop` | 0x3930660, 0x392feb0 | 311 / 203 |

Three patterns in `cases.json` list two node addresses. Each stands for two instances of a generic function whose names
differ only in the hash; the verifier requires the two instances to have different addresses.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (all crates are vendored in this repository):

```sh
p=research/work-items/RE-006-i3915-book-json-second-band
python3 -B $p/verify.py --controls             # replay of the stored bodies: offline.log
python3 -B $p/verify.py --rebuild --controls   # builds the harness first
python3 tools/run_tests.py --only tests/test_book_json_second_band_115.py
```
