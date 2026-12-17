# RE-004 node #115 fee field serializer owners (#3913)

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.

Question: which component owns eleven registered serializer windows whose labels
disagree with the struct they serialize?

## Observations (re-derived by `check.py`)

- The decoder at `0x1c0f1a0` loads `struct FeeTracker with 10 elements` and all
  ten field keys. None of them is `daily_exchange_scaled_and_raw_vlms`.
- The decoder at `0x1beb080` loads `struct Clearinghouse with 19 elements` and
  the key `daily_exchange_scaled_and_raw_vlms`.
- `0x28b7cf0` (679 bytes) loads eight of the ten FeeTracker keys. The other two
  are loaded by its callees `0x293d7c0` and `0x293f620`.
- The other ten windows each load one key and have one direct caller. No relative
  relocation takes their address.

| Window | Bytes | Key | Only caller | Was | Owner |
| --- | ---: | --- | --- | --- | --- |
| `0x28b7cf0` | 679 | eight FeeTracker keys | `0x2a8b860` | abci | fees |
| `0x293d7c0` | 145 | `total_fees_collected` | `0x28b7cf0` | abci | fees |
| `0x293f620` | 286 | `collected_builder_fees` | `0x28b7cf0` | abci | fees |
| `0x3d33bc0` | 145 | `total_fees_collected` | `0x3c13960` | abci | fees |
| `0x3d34830` | 145 | `total_spot_fees_collected` | `0x3c13960` | abci | fees |
| `0x282e080` | 289 | `daily_exchange_scaled_and_raw_vlms` | `0x27502f0` | fees | risk |
| `0x282ec90` | 289 | same | `0x274fba0` | fees | risk |
| `0x44f5e80` | 289 | same | `0x4481b40` | fees | risk |
| `0x44f8850` | 289 | same | `0x4481380` | fees | risk |
| `0x5b68f20` | 289 | same | `0x5aec1f0` | fees | risk |
| `0x5b6ad90` | 289 | same | `0x5aec940` | fees | risk |

## Inference

The owner is the struct whose field is written. `l1/clearinghouse` belongs to the
risk component. The risk parents load 8 to 10 of the 11 Clearinghouse keys tested.

## Registry change

Component and label change for these eleven windows; ids, bytes, sources and
relocations do not. fees gains 1,400 bytes and loses 1,734. `0x36e1b90` (111 bytes,
`Chain::next` from core) also gets its `rust-core` dependency tag, so it no longer
counts as first-party. Nothing is newly matched and no gate changes.

## Limits

The caller scan covers every `E8` byte in `.text`, so it can only overcount direct
calls. It does not prove which crate instantiated the generic serializer code.

## Replay

```sh
python3 -B research/work-items/RE-004-node115-fee-field-owners/check.py
python3 tools/run_tests.py --only test_fee_field_owners_115.py
```
