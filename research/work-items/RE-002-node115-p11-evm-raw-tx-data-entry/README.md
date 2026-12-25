# RE-002 · p11: serde_json `serialize_entry::<str, alloy_primitives::Bytes>` of the compact `EvmRawTxAction` writer (0x25aeb00)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the captured node was never executed.

## Result

**1 window, 595 bytes, equal to node #115 outside the recorded relocation fields** (raw-equal count and every relocation field
are in [records.json](records.json) and [offline.log](offline.log)). It was not registered before.

| #115 FDE | bytes | instance | direct callers |
| --- | ---: | --- | --- |
| `0x25aeb00..0x25aed53` | 595 | `<serde_json::ser::Compound<&mut Vec<u8>, CompactFormatter> as SerializeMap>::serialize_entry::<str, alloy_primitives::Bytes>` | `0x29aaae0` (`Serialize for EvmRawTxAction`, key `data`), `0x2457750` (serde_json `serialize_field` thunk) |

The body writes the separator, the quoted key through `format_escaped_str_contents` 0x25bf330, the colon, then the value as
`const_hex::encode_prefixed` text (`encode_inner::<false, true>` 0x2a315b0) through the same escape function, and frees the
text. Its first test is the `Compound::RawValue` arm (`unreachable!()`, 40-byte message), which exists only when serde_json is
built with the `raw_value` feature. Upstream code: tagged `dependency: vendored-crates`, component `foundation`; not first-party
credit. The callers are registered by other packets and receive no credit here.

## Method

* [harness](harness) is the workspace of RE-002-node115-concrete-crates-wave17-census (which reproduced the 552-byte
  `format_escaped_str_contents` 0x25bf330) with these changes: serde_json features `raw_value` and `unbounded_depth`,
  alloy-primitives 1.7.3 (`std`, `serde`) and const-hex 1.14.0 (the release the shared version table gives for #115) added, and a
  module `evr` with two one-field structs holding `Bytes` (`EvmRawTxAction { data }` and a second one, so the entry writer has two
  callers) written with `serde_json::to_vec`, plus one direct `const_hex::encode_prefixed` user. Rust 1.95.0, ThinLTO,
  `overflow-checks = true`, `CARGO_INCREMENTAL=0`, jemalloc.
* Exploratory builds (not logged, not relied on): a small standalone crate gave 266 to 494 bytes (the escape function inlined or
  488 bytes); the wave17 workspace without `raw_value` gave 560 bytes, lacking exactly the `RawValue` arm.
* [verify.py](verify.py) builds the harness twice from clean with `-Clink-arg=-Wl,--emit-relocs`, requires identical bodies,
  selects the instance by its v0 name, requires every differing byte to lie in a PC32/PLT32/GOTPCREL field, resolves every field
  to its #115 destination, checks the two direct calls from the recorded callers, and runs seven tamper controls.
* The relocation fields keep the displacements of the harness link; no field value was taken from #115.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the relocation fields; two clean builds identical.
* Inferred: the field type is `alloy_primitives::Bytes` (or another type whose `Serialize` is `const_hex::serde::serialize`);
  the struct name and key come from the caller strings `EvmRawTxAction` and `data`.
* Not checked: LSDA contents (unwind is covered by the bulk unwind comparison).

No gate is changed.

## Reproduce

```sh
python3 -B research/work-items/RE-002-node115-p11-evm-raw-tx-data-entry/verify.py   # two clean builds, about 6 minutes
python3 tools/run_tests.py --only tests/test_node115_p11_evm_raw_tx_data_entry.py
```

The harness needs the crates of its Cargo.lock in the local cargo registry (`--offline --locked`). MIT licensed.
