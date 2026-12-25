# RE-011 · p02: serde_json to_raw_value for the evm-rpc error data

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change.
Published-crate code (serde_json 1.0.154 `to_raw_value`) instantiated for `serde_json::Value`, reached from the
evm-rpc write forwarder: registered with component `evm-rpc` and `dependency: vendored-crates`, not first-party credit.

## Result

Observation: the 269-byte FDE 0x173ea10..0x173eb1d equals `serde_json::raw::to_raw_value::<serde_json::value::Value>`
compiled from [harness/src/main.rs](harness/src/main.rs) outside its relocation fields (239 raw-equal bytes).
One new window in [dep-vendored-crates-06.json](../../byte-windows/dep-vendored-crates-06.json); the extent was not
registered before.

Context (observation, [census.py](census.py) `context_check`): the body starts the 128-byte
`Vec::with_capacity` of `serde_json::to_vec` (`mov edi, 0x80` and the allocator slot call), calls the Value
serializer 0x173edc0, and its one direct caller is the call at 0x17023e6 in 0x17023b0. 0x17023b0 is
`jsonrpsee_types::ErrorObject::owned` with `Option<serde_json::Value>` data (inference from its body: the
`ErrorCode::from(i32)` jump table over -32603..-32600 plus -32700 and -32007, the `None` niche 0x8000000000000005 of
`Option<Value>`, the drop of the Value and of the `Result<Box<RawValue>, Error>`). Its one caller is the evm-rpc
write-forwarder poll body 0x17480e0. The check rejects ErrorObject::owned::<&str> 0x17024e0 and 0x1707010.

## Not matched here (unknowns)

- 0x17023b0 (295 B, ErrorObject::owned::<Value>) builds 528 B at 2 units in this harness: the error drop that #115
  keeps out of line (0x1703f30) is inlined.
- 0x173edc0 (1,919 B, the Value serializer) builds 1,581 B (itoa 1.0.19) or 2,217 B (itoa 1.0.11) here. #115 calls
  itoa 1.0.11 u64 `write` 0x1741580 out of line (it has three other callers there) and zmij 1.0.23. Extra u64
  serializer users moved every unit and did not give the size. These two numbers come from scratch builds that are not
  committed; treat them as notes, not evidence.

## Harness

[harness/src/main.rs](harness/src/main.rs): a never-inlined `mk_err` calls `ErrorObject::owned::<Value>` through a
`black_box` function pointer, so `owned` stays an out-of-line instance that calls `to_raw_value`. Release profile,
opt-level 3, overflow checks, thin LTO, 2 codegen units (fitted: 1, 3, 4 and 16 do not give a 269-byte body, see
[offline.log](offline.log)), tikv-jemallocator 0.6.0, rustc 1.95.0, v0 mangling. serde_json 1.0.154 with
`raw_value`, `unbounded_depth` and `preserve_order`, itoa 1.0.11 and jsonrpsee-types 0.26.1 come from the registry
([harness/Cargo.lock](harness/Cargo.lock)).

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-011-node115-p02-raw-value-data
(cd $d && sha256sum -c MANIFEST.sha256)
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=NEW_DIR RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --locked --manifest-path $d/harness/Cargo.toml
python3 $d/census.py --verify --rebuild NEW_DIR/release/deps
python3 $d/fncmp.py NEW_DIR/release/deps to_raw_value 0x173ea10:269
```

`census.py --verify` without `--rebuild` needs no build. Commands and outputs, including the negative controls:
[offline.log](offline.log). Test: [tests/test_p02_raw_value_data_115.py](../../../tests/test_p02_raw_value_data_115.py).
