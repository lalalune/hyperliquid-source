# RE-002 (11389): serde_json compact i32 writer into Vec<u8> at 0x4670e90

Target: Linux x86-64 node 115 (artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301). Static analysis only; no captured binary ran.

## Result

One new window, 0x4670e90..0x4671056 (454 B, one complete .text FDE). The rebuilt symbol has the same length and
equal bytes outside its 9 RELA fields (418 B raw-equal). Its one direct callee, RawVecInner::reserve::do_reserve_and_handle
at 0x43bd910, is equal outside relocations to the harness body. The itoa digit table reference resolves to the
z_vendor itoa/src/lib.rs:215 location in the node (census.json locations). Every number is in offline.log.

Registered as dependency vendored-crates (vendored-crates:serde_json) under component foundation, like the
neighbouring i64 writer 0x4671060 (RE-002-node115-json-vec-integers-link). Not first-party credit.

## Observations

- The function takes a Vec<u8> pointer and an i32, formats the absolute value with the itoa 1.0.11 two-digit
  table (overflow-checked index arithmetic), writes the sign, reserves and copies; it returns the serde_json
  Result (io::Error path through the GOT).
- Two direct calls, 0x46f5bf4 and 0x46f6a33, both inside 0x46f5570..0x46f7745 (8,661 B, not registered).
- harness/ is the RE-002-node115-json-vec-integers-link probe (serde_json 1.0.154 with preserve_order, raw_value,
  unbounded_depth; itoa 1.0.11; ThinLTO; overflow checks) plus write_i32 = serde_json::to_writer(buf, &n).

## Inferences and unknowns

- write_i32 is a stand-in name. Any path that ends in the compact serde_json i32 serializer over a Vec<u8>
  (for example Serializer<Vec<u8>>::serialize_i32) compiles to this body; which one the node uses, and what
  0x46f5570 is, are not established here.

## Reproduce

    sha256sum -c MANIFEST.sha256   (from this directory)
    python3 -B research/work-items/RE-002-i11389-p18-json-i32-writer/census.py --verify
    CARGO_TARGET_DIR=<dir> python3 -B research/work-items/RE-002-i11389-p18-json-i32-writer/census.py --verify --rebuild
    python3 tools/run_tests.py --only tests/test_i11389_json_i32_115.py
