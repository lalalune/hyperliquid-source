# RE-009 · ABCI rmp_serde serialize_field for f64, four copies matched

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` stays incomplete. This packet registers 480 new bytes (four windows of 120 B). It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- `0x282e400`, `0x2ce71c0`, `0x4e0ee30` and `0x5678170` (120 B each) take the key as pointer and length and the value as an f64 in xmm0. When the runtime struct-map flag at serializer +0xb is set they write the key with `rmp::encode::str::write_str`, then write the value with `rmp::encode::dec::write_f64`, returning success as 0x8000000000000004 and errors in the 0x8000000000000000 niche form. For `0x5678170` the callees are `0x57cf860` and `0x4e380c0`; each copy calls its own codegen-unit copies (recorded per link).
- Each copy has a registered abci caller: `0x5678170` from `0x5480950` and `0x5481900`, `0x282e400` from `0x27551c0`, `0x2ce71c0` from `0x2c6bee0`, `0x4e0ee30` from `0x4d74f40` (all call sites, including unregistered ones, are in compiled.json).
- The probe in `probe/` is the BucketGuard workspace (crate `fu`, rmp-serde 1.3.0, serde 1.0.228, rustc 1.95.0, thin LTO, 16 codegen units) with four `derive(Serialize)` structs of six f64 fields each, whose last keys differ. Its `rmp_serde::encode::Compound` `SerializeStruct::serialize_field` instance for f64 is relocation-qualified against all four copies; a census over every 120 B FDE finds exactly these four.
- Negative controls: with the same last key in every struct LLVM propagates the key into the helper (126 B); with f32 fields the f32 instance is 120 B but not relocation-qualified.

## Inferences

- The helper stays out of line only when several callers pass different keys; the node structs that use it have f64 fields serialized through the named MessagePack path. Which fields they are is not established here.

## Reproduce

```
python3 research/work-items/RE-009-node115-abci-rmp-f64-serialize-field/record.py --out /tmp/f6v
python3 -m unittest tests/test_abci_rmp_f64_serialize_field_115.py
```

Without `--write` the script rebuilds and checks the committed outputs. Needs rustc and cargo 1.95.0 and the crates pinned in `probe/Cargo.lock`. Nothing executes the node binary.
