# RE-009 · ABCI rmp_serde serialize_field for u64 with a 22-byte key, 0x56771f0 matched

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` stays incomplete. This packet registers 138 new bytes (one window). It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- `0x56771f0` (138 B) takes the key pointer as an argument but loads the key length as the constant 22 (`mov edx, 0x16`). It takes the value as a u64. When the runtime struct-map flag at serializer +0xb is set, it writes the key with `rmp::encode::str::write_str` (`0x57cf860`) and then the value with `rmp::encode::uint::write_uint` (`0x57d00b0`). It returns success as 0x8000000000000004 and errors in the 0x8000000000000000 niche form.
- It has three call sites. `0x5481071` (in registered abci window `0x5480950`) and `0x5482021` (in `0x5481900`) pass the key `post_only_until_height` (`0x9296b7`). `0x5679a82` (unregistered) passes `referral_bucket_millis` (`0x9290ff`). Both keys are 22 bytes.
- The probe in `probe/` is the f64 serialize_field workspace (crate `fu`, rmp-serde 1.3.0, serde 1.0.228, rustc 1.95.0, thin LTO, 16 codegen units). It adds four `derive(Serialize)` structs of six u64 fields, all with 22-byte keys, plus three small structs with the two node keys. Its `rmp_serde::encode::Compound` `SerializeStruct::serialize_field` instance for u64 is relocation-qualified against `0x56771f0`: 132 of 138 bytes are raw-equal, and the only differences are the two call fields.
- Census: a second FDE, `0x3d2ed00`, is relocation-qualified to the same body. It calls different copies (`0x41c6110`, `0x3d517e0`), so under rule (h) it is **not** registered here.
- Negative controls: when the last field of one six-u64 struct gets a 21-byte key, the key length is no longer constant (133 B, not qualified). With u32 fields the instance is 134 B and not qualified.

## Inferences

- In the probe only the last u64 field of each struct stays an out-of-line call. The constant length 22 means that every out-of-line call site of this instance passes a 22-byte key. This fits the node call sites listed above. Which node structs own those fields is not established here, beyond the two keys.

## Reproduce

```
python3 research/work-items/RE-009-node115-abci-rmp-u64-serialize-field/record.py --out /tmp/u64v
python3 -m unittest tests/test_abci_rmp_u64_serialize_field_115.py
```

Without `--write` the script rebuilds and checks the committed outputs. It runs `cargo fetch --locked` once (crates pinned in `probe/Cargo.lock`), then `cargo build --locked --offline` with rustc and cargo 1.95.0. Nothing executes the node binary.
