# RE-009 · ABCI BucketGuard named MessagePack serializer, three copies matched

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` stays incomplete. This packet registers 813 new bytes (three windows of 271 B). It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- `0x5617020`, `0x2c7dd90` and `0x4229ed0` (271 B each) write a two-entry MessagePack map or array header (`rmp::encode::write_map_len` `0x57ce100` or `write_array_len` `0x57ceba0`, chosen by the runtime struct-map flag at serializer +0xb), then, in map mode only, the key `last_bucket` and the u64 at +8, then the key `bucket_millis` and the u64 at +0, through `write_str` `0x57cf860` and `write_uint` `0x57d00b0`. Errors return through the niche word 0x8000000000000000; success is 0x8000000000000004.
- The packet `RE-009-node115-rmp-exchange-bucket-guards` names this writer (Exchange BucketGuard fields). Callers of `0x5617020` include registered abci windows `0x5188d10`, `0x5480950` and `0x5481900`; `0x2c7dd90` is called from abci window `0x2c6bee0` and `0x4229ed0` from abci window `0x38bd690`, among other unregistered sites (all listed in compiled.json).
- The probe in `probe/` is the state-writer workspace (crate `fu`, rmp-serde 1.3.0, serde 1.0.228, rustc 1.95.0, thin LTO, 16 codegen units) with a `derive(Serialize)` struct `BucketGuard { last_bucket: u64, bucket_millis: NonZeroU64 }` passed to `fu::write_value`. Its MessagePack instance is relocation-qualified against all three copies; every relocation binds to one of the four rmp encode helpers (the addresses above are those of `0x5617020`; each copy calls its own codegen-unit copy of the helpers, recorded per link) or to one of the two key strings. A census over every 271 B FDE finds exactly these three.
- Negative controls (one-line changes in `probe/app/src/main.rs`): `bucket_millis: u64` keeps declaration order in memory and gives a 274 B body; declaring `bucket_millis` first changes the serialization order. Neither is relocation-qualified.

## Inferences

- `bucket_millis` sits at offset 0 while being serialized second. A niche-carrying type such as `NonZeroU64` makes rustc place it first and also gives the exact load scheduling; the real type is not established beyond being an 8-byte value serialized as an unsigned integer with a niche.
- The node instantiates the same generic in three codegen units, so three identical bodies exist.

## Reproduce

```
python3 research/work-items/RE-009-node115-abci-bucket-guard-rmp-serialize/record.py --out /tmp/bgv
python3 -m unittest tests/test_abci_bucket_guard_rmp_serialize_115.py
```

Without `--write` the script rebuilds and checks the committed outputs. Needs rustc and cargo 1.95.0 and the crates pinned in `probe/Cargo.lock`. Nothing executes the node binary.
