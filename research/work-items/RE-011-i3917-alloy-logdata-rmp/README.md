# RE-011 #3917 · alloy LogData MessagePack writers in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Three functions, 1,047 bytes, compared; two (633 bytes, 0x5ae4880 and 0x5ae49a0) are newly registered. 0x530c830 was already registered on main by RE-001-node115-log-data-entry when this packet landed, so it is listed in `withdrawn.json` and not credited here. Each is a generic instance of a published crate, so it is
credited as `foundation` with dependency `vendored-crates`, not as first-party bridge code.

| start | bytes | raw-equal | instance |
|---|---:|---:|---|
| 0x5ae4880 | 283 | 256 | `<alloy_primitives::log::LogData as Serialize>::serialize::<&mut rmp_serde::Serializer<&mut FallibleWriter>>` |
| 0x5ae49a0 | 350 | 327 | `<alloy_primitives::log::LogData as Serialize>::serialize::<&mut rmp_serde::Serializer<Vec<u8>>>` |
| 0x530c830 | 414 | 376 | `<rmp_serde::MaybeUnknownLengthCompound<&mut FallibleWriter, DefaultConfig> as SerializeMap>::serialize_entry::<str, Bytes>` |

Every byte outside the relocation fields is equal. The relocation fields stay masked (`census.json`, `relocations`).
Commands and output are in `offline.log`.

## Source
`harness/` is the harness of `RE-011-node115-evm-block-writers` with one change: `Receipt.logs` holds
`alloy_primitives::Log` (vendored alloy-primitives 1.7.3) instead of that packet's own `Log` struct. alloy's
`Log` serializes binary formats through `LogUnflattenSerializer { address, data: LogData }` and human-readable
ones through a flattened map. rmp-serde decides this at run time, so both paths are compiled. The flattened
path is where the `serialize_entry::<str, Bytes>` instance comes from. Built with rustc 1.95.0, opt-level 3,
overflow checks, ThinLTO, `codegen-units = 10` for the `evm_ser` crate.

## Observations
- In #115, both LogData bodies read the serializer's struct-map flag at run time (`[rdx+0xb]`, `[rdx+0x1b]`).
  They call the `Vec<B256>` sequence writer and `serialize_field::<Bytes>` out of line, and the FallibleWriter body
  calls `write_map_len` / `write_array_len` out of line. The RE-002 alloy probe, whose cases also contain LogData,
  inlines these callees. This harness keeps them out of line because RE-011's peer types add more callers.
- Only `codegen-units = 10` gives both bodies. 4 and 6 give a FallibleWriter body with inlined headers and a Vec<u8>
  body that reloads the Vec length. 8 gives the FallibleWriter body only. The negative results are in `offline.log`.
- The #115 callers are 0x50b4430 and 0x50b4240 (`LogUnflattenSerializer::serialize`, registered by RE-002).

## Not credited
The RE-011 stand-ins (`*Peer`, `fill*`, wire types) only shape code generation. `run.py` skips them (`plan.json`).
