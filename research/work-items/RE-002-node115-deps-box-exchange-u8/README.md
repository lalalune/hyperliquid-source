# Box<AbciStateDe.exchange>::deserialize over U8Deserializer (node 115 0x2b81720, 0x3b926b0)

Two complete .eh_frame FDEs of 172 B with the same shape. Each is
`<Box<T> as serde_core::de::Deserialize>::deserialize::<serde_core::de::value::U8Deserializer<rmp_serde::decode::Error>>`,
where T is the boxed field of AbciStateDe. The probe build reproduces both bodies outside relocation fields:
**0 non-relocation bytes differ, 153/172 raw-equal bytes each, relocation-qualified** (census.json, offline.log).

## Observations (census.json, offline.log, census.py checks)
- Call edges read from the target: 0x2b81720 is called at 0x180bc2d inside 0x180bbf0, and 0x3b926b0 at 0x2f909dd inside
  0x2f909a0. Both callers are registered as the AbciStateDe visit_seq over
  SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error> (the msgpack bin path; RE-005 wave20 and
  RE-002 deps-wave-serde). They are reached from the AbciStateDe any_inner 0x1b44f30 and 0x3266520 (abci).
- The body passes `Unexpected::Unsigned(v as u64)` and the visitor as `&dyn Expected` to rmp_serde's
  `Error::custom` (registered 0x18be120), i.e. serde's default `visit_u8` path ending in invalid_type.
- The frame is 0x2800 bytes (two 0x1000 and one 0x800 stack probe, checked by census.py). Nothing in it is used
  except 0x80 bytes of locals: it is the dead Result<T, E> slot of `T::deserialize` before `Box::new`.
- AbciStateDe's any_inner 0x1b44f30 allocates the boxed value with `mov edi, 0x27a8` (0x1b450f1, checked by
  census.py). The probe uses a 0x27a8-byte stand-in (`exstub::Exchange`: Option<u32> and [u64; 1268], the layout
  of the RE-008 alt-pair-contexts harness), defined in its own crate. Only its size enters these bodies.
- Two builds give identical bodies.bin and census.json (offline.log).

## Build conditions found (offline.log has the negative control)
- Codegen units at Cargo's default (16, not passed to rustc). With an explicit `-C codegen-units=16` rustc skips
  its merging of small units and the instance is inlined into `poke`; no 172-byte function is emitted.
- `other::poke` is a second user of the same instance in a separate module, with filler code (`other::bulk`) so
  that module stays its own codegen unit. In exploratory builds without it (not part of the evidence), caller and
  instance shared a unit, ThinLTO turned the instance into an internal fastcc function without sret, and the final
  `mov rax, rbx` (returning the sret pointer) was missing: 169 B. In node 115 the callers sit about 2.4 MB away
  from the instances, consistent with an instance in a different unit than its caller; poke is a stand-in for that.

## Inference
The bodies are serde_core 1.0.229 generic code instantiated for an abci type, so the windows carry
`dependency: vendored-crates` with component abci (the owner of AbciStateDe).

## Unknown
- The real name and fields of the boxed type (0x27a8 bytes). Exchange is a stand-in name.
- Which real neighbour forces the instance into its own unit in node 115.

## Reproduce
    research/work-items/RE-002-node115-deps-box-exchange-u8/build.sh work/box-u8
    python3 research/work-items/RE-002-node115-deps-box-exchange-u8/census.py --write work/box-u8
    python3 research/work-items/RE-002-node115-deps-box-exchange-u8/census.py

`windows()` in census.py produces the two rows of research/byte-windows/deps-box-exchange-u8.json.
