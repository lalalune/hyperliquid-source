# RE-002 · jsonrpsee batch append, the Response id entry and the Methods map lookups (vendored crates, part 14)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and
our own builds only (#11389).

## Result

Four complete #115 FDEs are equal to the compiler output in every byte outside relocation fields:

| #115 | Bytes | Compiled function |
| --- | ---: | --- |
| `0x2f1c480` | 394 | serde_core 1.0.228 `SerializeMap::serialize_entry::<str, jsonrpsee_types::params::Id>` for serde_json `Compound<&mut Vec<u8>, CompactFormatter>` |
| `0x2f1cec0` | 995 | jsonrpsee-core 0.26.1 `BatchResponseBuilder::append` |
| `0x2f1b5f0` | 747 | hashbrown `HashMap::rustc_entry` on the jsonrpsee `Methods` map `FxHashMap<&'static str, MethodCallback>` (build `jb`) |
| `0x2f1b8e0` | 609 | hashbrown `HashMap::contains_key::<str>` on the same map (build `jb`) |

2,745 bytes, 2,597 of them raw-equal; 5 constant operands agree, 40 relocation fields are recorded
only (not linked). The first two landed in 3200284eb3; the two map lookups are new here. One callee size differs: `append` calls `ErrorObject::owned` at +0x95, 576 bytes
in the build against 584 bytes at the #115 target `0x2f1e760` (still uncompared). That note is
written into the window label.

## Observations

* `0x2f1c480` has one caller, `0x2f1b4f0` in the registered `Response<()>::serialize` (`0x2f1b470`),
  which writes the `jsonrpc`, `id`, `result`/`error` fields. The value is the jsonrpsee `Id`
  enum with its niche in the `Cow<str>` capacity: `Null` writes `null`, `Number` calls the
  out-of-line u64 writer `0x2f1cb90` (registered), `Str` calls `format_escaped_str` `0x2f1c8c0`.
* `0x2f1b5f0` is called once, from the registered `Methods::verify_and_insert` (`0x2f1bce0`), and
  `0x2f1b8e0` once, from the registered `Methods::verify_method_name` (`0x2f1bf50`). Both inline
  rustc-hash 2.1.0 `FxHasher` over the key (the version established by
  RE-011-i3922-evm-rpc-fxhash-str); with rustc-hash 2.1.3 the length test reads `cmp 0x10; ja` instead
  of `cmp 0x11; jae` and the bodies differ. The part list's nearest labels (`Response<T>` serializers)
  named neighbours, not these functions.
* `0x2f1cec0` has no direct caller in `.text`; it sits between registered
  `BatchResponseBuilder`/`MethodResponse` functions of jsonrpsee-core 0.26.1.

## Build

[harness](harness/) is a probe binary that calls `MethodResponse::error`, `MethodResponse::response`
and `BatchResponseBuilder::{new_with_limit, append, finish}`. Its call sites are a build device
that instantiates the generic crate code; they are not a claim about #115 source. Settings: rustc
1.95.0, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, 10 codegen units,
tikv-jemallocator 0.6.0, serde_json 1.0.154 with `preserve_order`, `raw_value`, `unbounded_depth`
(the features of RE-002-node115-json-vec-integers-link), itoa 1.0.11.

Build `jb` ([harness-b](harness-b/)) is the same probe plus `RpcModule::register_method`,
`merge`, `Methods::verify_method_name` and `Methods::method` calls, with the dependencies at 16
codegen units (`[profile.release.package."*"]`) and the probe crate at 10. With every crate at 10
units both lookups are inlined into their callers; with the dependencies at 16 the two
`Methods` functions get the #115 sizes (624 and 154 bytes) and call the lookups out of line, but
`0x2f1c480` and `0x2f1cec0` are no longer produced. Hence two builds.

Partitioning matters. In scratch sweeps of an earlier version of this probe (not committed; it had
extra u64 writers that later proved unnecessary) the 394-byte entry appeared at 7, 10, 12, 14, 24
and 32 units; at 3 to 6 units it was inlined into `Response::serialize` or absent, and at 8 and 16
units it came out at 391 bytes calling a 442-byte `serialize_u64`. 10 units is a property of this
probe, not a claim about the #115 build.

Control (`--plain`, in [offline.log](offline.log)): itoa 1.0.19 (the version in the wave 5 census
lock) instead of 1.0.11 and rustc-hash 2.1.3 instead of 2.1.0, in both builds. With itoa 1.0.19 the
u64 writer is inlined, `Id::serialize` stays out of line and `0x2f1c480` is not reproduced; with
rustc-hash 2.1.3 neither lookup is. `append` is reproduced either way.

Not matched (searched, listed as missing): `0x2f1e760` (`ErrorObject::owned::<String, &str>`, 584
against 576 bytes; #115 merges the `Box<str>` message-error deallocation into a shared tail where the
build has a separate call, and register allocation differs from the prologue on) and `0x2d110d0`
(an out-of-line `Id::serialize` with out-of-line itoa, called from `0x25be3cf`; not modelled).

## Files

`packet.py` (replay; `--rebuild DIR` recompiles and searches; `--plain` applies the control),
[harness-b](harness-b/), `plan.json`, `records.json`, `bodies.bin`, `offline.log`, `MANIFEST.sha256`. Registry shard:
`research/byte-windows/fp-p14-jsonrpsee-batch.json`. Tag: component `foundation`, dependency
`vendored-crates` (published-crate code, no first-party credit). Upstream licenses apply to the crates.
