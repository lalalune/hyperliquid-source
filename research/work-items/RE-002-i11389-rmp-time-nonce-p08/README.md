# RE-002 #11389: rmp-serde writer of a {t: Option<Time>, n: u64} struct (2 copies)

Two node #115 functions, 0x2415ce0 and 0x3c296c0 (346 B each, shape e95d4b3b38 on part list vendored-crates-p08), match
one compiled body outside relocations: serde derive `Serialize` for a struct with two fields, written through
`&mut rmp_serde::encode::Serializer<FallibleWriter>` (to_vec_named):

```rust
#[derive(Serialize)]
pub struct TimeNonce {
    #[serde(rename = "t", skip_serializing_if = "Option::is_none")] pub t: Option<Time>,  // Time(NaiveDateTime)
    #[serde(rename = "n", skip_serializing_if = "is_zero")] pub n: u64,
}
```

## Observations (from the target)
- Field count = (dword at +8 != 0) + (qword at +0 != 0); key "t" (1 byte) then the value through serialize_newtype_struct
  with name "Time" (4 bytes) and the value at +8; key "n" then rmp write_uint of the qword at +0.
- The serializer config byte at +0xb picks write_map_len or write_array_len (struct-map vs tuple form).
- 0x2415ce0 is called once, from the registered rmp writer 0x2261a70; 0x3c296c0 once, from the registered rmp
  collect_seq 0x41894b0. The copies call different rmp instances and use different key-string addresses.

## Inferences
- The real type name and owning first-party component are not recovered; the harness name TimeNonce is a stand-in and
  the windows sit under `foundation` like both callers. `n` could also be Option<NonZeroU64> (not tried).
- Time = newtype over chrono NaiveDateTime, as in RE-002-i11389-rmp-agent-tracker-p09 (harness copied from there).

## Build device
`serialize_newtype_struct` must be called with more than one name (here also "Stamp"), otherwise LLVM propagates the
constant "Time" into it and the writer drops the name/length arguments (334 B in a trial build). `control.py` shows that:
without Stamp no target is reached. The `stand-in` operands are that harness helper; `callee` operands are rmp library
functions whose own code differs from ours (not claimed here).

## Reproduce
```
python3 research/work-items/RE-002-i11389-rmp-time-nonce-p08/rebuild.py            # replay against 115
python3 research/work-items/RE-002-i11389-rmp-time-nonce-p08/rebuild.py --build DIR  # fresh build, must equal record
python3 research/work-items/RE-002-i11389-rmp-time-nonce-p08/control.py DIR          # negative control
```
Numbers are in offline.log. Windows: shard research/byte-windows/dep-rmp-time-nonce-p08.json.
