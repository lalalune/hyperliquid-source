# RE-009 3923: derived JSON writer of PriorityRateDelayParams (1 window, matches outside relocations)

Target: node 115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), component **node-runtime**
(the component of the type's registered JSON and MessagePack readers). The function was on the abci-p02 work list by address only.

Result: a clean-room build of `#[derive(Serialize)] struct PriorityRateDelayParams { d: f64, D: f64, r: f64, b: Option<f64>,
a: bool, A: Option<f64> }` compiles, among its 8 serializer instances, one 426-B body that equals the complete .eh_frame FDE
`0x3bef4a0..0x3bef64a` (426 B) outside its 17 relocation fields (366 B raw-equal, 68 B relocation). replay.py tries every
compiled instance against every FDE of equal length; only this one matches. It checks each field in #115: the six keys
`d`, `D`, `r`, `b`, `a`, `A` in .rodata, the panic Location line and column, and that equal callee symbols resolve to one
FDE and different symbols to different FDEs: `serialize_entry::<f64>` 0x4643ed0 (d, D, r), `::<Option<f64>>` 0x46676a0 (b, A),
`::<bool>` 0x4649840 (a), `Compound::end` 0x3d2dd80, `do_reserve_and_handle` 0x43bd910, and the GOT slots of
`serde_json::Error::syntax` and `panic_const_add_overflow`. offline.log holds two builds, the replay and the unit tests.

## Observed (disassembly of #115)
- 0x3bef4a0 takes `(&self, &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>)`: it increments the indent at +0x18 with
  an overflow check, clears has_value at +0x20, pushes `{` into the Vec reached through the pointer at +0, then calls
  `SerializeStruct::serialize_field` six times with `(state, key, 1, &field)`: d at +0x20, D at +0x28, r at +0x30 through one
  helper, b at +0 and A at +0x10 through a second, a at +0x38 through a third, then `end`.
- The memory order (b, A, d, D, r, a) is what rustc produces for the declared order with two 16-byte `Option<f64>` fields.
- Only direct caller: 0x3bf00b0 (624 B), a JSON struct writer with keys `gpa`, `gpc`, `pgp`, `prp`, `mdb`; it writes key `prp` and
  calls 0x3bef4a0. Its MessagePack counterpart is the `pt` field writer 0x2ce7b40 (see notes of abci-p02).

## Inferred, not observed
- The type name comes from the registered readers (`Visitor::expecting` "struct PriorityRateDelayParams", e.g. 0x2c7d270) and the
  matching key set; the field types f64, Option<f64> and bool are inferred from the field sizes and the three helper instances.
- Build devices, not claims about the node: the probe is the RE-001-node115-first-party-serialize-wave3-census harness (same
  family structs and `pin_ser` drivers), switched to the repository-vendored crates (serde_json 1.0.154, serde 1.0.229, rmp-serde
  1.3.0), plus a `PrdpCompany` struct that gives the bool, f64 and Option<f64> field helpers a second user and `pin_reserve`, which
  reserves Vecs of three element sizes so `do_reserve_and_handle` keeps its layout arguments as in #115. In unlogged scratch
  builds (so only a note) the instance came out at 415 B without `pin_reserve`, with those layout arguments folded.

## Reproduce
```
bash research/work-items/RE-009-i3923-node-runtime-prdp-json-115/build.sh work/build-a
bash research/work-items/RE-009-i3923-node-runtime-prdp-json-115/build.sh work/build-b
python3 -B research/work-items/RE-009-i3923-node-runtime-prdp-json-115/replay.py work/build-a work/build-b
python3 -B -m unittest -v tests/test_i3923_node_runtime_prdp_json_115.py
```
