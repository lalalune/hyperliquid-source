RE-009 (issue 3923): rmp-serde serialize_field for the Locus field msc (1 function, 978 B)
=========================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** One compiled `Compound::serialize_field` body (rmp-serde 1.3.0, rustc 1.95.0, ThinLTO, 8 codegen units)
matches node function `0x5677a50`: 874 of 874 bytes outside relocation fields are equal, 894 of 978 raw-equal
(`check.py`, `offline.log`). The census over every node FDE of that size returns only `0x5677a50`.
Relocation fields are masked and bound by `harness.py` of `RE-009-node115-abci-config-readers`; all field-name
literals (`msc`, `apw`, `ape`, `tse`, `mts`, `nts`, `scri`) are equal in the node. Callee addresses come from the
node, so callee identity is not proved here beyond the registered windows named below.

Observations (node 115)
- The key `msc` (length 3) is written with `write_str` when the struct-map flag at `+0xb` is set, then
  `write_map_len(7)` or `write_array_len(7)`, then seven fields in this order: `apw` (`f64` at `+0x20`, out-of-line
  `rmp::encode::write_f64` `0x4e380c0`), `ape` (bool `+0x38`, marker `0xc2|v` through `Marker::to_u8` `0x57d0b20`),
  `tse` (bool `+0x39`), `mts` (u64 `+0x28`, `write_uint` `0x57d00b0`), `nts` (u64 `+0x30`), `uts` (L1Map at `+0`, through the
  registered constant-key field writer `0x5679bf0`), `scri` (bool-like at `+0x3a`, through the registered generic
  `serialize_field::<bool>` `0x56783a0`).
- Callers: `0x5480d3a` in `0x5480950` and `0x5481cea` in `0x5481900` (registered Locus serializers for
  AbciState<NoopAux> and AbciState<LiveAux>).
- An earlier note in this lane recorded the keys as ape/tse/mts/ntu/tsu; the node literals are apw/ape/tse/mts/nts.

Build devices (not claims about the node)
- `probe/` is the probe of `RE-009-node115-abci-const-key-l1map-fields` plus `Msc`, an eight-field holder under the
  constant key `msc` (`mk_multi_const!`), `M32U` (L1Map newtype for `uts`), `Sb(bool)` with a nine-field user
  `SbUse` so that `serialize_field::<Sb>` stays out of line, and `Ape(f64)`, a derived newtype for `apw`.
- Negative control (`offline.log`): with `apw: f64` the body is 997 B and does not match; it loads `apw` into `xmm0`
  before the key write and spills it across `write_str`. The newtype only changes when that load is scheduled.
  Whether the node's field really is a newtype is not established.

Registration: none. The extent is already registered as `node115-abci-checkpoint-msc-5677a50` by
`RE-009-node115-abci-checkpoint-fields`, an independent source rebuild with the same body digest (`withdrawn.json`).
This packet adds the field-name correction and the newtype control.

Inferred, not observed
- Field types other than the observed loads (f64, bool, u64, L1Map with 32-byte rows) are stand-ins; the meaning of
  the field names is not recovered.

Reproduce

    python3 research/work-items/RE-009-node115-abci-locus-msc-field/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
