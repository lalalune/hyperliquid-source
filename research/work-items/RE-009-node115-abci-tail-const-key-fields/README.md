RE-009 (issue 3923): rmp-serde serialize_field under the constant keys usdc_ntl_scale and moh (4 functions, 730 B)
=================================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** Two compiled `Compound::serialize_field` bodies match four node functions: every byte outside
relocation fields is equal (`check.py`, `offline.log`). Relocation fields are masked and bound by `harness.py` of
`RE-009-node115-abci-config-readers`. Callee addresses come from the node, so callee identity is not proved here.

| Body | Node functions | Field |
|---|---|---|
| 186 B | `0x282f5d0`, `0x5b6b930` | value written as a two-element array (`f64`, constant `0`) under `usdc_ntl_scale`, `&mut` writer |
| 179 B | `0x282fca0`, `0x5b6bcf0` | value serializer tail-called after the key `moh`, owned `Vec<u8>` writer |

Registration: this packet registers the two 186 B windows (372 B). The two 179 B extents are already registered by
`RE-004-i3908-p02g-order-core-pretty` (an independent rebuild), so the records here are a second, unregistered match.

Probe: `probe/` is the probe of `RE-009-node115-abci-const-key-l1map-fields` plus `ScaleT(f64)` (custom Serialize:
`serialize_tuple_struct` with `self.0` and `0u64`) under `usdc_ntl_scale` and `DexMeta` (a six-field struct with
an out-of-line serialize) under `moh`, each in a struct with eight fields under the same key (`mk_multi_const!`).

Observations (node 115)
- `0x282f5d0`: the value arrives as an `f64` in `xmm0` (argument promotion); the body writes the key literal
  (length 14) with `write_str` when the struct-map flag at `+0xb` is set, then `write_array_len(2)`, `write_f64`
  and `write_uint(0)`. `0x5b6b930` is the same code with its own literal and callee copies.
- `0x282fca0`: the key is written as immediates (`0xa3`, `mo`, `h`) when the flag at `+0x1b` is set, then a
  tail jump to `0x2bc2700` (registered as the HIP-3 DexMetadata encoder). `0x5b6bcf0` tail-jumps to `0x549d760`.
- Callers: `0x27502f0` (`0x282f5d0`), `0x274fba0` (`0x282fca0`), `0x5aec940` (`0x5b6b930`) and `0x5aec1f0`
  (`0x5b6bcf0`), one call each; these struct writers are not registered.
- Build devices (not claims about the node): rmp-serde `serialize_tuple` buffers its elements and does not give
  this code; `serialize_tuple_struct` does.

Inferred, not observed
- `ScaleT` and `DexMeta` are stand-ins. Only the observed writes are reproduced: the source of the constant `0`
  and the value type behind `0x2bc2700` are not recovered, nor are the owning structs.
- Generic rmp-serde code instantiated for node types: registered as `vendored-crates` dependency code.

Reproduce

    python3 research/work-items/RE-009-node115-abci-tail-const-key-fields/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
