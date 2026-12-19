RE-009 (issue 3923): rmp-serde serialize_field of L1Map fields under the keys tokenToState and wo (7 functions, 2,432 B)
=====================================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** Three compiled `Compound::serialize_field` bodies match seven node functions: every byte outside
relocation fields is equal (`check.py`, `offline.log`). Relocation fields are masked and bound by `harness.py` of
`RE-009-node115-abci-config-readers`. Callee addresses come from the node, so callee identity is not proved here.

| Body | Node functions | Field |
|---|---|---|
| 410 B | `0x282fe40` | `L1Map` with 32-byte rows under `tokenToState`, owned `Vec<u8>` writer |
| 394 B | `0x293efb0`, `0x3d307e0`, `0x5aae4a0` | `L1Map` with 16-byte rows under `wo`, owned `Vec<u8>` writer |
| 280 B | `0x293e980`, `0x3d35250`, `0x5aafd00` | the same field, `&mut FallibleWriter` writer |

Probe: `probe/` is the probe of `RE-009-node115-abci-owned-vec-l1map` (the wave-12 harness with owned writers) plus
`M32T(L1Map<u64, BigVal<3>>)` under `tokenToState` and `M16C(L1Map<u64, BigVal<1>>)` under `wo`.

Observations (node 115)
- `0x282fe40` writes the key as immediates (`0xac`, `tokenToS`, `tate`); the owned `wo` copies write `0xa2` `wo`
  as immediates; the `&mut FallibleWriter` copies pass the literal `wo` (length 2) to `write_str`.
- Row strides: `shl 5` (32 bytes) in `0x282fe40`, `shl 4` (16 bytes) in the `wo` copies.
- Callers: `0x2739840` and `0x33aed00` for `0x282fe40`; `0x2928d10` / `0x2928fd0` and their copies for `wo`.
  The part-list labels (`outr`, TokenInfo) are neighbour labels.

Inferred, not observed
- Key and value types are stand-ins with the observed row sizes; the owning structs are not recovered.
- Generic rmp-serde code instantiated for node types: registered as `vendored-crates` dependency code. The owned
  `wo` triple is on the assets part list; it is the same source with the other writer type.

Reproduce

    python3 research/work-items/RE-009-node115-abci-const-key-l1map-fields/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
