RE-009 (issue 3923): rmp-serde serialize_field of an L1Map field with 16-byte rows, runtime key (6 functions, 1,626 B)
===================================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** Two compiled bodies of `Compound::serialize_field::<M16D>` (`M16D(L1Map<u64, BigVal<1>>)`, written under
runtime keys) match six node functions, 271 B each: every byte outside relocation fields is equal (`check.py`,
`offline.log`). Relocation fields are masked and bound by `harness.py` of `RE-009-node115-abci-config-readers`.
Callee addresses come from the node, so callee identity is not proved here.

| Writer | Node functions | Struct-map flag |
|---|---|---|
| `&mut FallibleWriter` | `0x2830600`, `0x44f8ce0`, `0x5b6b7b0` | `[rsi+0xb]` |
| owned `Vec<u8>` | `0x282fa30`, `0x44fa720`, `0x5b6c530` | `[rsi+0x1b]` |

Probe: `probe/` is the probe of `RE-009-node115-abci-owned-vec-l1map` (the wave-12 harness with owned writers) plus
the field type `M16D` under eight different keys (`mk_multi_dyn`), so the key stays a runtime argument.

Observations (node 115)
- The key is written with `write_str` from the (pointer, length) arguments. The value is an `L1Map`: the
  `BTreeMap` variant is selected when the first word equals `0x8000000000000000`, the `VecDeque` iterator uses
  16-byte rows (`shl 4`), and the map writer is called out of line.
- Callers: `0x274fba0` calls `0x282fa30` three times; `0x27502f0` calls `0x2830600` three times; `0x4481380` and
  `0x4481b40` do the same for the `0x44f...` copies. The part-list labels (`dts`, stride 104) are neighbour labels.

Inferred, not observed
- Key and value types (`u64`, `BigVal<1>`) are stand-ins with the same 16-byte row; the owning structs and field
  names are not recovered.
- Generic rmp-serde code instantiated for node types: registered as `vendored-crates` dependency code. The
  `0x282fa30` triple is on another part list (vendored-crates); it is the same source with the other writer type.

Reproduce

    python3 research/work-items/RE-009-node115-abci-l1map16-field/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
