RE-009 (issue 3923): rmp-serde serialize_field of an optional set under the key frozen_users (3 functions, 957 B)
==============================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** One compiled body, `Compound::serialize_field::<Option<BTreeSet<[u8; 20]>>>` under the constant key
`frozen_users`, matches `0x293d2f0`, `0x3d370b0` and `0x5ab08e0` (319 B each): every byte outside relocation fields
is equal (`check.py`, `offline.log`). Relocation fields are masked and bound by `harness.py` of
`RE-009-node115-abci-config-readers`. Callee addresses come from the node, so callee identity is not proved here.

Probe: `probe/` is the probe of `RE-009-node115-abci-owned-vec-l1map` (the wave-12 harness with owned writers) plus
the one field type `HFrozenUsers`.

Observations (node 115)
- The key is written with `write_str` (length 12, literal `frozen_users`) when the struct-map flag at `[rsi+0xb]` is
  set (`&mut FallibleWriter` writer). The value has an explicit tag (`cmp dword [rdx], 1`): `None` writes `0xc0`
  inline through the fallible `try_reserve` path, `Some` tail-jumps to an out-of-line `serialize_some` with
  (serializer, payload at +8).
- Callers: `0x2927020`, `0x3c44290`, `0x5a28c40` (three copies of one state writer).
- Trial log (scratch, not committed): `Option<BTreeSet<u64>>`, `Option<BigVal<3>>` and a newtype set keep
  `serialize_some` inline and give 314 to 329 B bodies; `BTreeSet<[u8; 20]>` and `BTreeSet<(u64, u64, u64)>`
  both give this 319 B body.

Inferred, not observed
- The element type is a stand-in: the elements are written inside `serialize_some`, which is not compared here.
  A set of 20-byte user addresses fits the key name but is not proved.
- Generic rmp-serde code instantiated for a node type: registered as `vendored-crates` dependency code.

Reproduce

    python3 research/work-items/RE-009-node115-abci-frozen-users-field/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py
