# RE-001 #11389 · serde_json from_trait for the firewall IP list, 0x1d743e0

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static work only. No gate change.

## Result

0x1d743e0..0x1d7471b (827 bytes) is `serde_json::de::from_trait::<StrRead, FirewallIps>`, the out-of-line body of
`serde_json::from_str` called by the firewall list `read_from_file` (caller 0x26a3cb0). The compiled body **matches outside
relocations**: 780 bytes raw-equal; the other 47 bytes are 13 four-byte PC32, PLT32 and GOTPCREL fields that
[census.py](census.py) checks against their targets (5 function, 7 GOT function, 1 PLT-or-data operand;
[census.json](census.json)). One window is registered in `research/byte-windows/vendored-p05-fwtrait.json`, component
`foundation`, dependency `vendored-crates`: serde_json library code instantiated for a node type, not first-party credit.

## Reconstruction

[build.sh](build.sh) reuses the RE-002-node115-elf-json-small-map harness (same Cargo.lock, vendored serde 1.0.229 /
serde_json 1.0.154, ThinLTO, 16 units, `drop_by_reference` feature), keeps only model m_20 (`u32` key, String-owning
value: the model whose reader matches `SmallMap::deserialize` 0x2d929f0, the first callee of the #115 function) and appends
[firewall.rs](firewall.rs): a one-field tuple struct `FirewallIps(SmallMap<u32, Owner<String, 1>>)` with the
`deserialize_newtype_struct` / `visit_newtype_struct` path that `derive(Deserialize)` generates, and a `from_str` user.

## Observations, inferences, unknowns

* Observed: the compiled `from_trait` is 827 bytes and equal to #115 outside the 13 relocated fields ([offline.log](offline.log)).
* Observed (scratch builds, not in offline.log): implementing `Deserialize` as `SmallMap::deserialize(d).map(FirewallIps)`
  instead of the newtype path gives 834 bytes (201 vs 199 instructions, normalised ratio 0.875): the result is copied to a
  temporary before the trailing-whitespace check. The earlier RE-001-node115-firewall-ext-27e5f40 model gave 811 bytes (0.867).
  So the node type goes through `deserialize_newtype_struct`, as a derived newtype does.
* Inferred, not proven: the key and value types. m_20 models only size, alignment and drop (u32 key, a value that owns a
  String); the node entry type is not recovered. The `json_small_map::FirewallIps` path in the label is the probe crate name.
* Not claimed: in this build the callee `deserialize_any::<MapVisitor<u32, Owner<String, 1>>>` is 1,862 bytes (ratio 0.974
  against 0x2d929f0, 1,809 bytes), also with all 37 models; 0x2d929f0 is registered by other packets.

## Reproduce

```
bash research/work-items/RE-001-node115-p05-firewall-from-trait/build.sh work/p05-fwtrait
python3 -B research/work-items/RE-001-node115-p05-firewall-from-trait/census.py --verify --rebuild work/p05-fwtrait/target/release/deps
python3 -B research/work-items/RE-001-node115-p05-firewall-from-trait/census.py --verify
python3 tools/run_tests.py --only tests/test_vendored_p05_firewall_from_trait_115.py
```
