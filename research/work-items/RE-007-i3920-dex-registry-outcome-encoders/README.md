# RE-007 #3920 · Outcome and oracle-config encoders

Which Rust types produce 23 unregistered `Serialize` bodies of node #115
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)?
The [probe](probe/src/wire.rs) declares the types, derives `Serialize` and is
built with Rust 1.95.0, ThinLTO, 16 codegen units and overflow checks. New MIT
code. No captured program ran.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) holds the raw output of two clean builds, the committed-evidence check and the registry check. The packet test is `tests/test_dex_registry_outcome_encoders_115.py`.
- Proof of change: 23 complete FDEs (12,246 bytes) equal 12 distinct probe bodies outside their relocation fields: 11,089 bytes equal raw, 1,184 bytes lie in relocation fields. No window is raw equal as a whole. Every one-bit change outside the fields (11,062) is rejected.
- Runtime logs: [offline.log](offline.log)

```sh
p=research/work-items/RE-007-i3920-dex-registry-outcome-encoders
python3 $p/verify.py            # no compiler
python3 $p/verify.py --rebuild  # two clean builds, needs rustc 1.95.0 and the cargo cache
```

| Type | Windows | Component |
| --- | --- | --- |
| `OutcomeArgs` | 4 | dex-registry |
| `RegisterQuestion` | 4 | dex-registry |
| `TemplateInstance` | 5 | dex-registry |
| `OutcomeMeta`, `OutcomeSpec` (JSON) | 1 + 2 | dex-registry |
| two-string tuple struct used by the outcome specs | 5 | dex-registry |
| `ReferenceOracleConfigs {d, kto}` | 2 | risk |

## What the fields show

`verify.py` resolves each relocation field in the linked node and records what
it found in [records.json](records.json):

- 77 fields load string constants, and the bytes agree with the probe.
- 138 fields reach a callee whose body equals the probe callee outside relocations.
- 2 fields reach a function the probe does not define in its objects, and one
  constant load has a length the verifier could not determine.
- All other callee fields reach a function whose body **differs** from the probe
  callee. `offline.log` lists each of them. Most are `rmp` writers
  (`write_str`, `write_uint`, `write_map_len`, `write_array_len`), where the node
  inlined a different set of helpers. The `kto` callee differs because the probe
  uses a stand-in type for that map.

The relocation fields therefore hold linked values taken from the node. The
comparison does not link the probe.

The probe also reproduces the `GasAuction` (0x2bad920, 0x3be5b70, 0x3be60a0,
0x5a015b0, 0x5a01ac0) and `BucketGuard` (0x2c7dea0, 0x4229cc0, 0x5616e10)
encoders. Those eight extents were registered first by
[RE-012 state encoders](../RE-012-node115-state-encoders/README.md), so this
packet does not register them.

## Codegen observations

- A field loaded only after its key is written is a newtype whose derived
  `Serialize` lives in another module. Its body is external until ThinLTO
  import, so the argument is not promoted. Plain integers in the same module are
  loaded early.
- `write_array_len(2)` without the bytes-mode check is a tuple struct, not a tuple.
- The skip test on float keys (`cmovns` around the sign bit) is
  `float_ord::FloatOrd` equality through a generic `is_default`.
- An outlined `Compound::serialize_field` that takes key, length and value as
  arguments appears when several types in the module share it. The probe adds
  sibling types (`...Sibling`) for this reason. They model that sharing and do
  not claim that such types exist in the node.

## Limits

Field keys come from the node strings. Type names follow the visitor strings and
the earlier `alt_state_decode` templates, and module names are the probe's own.
Field types are the ones that reproduce the code, which does not exclude other
types with the same layout. Callers, decoders and the action enum around these
payloads are not part of this packet. No component gate changes.
