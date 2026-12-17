# RE-002-i3929-jsonrpsee-itoa-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Source build**: rustc 1.95.0 ThinLTO objects (`RUSTFLAGS="-C save-temps"`, `opt-level=3`, `overflow-checks`,
  `lto="thin"`, jemalloc) of the committed `harness` (jsonrpsee-core / jsonrpsee-types 0.26.1, serde_json 1.0.154,
  tracing 0.1.41 with `log`, log 0.4.35 with `max_level_off`) with **`itoa = 1.0.11`**. Commands are in `offline.log`.
- **Attribution**: `component = "foundation"`, `dependency = "vendored-crates"` (jsonrpsee-types). No first-party credit, no gate change.
- **Claim status**: observation for the byte comparison; inference for the itoa version.
- Follows `RE-002-i3929-hyper-itoa-census`, which found that node #115 formats integers with an itoa older than 1.0.19.

## Result

One previously unregistered lower-half `.text` FDE now has a relocation-qualified same-extent window:

| Target | Bytes | Function (rebuilt symbol) | Outcome | Raw-equal bytes |
| --- | ---: | --- | --- | ---: |
| 0x2d11010 | 184 | `<jsonrpsee_types::params::Id as Serialize>::serialize` (serde_json serializer) | relocation-qualified | 157 |

The target body tests the `Id` niche (`Null` writes the 4-byte literal `null`, `Number(u64)` calls a local integer
formatter, `Str` calls the escaped-string writer). The same harness with `itoa = 1.0.19` produces `Id::serialize`
instances of 198 B and 299 B and none of 184 B; with `itoa = 1.0.11` it produces 286 B and 184 B (`offline.log`, control section).

Census statistics (`census.json`): 16,050 lower unregistered FDEs at generation time, 1,922 with a same-length
candidate, 1,921 rejected for weak similarity.

## Selection rule

`census.py` is the `RE-002-i3929-harness-same-extent-wave3` rule (complete FDE below 0x3c04e80, at least 64 B,
unoccupied in the registry and shards; same-length candidate outside the harness workspace crate; mnemonic sequence
equal or at least 90% equal non-relocation bytes; no first-party panic Location; `byte_progress.compare` decides).

## Limits (unknowns)

- Relocation targets are not compared; the 4-byte `null` literal, the formatter and the string writer are relocation fields.
- Only itoa 1.0.11 and 1.0.19 were built.
- The parked `MethodResponse::response` gap (2,494 B rebuilt vs 2,500 B target) remains with itoa 1.0.11.

## Reproduce

Run the commands at the top of `offline.log`, then:

    python3 research/work-items/RE-002-i3929-jsonrpsee-itoa-census/census.py --verify
    python3 tools/register_census_delta.py research/work-items/RE-002-i3929-jsonrpsee-itoa-census

Static analysis and local rebuilds only; the captured binary is never executed.
