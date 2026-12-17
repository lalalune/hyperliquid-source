Four unit-variant enum JSON decoders (#3925 list, components risk and action-wire)
====================================================================================

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of ELF virtual addresses;
no captured program was run.
Compiler: rustc 1.95.0 (59807616e), release, `lto = "thin"`, `codegen-units = 16`, `overflow-checks = true`;
serde_json is the vendored 1.0.152 (see `RE-001-i3925-vaults-relationship-json`).

These four functions were on the vaults-p01 part list (issue #3925). The code belongs to other components and is
registered under them.

Result
------

Four complete functions (2,688 bytes, 2,408 raw-equal) equal #115 outside relocation fields. All four are newly registered.
Each is `<T as Deserialize>::deserialize` for a serde-derived enum with three unit variants read from a
`serde_json::Deserializer<StrRead>`: one body shape, four types.

| Type (our name) | Variants (serde names) | Address | Component |
| --- | --- | --- | --- |
| `OracleKind` | `Spot`, `Mark`, `ExternalPerp` | `0x22e3b60` | risk |
| `LiquidatorMode` | `e`, `x`, `d` | `0x2bc6720` | action-wire |
| `Hip3CrossMarginTradingMode` | `disabled`, `reduceOnly`, `enabled` | `0x2bc69c0` | action-wire |
| `ReferenceOracleMode` | `e`, `a`, `d` | `0x42074b0` | action-wire |

Relocation fields are not predicted by a link. Their values are read from #115 and each destination is checked
(jump tables label by label, panic locations by crate file, line and column, helpers against the body in the same build).
`census.json` lists every field with its verdict. Each window calls two `variant_seed` functions; for every window both
equal the bodies this build generates for that same enum, which compare the variant names, so the type of each
window is fixed by its callees. Helpers marked `function differs` (`peek_error`, `error`, the error drop)
have another size in this build and are not claimed. Every single-bit change outside relocation fields is
rejected (2,400 sites).

The type and variant names follow other harnesses in this repository
(`src/node115-alt-trading-action-deserialize`, `RE-001-node115-state-json-readers`); the variant strings themselves
are the ones the target seeds compare.

Open
----

- The eight `variant_seed` callees are equal in this build but are not registered here (not on this list).
- No gate changes.

Replay
------

```sh
p=research/work-items/RE-001-i3925-p01-unit-enum-json
bash $p/rebuild.sh TARGETDIR
python3 -B $p/packet.py --verify
cd $p && sha256sum -c MANIFEST.sha256
```
