Hip3StarSubDeployerVariant JSON decoder (#3925 list, component action-wire)
==============================================================================

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of ELF virtual addresses;
no captured program was run.
Compiler: rustc 1.95.0 (59807616e), release, `lto = "thin"`, `codegen-units = 16`, `overflow-checks = true`;
serde_json is the vendored 1.0.152 (see `RE-001-i3925-vaults-relationship-json`).

This function was on the vaults-p01 part list (issue #3925). The code belongs to `action-wire` and is registered there.

Result
------

One complete function, `0x2bc6c60` (873 bytes, 782 raw-equal), equals #115 outside relocation fields and is newly
registered: `<Hip3StarSubDeployerVariant as Deserialize>::deserialize` from a `serde_json::Deserializer<StrRead>`.
The enum has eight unit variants, camelCase: `modifyApproval`, `modifyBackstopLiquidatorApproval`, `setReduceOnly`,
`cancel`, `cancelAll`, `order`, `sendAsset`, `setOracle` (declaration from
`src/node115-alt-trading-action-deserialize/src/deploy.rs`).

Relocation fields are not predicted by a link. Their values are read from #115 and each destination is checked
(jump tables label by label, panic locations by crate file, line and column, helpers against the body in the same build).
`census.json` lists every field with its verdict. Both `variant_seed` callees (`0x1e200c0`, `0x1df03f0`) equal the
bodies this build generates. The unit-variant seed calls the field visitor `0x2ba4030` (registered by another packet),
whose immediates and string operands in the #115 disassembly spell those camelCase names. Helpers marked
`function differs` (`peek_error`, `error`, the error drop) have another size in this build and are not claimed.
Every single-bit change outside relocation fields is rejected (781 sites).

`harness/` is the harness of `RE-001-i3925-p01-unit-enum-json` with this enum added.

Replay
------

```sh
p=research/work-items/RE-001-i3925-p01-unit-enum-json-2
bash $p/rebuild.sh TARGETDIR
python3 -B $p/packet.py --verify
cd $p && sha256sum -c MANIFEST.sha256
```
