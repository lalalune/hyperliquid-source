# RE-009 · abci: rmp_serde serialize_field for unit enums declared in their own module (hcm 0x2b70b60 + 0x3d2fa20, chn 0x56763f0 + 0x2b71080 + 0x3d2edf0)

Status: **matches** at relocation qualification, five windows, 968 B. 0x2b70b60, 0x3d2fa20: 196 B each, all non-relocation bytes equal.
0x56763f0, 0x2b71080, 0x3d2edf0: 192 B each, all non-relocation bytes equal. Raw log: [offline.log](offline.log).

## Observations (node 115)

- `0x2b70b60` writes the key `hcm`, then `disabled` / `reduceOnly` / `enabled`: the same strings and logic as the helper at
  `0x56764b0` (RE-009-node115-abci-rmp-hcm-mode-serialize-field, 212 B). This form keeps `0x8000000000000004` hoisted in r15. Caller: `0x2a8bb0d` in abci window `0x2a8b860`.
- `0x56763f0` (callers `0x5480bde`, `0x5481b8e`, the two abci Exchange writers) and `0x2b71080` (caller `0x2a8ba2c`, abci window `0x2a8b860`)
  write the key `chn`, then select the variant string through a four-entry jump table (`0x928bdc`, `0x604bc0`, `0x7b96d4`).
  record.py decodes each table: entries 0..3 reach the strings Local, Sandbox, Testnet, Mainnet.
- Every rodata and call field is bound: key and variant strings by content, rmp `write_str` by role (CGU copies `0x57cf860`, `0x25e8750`), the jump-table field to the decoded table.

## Source (probe/app/src/main.rs)

The hcm packet workspace with the enum moved: `pub mod hm { #[derive(Serialize)] #[serde(rename_all = "camelCase")] pub enum HcmMode { .. } }`,
plus `pub mod ch { #[derive(Serialize)] pub enum Chain { Local, Sandbox, Testnet, Mainnet } }` and four structs `Cv0`..`Cv3` of six Chain fields whose last key is `chn`.

## Controls

| Change | rmp helper sizes | Qualified |
| --- | --- | --- |
| both enums declared in the callers module | 212, 228 | no |
| fifth variant added to both enums | 92, 230 | no |

## Inferences and unknowns

- Inference: the r15-hoisted form comes from the enum's Serialize impl being in a different codegen unit from the
  serialize_field instance. The node has both hcm forms (0x56764b0 and 0x2b70b60), so the module or CGU placement differs
  between the two call contexts. The real module layout is not observed.
- Third copies `0x3d2fa20` (hcm) and `0x3d2edf0` (Chain) are called from the unregistered 7,009 B function `0x3c13960`, which
  is called from abci window `0x422ed40` (state writer). record.py walks each caller chain (e8/e9 sites, up to three levels)
  and requires every path to end in an abci window. The chains are in compiled.json.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-rmp-module-enum-serialize-fields/record.py --out /tmp/merec
    python3 research/work-items/RE-009-node115-abci-rmp-module-enum-serialize-fields/register.py
    python3 -m pytest -q tests/test_abci_rmp_module_enum_serialize_fields_115.py
