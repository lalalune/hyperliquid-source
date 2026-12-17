# RE-010: owner corrections for windows registered under action-dispatch

- Component: `action-dispatch` (issue #3924); windows move to `action-wire` (#3912).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the decoded tables and references; inference for the owner. No window is added or
  withdrawn, no match status changes, no gate changes. `total_function_windows` stays null.

## Result

Five registered windows (4,214 bytes) labelled `l1/exchange PerpDeploy (16-variant + alias) JSON/RMP visit_str` were
registered for `action-dispatch`. They are serde field-identifier visitors of the perpDeploy action payload, not dispatch code.

| Window | Bytes | VARIANTS table | Sibling already registered for action-wire |
| --- | ---: | --- | --- |
| 0x2ba5930 (JSON) | 853 | 0x644d330 | 0x2ba4e30 `visit_bytes` |
| 0x2ba5c90 (RMP) | 836 | 0x644d330 | 0x2ba4e30 |
| 0x444f9b0 (JSON) | 853 | 0x648a7b8 | 0x444eb60 |
| 0x444f660 (RMP) | 836 | 0x648a7b8 | 0x444eb60 |
| 0x5471cb0 (RMP) | 836 | 0x64a9f20 | 0x54711b0 |

Observations ([offline.log](offline.log)):

- Each window passes a 17-entry `&[&str]` table to `serde_core::de::Error::unknown_variant` (one copy of that function per
  codegen unit). Decoded through the `R_X86_64_RELATIVE` relocations, all three tables hold the same names: `registerAsset
  setOracle insertMarginTable setFeeRecipient haltTrading setMarginTableIds setOpenInterestCaps setFundingMultipliers
  setMarginModes setDeployerFees setFeeScale setFundingInterestRates disableDex setPerpAnnotation migrateDexQuoteToken
  setFundingClamps hip3Star`.
- In every copy the only other registered function whose instructions address the same table is a `visit_bytes` of the same
  identifier, already registered for `action-wire` as "Perp deploy action (16 variants, setFeeScale alias)".

Inference: the five windows belong to the same type as their `visit_bytes` siblings. Action payload types and their codecs are
`action-wire` code (the 28 payload codec windows moved in 134c9b7604 follow the same rule). The binary holds no
`PerpDeployAction` string, so the type name comes from the variant set, not from a symbol.

Change: `component` set to `action-wire` for the five rows in `research/byte-windows/fp-action-dispatch.json`. Bodies,
extents and evidence are unchanged, so the credit moves between components and is not new.

## Open leads found on the way (not registered)

- 0x598b020 addresses the third table 0x64a9f20 and is unregistered: likely the JSON `visit_str` of the third codegen unit.
- 0x279a260, 0x2ba4330, 0x3760a20 and 0x444e060 address the first two tables and are unregistered (probably `visit_enum`
  or `Deserialize` bodies of the same enum). These are `action-wire` leads.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-action-dispatch-owner-corrections/corrections.py
python3 -m unittest tests.test_action_dispatch_owner_corrections_115
```

Needs Capstone 5 and NumPy. The script fails when a table, its names, its referencing functions or a window registered
owner differ from [records.json](records.json).
