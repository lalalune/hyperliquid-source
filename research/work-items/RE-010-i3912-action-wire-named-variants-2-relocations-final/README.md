# RE-010 #3912: 25 more readers of perp, vote and SetBole operations compiled with the type and variant names of #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Continues `RE-010-i3912-action-wire-named-variants-relocations-final`, whose code and build options it uses. Method and rules of
the fields: `RE-001-node115-relocation-engine/README.md`.

## Question

The operand audit found 48 fields in 25 windows whose compiled text is not the text that #115 has there, for example
`struct variant StarAction::CancelAll` for `struct variant Hip3StarProxyOperation::CancelAll`. Do these functions compile to #115 with its names?

## Correction

These 25 windows were filled by slices a, d, h, i, j and k of this issue (3, 3, 2, 4, 5 and 8 windows). **Those slices took made-up names for right
ones**: their check for wrong names missed these. The bytes were equal, the source was not that of #115.

## Result

All 25 compile with the names of #115. The registry rows now stand on these bodies; the slice rows are in `prior_candidate`. Bytes were raw-equal
before, so **that number does not change**.

| | |
| --- | ---: |
| windows, bytes | 25, 77,071 |
| raw-equal windows before and after | 25, 25 |
| fields of the new bodies, filled | 1,844 of 1,844 |
| **predicted without reading the field, all confirmed** | **391** |
| **only read from #115, under the owner's decision of 2026-12-17** | **1,453** |
| of these, counted by the engine as supported by nothing but operand and destination type | 1,434 |
| texts of the compiled objects found in #115 behind the filled field | 129 |
| of the 48 fields of the audit, now with the text of #115 | 48 |

`rebuild.py --texts` checks the 129 texts. Id, owner and tag of the rows are unchanged.

## What was compiled

- `renamed.py` takes the renamed probes of the first packet (`SetBole::RateLimit`, `SetGossipPriority::Params`, `VoteGlobalAction::CValidator`) and
  changes two more type names in `perp.rs`: `StarOperation` to `Hip3StarOperation`, `StarAction` to `Hip3StarProxyOperation`.
- rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 2 to 32 codegen units as `windows.json` says for each window. No LLVM option, no added pass.
  Library sources as in the first packet, with serde_json 1.0.152. No body here is a function of serde_json; 10 call one.
- 31 of the 129 texts are the path of serde's `private/de.rs`. **Its directory was read from #115** and given to rustc as a path prefix.

## Limits

- Type and variant names are proven by the texts; field names and field types are those of the probes. Bodies of callees were not compared.
- `StarPermission` in the same source keeps its made-up name: no text of these 25 bodies contains it.
- No gate is changed.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-named-variants-2-relocations-final
bash $P/build.sh "$PWD/work/named-variants-2" && python3 $P/renamed.py join work/named-variants-2   # needs cargo and pyelftools
python3 $P/rebuild.py --check --self-test
python3 $P/rebuild.py --texts
python3 -m unittest tests.test_action_wire_relocations_final_115
```
