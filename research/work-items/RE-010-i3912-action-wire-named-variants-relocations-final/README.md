# RE-010 #3912: 167 readers of votes, templates and SetBole compiled with the type and variant names of #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules of the fields: `RE-001-node115-relocation-engine/README.md`.

## Question

The bodies of these windows came from probes with made-up names. Their enums use letters as variant names, so the compiled text is
`struct variant VoteGlobalAction::L with 3 elements` where #115 has `...::ModifyNonCirculatingSupply with 3 elements`. Slices a to h did not
fill them for that reason. `RE-010-node115-agy-action-wire-relocation-fields` then filled their fields from #115, which makes the bytes
equal but leaves the wrong names in the source. Do the same readers compile to #115 when types and variants have their real names?

## Result

Yes, all 167. The registry rows now stand on these bodies. The row they replace, with its own history, is in `prior_candidate`. Its bytes
were already equal, so **the number of raw-equal bytes does not change; the source behind them does**.

| | |
| --- | ---: |
| windows, bytes | 167, 450,647 |
| raw-equal windows before and after | 167, 167 |
| fields of the new bodies, filled | 10,951 of 10,951 |
| **predicted without reading the field, all confirmed** | **2,445** |
| **only read from #115, under the owner's decision of 2026-12-17** | **8,506** |
| of these, counted by the engine as supported by nothing but operand and destination type | 8,407 |
| texts of the compiled objects found in #115 behind the filled field | 828 |

`rebuild.py --texts` checks the last line. The engine does not know these texts, so it counts their fields under "nothing but type". Id, owner and
tag of the rows are unchanged.

## What was compiled

- `names.py` copies the probes of `RE-002-node115-deps-wave-operations`, `-requests` and `-deployments` and changes names only: the variants and
  enum names of `names.tsv`, and `TemplateRole` to `UnvalidatedTemplateRole`, `SubDeployerVariant` to `OutcomeSubDeployerActionVariant`. Each
  renamed variant keeps its wire name in a Serde attribute.
- Three windows (`DelayedActionId`) come from the harness of `RE-001-node115-first-party-ws-thinlto-wave1-census`. It has that struct, but
  the registry had taken the equal function of its struct `Cancel`. A Rust stand-in replaces its C allocator.
- rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 2 to 32 codegen units as `windows.json` says for each window. No LLVM option, no added
  pass. serde, serde_core, serde_derive 1.0.229, rmp 0.8.14 and rmp-serde 1.3.0 are the published sources, compared file by file.
- serde_json is 1.0.152. The probes take 1.0.157, which #115 contradicts. No body here is a function of serde_json; 64 call one.
- 202 of the 828 texts are the path `/home/ubuntu/hl/code_Mainnet/z_vendor/serde/src/private/de.rs`. **Its directory was read from #115** and given to
  rustc as a path prefix. The rest of the path, and the line and column, come from the unmodified serde source.
- `extract.py` takes a body only when it equals #115 outside the relocation fields and every text it leads to is the text #115 has there.
- `keep.sh` stands in for the linker and only collects the objects.

## Limits

- `filled-elsewhere.tsv` lists the other 72 windows that `RE-010-node115-agy-action-wire-relocation-fields` filled. 46 of them have a compiled body with
  another text or callee than #115; for 26 nothing was compared. Raw-equal bytes say nothing about either group. They are open.
- Type and variant names are proven by the texts; field names and field types are those of the probes. Bodies of callees were not compared.
- This packet found a fault in `engine.py --apply`: it took a row whose unfilled body lies in the packet itself for a filled one. No earlier
  packet was affected, because their unfilled bodies lie in other packets. The fix is in the same commit.
- No gate is changed.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-named-variants-relocations-final
bash $P/build.sh "$PWD/work/named-variants" && python3 $P/extract.py --join work/named-variants   # needs cargo and pyelftools
python3 $P/rebuild.py --check --self-test
python3 $P/rebuild.py --texts
python3 -m unittest tests.test_action_wire_relocations_final_115
```
