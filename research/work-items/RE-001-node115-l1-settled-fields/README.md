# RE-001 #3929 · Exchange and asset readers on the copied-byte path

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses with exclusive ends. Static analysis only.
Harness and catalogue base `f9c2f9dc7acbb781043a0f96b6fa345832d2c1f2`.
Extends the [L1 history inventory](../RE-001-node115-l1-history-asset/README.md).

## Evidence

[links.py](links.py) checks incoming references across 135,313 .text
FDEs. Each struct description is shared by the observed caller
and visitor on its edge. No non-GOT pointer slot reaches these visitors.
Three caller and formatter pairs have exchange allocations at the
pinned revision. TokenSpec has assets allocations on both sides.
For ReferenceOracleConfigs, the caller belongs to assets and the nested
singular ReferenceOracleConfig formatter belongs to risk. Allocate the
plural visitor to its sole typed caller. All five owners are inferences. See [links.log](links.log) for the caller bytes,
edges, methods, dependencies and addresses outside the FDE graph.

| Reader | Caller | Call site | Expected method reached through slot |
|---|---|---|---|
| QuestionSpec | 0x4b727c0 | 0x4b737ad | 0x649b610 → 0x4d9c1f0, tuple struct Outcome |
| SettledQuestionSpec | 0x4ac7170 | 0x4ac8061 | 0x649b6d0 → 0x4d9c6f0, tuple struct SettledOutcome |
| SettledOutcomeSpec | 0x4978650 | 0x4979563 | 0x649ac70 → 0x4d9c1b0, struct OutcomeSpec |
| TokenSpec | 0x4b65750 | 0x4b66533 | 0x649b670 → 0x4d9c430, tuple struct TokenName |
| ReferenceOracleConfigs | 0x4b7e420 | 0x4b7f20e | 0x649aa70 → 0x4d9c9e0, struct ReferenceOracleConfig |

The first two records share both String paths. The live record has
two tree sets, the second with a default. The settled record has one.
The third reader starts with the nested OutcomeSpec.
TokenSpec uses a name wrapper and two u8 decimal counts. At +44,
+480 and +531 it references 0x6497b48. The source string pointer
has an absolute relocation with addend 448. The 32 bytes there
match 0x4583a0. Using zero instead gives “struct CStaking with 26
elements”. ReferenceOracleConfigs starts with a configuration,
then a defaultable L1Map keyed by ReferenceOracleKey.
These layouts are
inferred from the independently authored records and the referenced
field descriptions. The compiled path uses a copied-u8 sequence with
MessagePack errors. This does not establish general map behavior.

## Implementation and comparison

[build.sh](build.sh) builds the existing MIT seqmap_json_visitors harness
twice per configuration in fresh directories with rustc 1.95.0, locked offline Cargo,
release ThinLTO, overflow checks, 16 codegen units except for
alt_state_decode. Exchange uses four. TokenSpec uses two and replaces
the harness String field with its existing trackers::TokenName wrapper
in a temporary copy. ReferenceOracleConfigs uses nine in the original
harness and a temporary copy with the L1Map Rows expectation adjusted
to the literal at 0x9385cf. The build settings are probes. Each comparison retains both complete byte streams,
the unlinked compiler body in bodies.bin, the mask from emitted
four-byte PC32, PLT32 and GOTPCREL relocations with addend -4,
resolved operands, helper results and CFI/LSDA comparison.

| FDE | Raw equal | Equal outside fields | Fields | LSDA sites |
|---|---:|---:|---:|---:|
| [0x483a970..0x483ae5a](QuestionSpec/comparison.json) | 1114/1258 | 1110/1110 | 37 | 12 |
| [0x4847190..0x48475bc](SettledQuestionSpec/comparison.json) | 946/1068 | 944/944 | 31 | 9 |
| [0x48470b0..0x484718c](SettledOutcomeSpec/comparison.json) | 182/220 | 180/180 | 10 | 0 |
| [0x47dd5e0..0x47dd887](TokenSpec/comparison.json) | 597/679 | 595/595 | 21 | 5 |
| [0x4841d00..0x4841f8a](ReferenceOracleConfigs/comparison.json) | 608/650 | 606/606 | 11 | 0 |

Both builds also reproduce the corresponding registered any_inner
caller for each visitor. [offline.log](offline.log) gives raw, unmasked,
visitor operand offset and LSDA site counts after each caller size.
The object relocation names the rebuilt visitor and the direct call in
the target resolves to its start. Check CFI and LSDA site tuples for
all ten functions. The five callers receive no additional credit.

| Caller | Size | Raw equal | Equal outside fields | Operand offset | LSDA sites |
|---|---:|---:|---:|---:|---:|
| 0x4b727c0 | 8942 | 8373 | 8346/8346 | 4078 | 40 |
| 0x4ac7170 | 8071 | 7554 | 7535/7535 | 3826 | 33 |
| 0x4978650 | 8179 | 7742 | 7723/7723 | 3860 | 23 |
| 0x4b65750 | 7269 | 6855 | 6841/6841 | 3556 | 24 |
| 0x4b7e420 | 6371 | 6064 | 6047/6047 | 3567 | 20 |

The second field at +578 reaches 0x589d410. Its +39 reference points
to 0x64b15d0 and slot 0x64b15e8 resolves to 0x5941c70. The
[unmodified harness](short-map.json) reproduces the visitor, caller
and helper outside fields. The nested formatter differs at +19,
loading length 5 for “a map” instead of 29 for “a map or a sequence
of tuples”. The corrected build reproduces the full 25-byte formatter
outside its literal displacement and checks all 29 referenced bytes.
Only the visitor is new. This test cannot identify unique private
map types from a shared formatter.

One bit flip per visitor field preserves masked equality and changes the
destination. Three unmasked flips per visitor fail. Replacing each
field table with a different table passes the mask and fails
the expected method check. Six of seven distinct direct compiler
helpers match outside fields. The 730-byte BTreeMap drop 0x5242f10
differs at 14 unmasked bytes. At +67 and +428 the target moves rbx
into rdi before zeroing eax, while this build reverses those moves.
Keep that negative. No new credit for any helper. All five visitors reach
the panic location 0x649cef8, serde_core de/value.rs line 1096 column
17. The path suffix matches, the full paths differ. Full helper and
caller bindings, imports, helper unwind and final placement remain open.

## Tree drop control

[tree.py](tree.py) tests the same Outcome key type in the two
16-unit builds from the history packet. [tree.json](tree.json) records
706/730 raw and 706/706 outside six fields for 0x5242f10..0x52431ea
with matching CFI and two LSDA sites. Four sdallocx slots resolve via
0x64df4a0 to 0x635de30 and the unwrap failure via 0x64df830 to
0x1680c10. The complete panic path and location at 0x64a36e8 agree,
ending in alloc/src/collections/btree/navigate.rs line 600 column 48.

This configuration emits a 1,149-byte QuestionSpec visitor with two
relocations to that drop at +998 and +1074. The four-unit visitor has
1,258 bytes with corresponding operands at +1109 and +1185. Keep
the two configurations separate. The helper is already registered.

## Provisional counts and replay

[members.tsv](members.tsv) updates the prior 8,714 rows with the
pinned catalogue and the five visitors. Each complete FDE is counted
once by address, including distinct monomorphizations. Registered
dependencies stop traversal. Withdrawn matches reopen. Prior negative
comparisons remain failed unless superseded. The evidence column xref
shows a preferred incoming or outgoing edge. B denotes a branch, A a
code address, P a pointer, V a table header slot and T a possible tail.
Locations and decoder strings are supporting observations only.

| Component | Proposed | Raw | Relocation only | Different | Unequal extent | Open |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3970 | 716 | 3242 | 0 | 0 | 12 |
| action-dispatch | 690 | 29 | 599 | 3 | 0 | 59 |
| exchange | 722 | 247 | 466 | 0 | 1 | 8 |
| orderbook | 1121 | 314 | 804 | 0 | 0 | 3 |
| risk | 885 | 365 | 492 | 4 | 18 | 6 |
| assets | 711 | 120 | 586 | 0 | 1 | 4 |
| fees | 386 | 76 | 302 | 0 | 8 | 0 |
| vaults | 260 | 189 | 70 | 0 | 0 | 1 |
| Total | 8745 | 2056 | 6561 | 7 | 28 | 93 |

The graph excludes 19 partial registrations. The log shows reachable
unassigned FDEs per component after direct branches, adding addresses
and pointer/table edges, then uncertain table tails. Their union is
3,185. Shared sources, placed comparisons, aliases, indirect dispatch
and ownership outside this set remain unresolved. No gate change.
Next test whether the visitor and its tree drop can agree in the
same build while preserving the two typed call operands.

Linux x86-64, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
Run at repository root with the pinned Git history. Neither the
compiled objects nor the captured node are executed.

```sh
p=research/work-items/RE-001-node115-l1-settled-fields
bash "$p/build.sh"
bash research/work-items/RE-001-node115-l1-history-asset/build.sh
python3 "$p/specs.py" >work/specs.log
cmp "$p/offline.log" work/specs.log
python3 "$p/tree.py" >work/spec-tree.log
cmp "$p/tree.log" work/spec-tree.log
python3 "$p/links.py" >work/spec-links.log
cmp "$p/links.log" work/spec-links.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_specs.py"
make catalogue
python3 tools/byte_window_overlaps.py
make fde-index
python3 -m pytest -q tests/test_component_denominators_115.py tests/test_exchange_mapped_inventory_115.py tests/test_identity_readiness_115.py tests/test_assets_mapped_inventory_115.py
make verify catalogue-check reproduce
```
