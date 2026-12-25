# Default TemplateRole names in two pretty JSON writers

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Parent r call | Writer | side_names | parent |
|---|---|---|---|
| 0x4490834 | 0x4490a70 | 0x7d1d9a | 0x7d0af0 |
| 0x547c324 | 0x547cd90 | 0x9299ac | 0x9299b6 |

Run `python3 research/work-items/RE-007-i3920-role-default/verify.py`
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Remove the camelCase renames from the
[template probe](../RE-010-dex-role/role.rs) in a temporary copy of
the [registry harness](../RE-007-node115-dex-registry-identity-batch-10/harness/).
Use serde_json 1.0.152, the [tracker allocator](../RE-006-i3915-tracker-writers/probe.rs)
and 24 library codegen units. Build offline without linking.

The control at 0x44be0a0 misses +255 because sideNames has nine
bytes. Check all ten bytes of side_names and the capitalized
Question, StandaloneOutcome and QuestionOutcome variants against
the object and target. Bind the panic text, serde_json/src/ser.rs
747:42, dynamic panic slot and each helper call. Only these two
writers count. The Rust type name comes from the model.

800/920 raw, 792/792 fixed. Check 32 placements and a one-bit
mutation at every offset.

Owner: `exchange`. `TemplateRole` is an exchange type in RE-001 type-owners.tsv (reviewed), and its
visit_bytes readers 0x25d3a80, 0x44647c0 and 0x54797f0 are registered under exchange. The two writers were
registered under dex-registry until 2026-12-23; the move is recorded in RE-001 moved-windows.tsv.
