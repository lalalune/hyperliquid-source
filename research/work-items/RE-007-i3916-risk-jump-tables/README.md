# RE-007 #3916 · Jump tables read by risk code windows

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses, exclusive ends.

Ten `.rodata` jump tables are addressed only by registered risk code windows and were not covered
by any data window on main (checked 2026-12-23 against origin/main). Each is rebuilt by its consumer's own packet.

| Table | Cells | Bytes | Consumer | Consumer packet |
|---|---:|---:|---|---|
| 0x7cf4cc..0x7cf4e0 | 5 | 20 | 0x448b800 position margin summary | RE-007-node115-position-summary |
| 0x5e9ca8..0x5e9cc8 | 8 | 32 | 0x22e3b60 OracleKind Deserialize (serde_json) | RE-001-i3925-p01-unit-enum-json |
| 0x5cffe8..0x5d00b0 | 50 | 200 | 0x1e5b990 UserState JSON reader | RE-007-node115-user-state-json |
| 0x7c0820..0x7c085c | 15 | 60 | 0x406a900 spot clearinghouse JSON reader | RE-007-risk-spot-clearinghouse-json |
| 0x521df0..0x5227fc | 643 | 2,572 | 0x1a212f0 perp clearinghouse UserState reader (rmp_serde any_inner) | RE-002-node115-config-median-user-state-readers |
| 0x87cccc..0x87d6d8 | 643 | 2,572 | 0x4a426f0, second copy of the same reader | same |
| 0x4d6fa8..0x4d7714 | 475 | 1,900 | 0x1929ae0 rmp_serde any_inner reader of the owned-tree packet | RE-009-node115-owned-tree-map-readers |
| 0x8be06c..0x8be7d8 | 475 | 1,900 | 0x4b21510, second copy of the same reader | same |
| 0x5d16f4..0x5d171c | 10 | 40 | 0x1f228c0 FundingTracker JSON reader (first band) | RE-004-node115-funding-tracker-json-reader |
| 0x7c1198..0x7c11c0 | 10 | 40 | 0x40d5a00 FundingTracker JSON reader (second band) | same |

The two rmp_serde readers each address several switch tables that the compiler emitted as one `.rodata`
input section (one `lea` to its start, the others to later cells). One data window covers the whole
section; every inner `lea` of the #115 consumer was checked to address the same cell as in the object.
The two copies of each reader pair with the same compiled function.

## Method

[jt.py](jt.py) finds the consumer function in the compiled object and takes each complete `.rodata` input
section whose cells are all `R_X86_64_PC32` relocations against that function. The case offset of a
cell is its addend minus the cell offset. The #115 table is the one the same `lea` of the #115 consumer
addresses. A table pairs when the cell count, every case offset and the `lea` offset agree. The cells
at the #115 addresses are then computed from the compiled case offsets ([placed.bin](placed.bin)).

Observed ([offline.log](offline.log)): 10 of 10 tables pair, 9,336 B, and all ten consumer bodies have 0 bytes
differing outside relocation fields. The cell values are PC-relative to the table, so placing them
uses the #115 table and consumer addresses; the case offsets themselves come from the compiled object.

Not covered here: the 4-cell table 0x641f68 of 0x2edeef0, whose packet places relocations but has no compiled body; other risk data referents (formatted-message templates, shared `.data.rel.ro` string
records) that remain unregistered.

## Reproduce

Run from the repository root. `python3 jt.py OBJDIR` needs the objects built by the commands in
offline.log; `python3 jt.py` without objects checks placed.bin against #115, records.json and the shard.
