RE-001 #3914 · Jump tables read by l1-shared code windows
=========================================================

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses.

Claim (partial for the module data): ten `.rodata` jump-table sections, 8,696 B, are addressed only by registered
l1-shared code windows, were not covered by any data window on main (checked 2026-12-23), and equal the cells computed
from the case offsets of the compiled consumer. They are registered as 10 data windows in
`research/data-windows/fp-l1-shared-jump-tables.json`. No code window and no gate change.

| Table | Cells | Bytes | Consumer | Consumer packet |
|---|---:|---:|---|---|
| 0x534534..0x534d04 | 492 | 1,968 | 0x1a59020 AgentTracker rmp_serde reader | RE-001-agent-seq-180fd00 |
| 0x53547c..0x535bcc | 468 | 1,872 | 0x1a5d780 Hyperliquidity rmp_serde reader | RE-001-hyperliquidity-1a5d780 |
| 0x677764..0x677eb4 | 468 | 1,872 | 0x3090750, copy of 0x1a5d780 (node115-dcopy) | same |
| 0x872588..0x872cd8 | 468 | 1,872 | 0x4a22f10, copy of 0x1a5d780 (node115-dcopy) | same |
| 0x7d92d4..0x7d92e4 | 4 | 16 | 0x46f3fc0 ChainExt::chain_config | RE-010-node115-action-logic-byte-matches (std_logic) |
| 0x466d40..0x466d50 | 4 | 16 | 0x1553730 NodeRole Display::fmt | RE-007-node115-stream-e2-logic-byte-matches |
| 0x466ca8..0x466d00 | 22 | 88 | 0x1543ce0 NodeRole JSON visit_str | same |
| 0x935158..0x9351b0 | 22 | 88 | 0x57c3c90 NodeRole JSON visit_str (second copy) | same |
| 0x935244..0x935408 | 113 | 452 | 0x57d5580 vote deque locate closure | RE-001-agent-vote-57d5580 |
| 0x5ee50c..0x5ee6d0 | 113 | 452 | 0x24a8b30, copy of 0x57d5580 (node115-xcopy) | same |

Each consumer addresses several switch tables that the compiler emitted as one `.rodata` input section: one `lea` to
its start and others (4 for the AgentTracker reader, 2 for each Hyperliquidity reader) to later cells. One data window
covers the whole section, and every inner `lea` of the #115 consumer addresses the same cell as in the object.

Method
------

[jt.py](jt.py) is the script of [RE-007-i3916-risk-jump-tables](../RE-007-i3916-risk-jump-tables/README.md) with the
component, issue and shard name changed. It finds the consumer symbol in the object built by the consumer packet,
takes each complete `.rodata` input section whose cells are all `R_X86_64_PC32` relocations against that function,
and reads the case offset of a cell as its addend minus the cell offset. A table pairs when the cell count, every case
offset and the `lea` offsets agree. Cells are PC-relative to the table, so [placed.bin](placed.bin) places the compiled
case offsets at the #115 table and consumer addresses; the case offsets themselves come from the compiled object.
The copies pair with the same compiled function as their source. The four small tables were compared before, arms
only and without registration, by [RE-001-i3914-l1-shared-jump-tables](../RE-001-i3914-l1-shared-jump-tables/README.md).
Two builds differ from their packet recipe only by an added `-C save-temps` (std_logic and the vote probe, which
link their code), so that the relocatable objects are kept; the recipes in consumers.json say so.

Observed ([offline.log](offline.log)): 10 of 10 tables pair, and the ten consumer bodies have 0 bytes differing outside
relocation fields. Control (test): changing one case offset makes the placed cells differ from #115.

Not covered: the jump tables of consumers 0x17f5f80, 0x2f7b110, 0x47cbfd0 (RE-008-node115-vendored-p02-decoders),
0x3fe4f20 and 0x40f88e0 (foundation p07 JSON bands), which a registry scan on 2026-12-23 found uncovered; they need
their consumer objects.

Reproduce
---------

Without objects, `jt.py` checks the placed cells against #115, records.json and the shard:

```sh
P=research/work-items/RE-001-i3914-l1-shared-jump-table-data
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/jt.py
python3 tools/run_tests.py --only tests/test_l1_shared_jump_table_data_115.py
```

With objects: run the `build` recipe of each entry in [consumers.json](consumers.json) (NAME is a fresh name under
work/, OBJDIR a fresh directory), then `python3 $P/jt.py OBJDIR` (`--write` regenerates records, placed.bin and shard).
