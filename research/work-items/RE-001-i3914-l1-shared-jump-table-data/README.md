RE-001 #3914 · Jump tables read by l1-shared code windows
=========================================================

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses.

Claim (partial for the module data): twenty-four `.rodata` jump-table sections, 12,312 B, are addressed only by registered
l1-shared code windows, were not covered by any data window on main (checked 2026-12-23), and equal the cells computed
from the case offsets of the compiled consumer. They are registered as 24 data windows in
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
| 0x4aa480..0x4aa8a8 | 266 | 1,064 | 0x17f5f80 RawSignatureTracker rmp_serde reader | RE-008-node115-vendored-p02-decoders |
| 0x653994..0x653dbc | 266 | 1,064 | 0x2f7b110, same compiled reader | same |
| 0x7efee4..0x7f030c | 266 | 1,064 | 0x47cbfd0, same compiled reader | same |
| 0x7bfd64..0x7bfd78 | 5 | 20 | 0x3fe4f20 VoteTrackerInner serde_json deserialize_struct (u64 key) | RE-001-node115-foundation-p07-json-second-band-b |
| 0x7c153c..0x7c1550 | 5 | 20 | 0x40f88e0 VoteTrackerInner serde_json deserialize_struct (UserNonce, Hash32) | RE-001-node115-foundation-p07-json-second-band |
| 0x5d0e1c..0x5d0e64 | 18 | 72 | 0x1ed1180 AgentTracker serde_json reader | RE-001-json-agent-1ed1180 (owned build) |
| 0x7c0e9c..0x7c0ee4 | 18 | 72 | 0x40b9cd0 AgentTracker serde_json reader, second build | RE-001-json-agent-1ed1180 (trialselc build, replay names renamed) |
| 0x7c0a90..0x7c0b08 | 30 | 120 | 0x4084aa0 serde_json deserialize_struct (trading state reader, Band 2) | RE-010-alt-trading-state-json-decoders (`--features alt_trading_json_decode/second`) |
| 0x5d196c..0x5d1980 | 5 | 20 | 0x1f48870 RawSignatureTracker serde_json reader (first copy), dependency vendored-crates | RE-010-node115-signature-tracker-json |
| 0x7bf520..0x7bf534 | 5 | 20 | 0x3f82010 RawSignatureTracker serde_json reader (second copy), dependency vendored-crates | RE-010-node115-signature-tracker-json |
| 0x7bf50c..0x7bf520 | 5 | 20 | 0x3f80c30 RawSignatureTracker serde_json reader (second copy), dependency vendored-crates | RE-010-node115-signature-tracker-json |
| 0x7bf5b8..0x7bf5cc | 5 | 20 | 0x3f83c50 RawSignatureTracker serde_json reader (second copy), dependency vendored-crates | RE-010-node115-signature-tracker-json |
| 0x7bf5cc..0x7bf5e0 | 5 | 20 | 0x3f84de0 RawSignatureTracker serde_json reader (second copy), dependency vendored-crates | RE-010-node115-signature-tracker-json |
| 0x7bf5e0..0x7bf5f4 | 5 | 20 | 0x3f86a60 RawSignatureTracker serde_json reader (second copy), dependency vendored-crates | RE-010-node115-signature-tracker-json |

The six RawSignatureTracker reader tables (added 2026-12-24) take the `dependency: vendored-crates` tag of their
consumer windows (the RE-010 packet counts none of those readers as first-party source), so they are not first-party
data credit. [uncovered.py](uncovered.py) lists the tables addressed by registered l1-shared code windows that no data
window covers: 10 of 251 before this addition, 4 after (0x797c7c of the linked pending-tree probe 0x35c0cf0, and three of
0x5378220, whose candidate packet does not reach the #115 extent). `jt.py OBJDIR --only A,B` rebuild-compares only the
named consumers and keeps the recorded rows of the others, after checking them against #115 again.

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
link their code), so that the relocatable objects are kept, and the p07 JSON build adds v0 mangling so that the
instance is named (its census pairs by body); the recipes in consumers.json say so. Owners are the registry components
of the consumer windows (all l1-shared; only the six RawSignatureTracker JSON readers carry a dependency tag, vendored-crates); if a consumer moves, its table should move with it.

Observed ([offline.log](offline.log)): 24 of 24 tables pair. Twenty-two consumer bodies have 0 bytes differing outside relocation fields; 0x1ed1180 has 2,
the linker relaxation of a GOTTPOFF load to `mov rbx, -1104` at 0x1ed22b0 that its packet already records (an
object cannot hold the relaxed form), and 0x40b9cd0 has 10, the five such relaxations its packet records. Control (test): changing one case offset makes the placed cells differ from #115.

Not covered: a registry scan on 2026-12-23 found no other uncovered jump table of an l1-shared code window that
the scanner of RE-001-i3914-l1-shared-data-surface can decode; five l1-shared windows (0x1ee08e0, 0x4084aa0,
0x526c4b0, 0x1ed1180, 0x40b9cd0) hoist the table address into a register before the loop, so that scanner does not
find it; jt.py reads it from the object relocation instead. 0x1ed1180, 0x40b9cd0 and 0x4084aa0 are done here. The
tables of the other two RE-010-alt-trading-state-json-decoders readers, 0x1ee08e0 and 0x526c4b0 (0x5d0f14 and 0x920118),
pair too but are registered as node115-rust-dispatch-* windows of another packet, so they are not registered here.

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

0x40b9cd0 (added 2026-12-24)
----------------------------

Its packet builds this reader as `trialselc` with `-cgscc-inline-replay=inline.txt`. That file names functions by
v0 symbols, and v0 symbols carry crate hashes that depend on the tree the dependencies were built in: in a build in
this checkout the replay matched nothing and the reader came out at 11,707 B, against 11,895 B in #115 (logged).
[replay_names.py](replay_names.py) renames each of the 21 symbols of inline.txt to the one local symbol with the
same hash-free demangled name (rustfilt; ties broken by the instantiating crate) and fails if any has no unique match;
it changes no inline decision. [trialsel_local.sh](trialsel_local.sh) runs it and repeats the trialselc build with the
renamed file. That build gives the 11,895 B reader, whose 18-cell table pairs with 0x7c0e9c..0x7c0ee4. The table was
not covered by any data window on main (checked 2026-12-24 at the commit in offline.log).

0x4084aa0 (added 2026-12-24)
----------------------------

The 4,055 B reader exists only in the Band 2 build of RE-010-alt-trading-state-json-decoders (its offline.log: Band 2 is
`--features alt_trading_json_decode/second`). The default build has the 3,996 B reader of 0x1ee08e0 and 0x526c4b0 and no
4,055 B function (logged). Built with legacy mangling as that packet did, plus `-C save-temps`; the 30-cell table pairs
with 0x7c0a90..0x7c0b08 and the consumer has 0 bytes differing outside relocation fields.
