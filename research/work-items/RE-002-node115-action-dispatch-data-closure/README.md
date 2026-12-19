# RE-002: data objects reached by the registered action-dispatch windows (node 115)

- Component: action-dispatch. Issues: #3924 (gate item: data and jump tables), #11363 (data sections).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only.
- Claim status: measurement. It maps references; it compares nothing and registers nothing.

## Method

[data.py](data.py) decodes every first-party action-dispatch window (component action-dispatch, no dependency tag) with
Capstone and keeps each RIP-relative memory operand, LEA included, whose address lies in .rodata, .data.rel.ro or .data.
Each address is mapped to its object in the [RE-002 partition](../RE-002-node115-data-objects/README.md)
(objects.tsv.xz). The window list is pinned in [projection.tsv](projection.tsv) with the digest of every shard it came from,
and the partition rows in [data-projection.tsv](data-projection.tsv) with the digest of objects.tsv.xz. Without
--refresh the script checks that [data-refs.tsv](data-refs.tsv) and [data-summary.json](data-summary.json) equal a fresh run.
GOT slots (2,178 operands) are not data objects and are left out.

## Observations

663 windows, 109 distinct data addresses, all inside a partition object. 109 objects, 7,109 B; 164 B are marked equal
to a build. The 56 objects used only by action-dispatch ("exclusive", 4,386 B) have 0 B marked equal.

| Kind | Used by | Objects | Bytes | Equal bytes |
| --- | --- | ---: | ---: | ---: |
| Rust vtable | shared | 2 | 72 | 0 |
| binary data, referenced | exclusive | 2 | 24 | 0 |
| constant loaded by code | exclusive | 25 | 400 | 0 |
| constant loaded by code | shared | 25 | 356 | 64 |
| jump table | exclusive | 22 | 3,692 | 0 |
| jump table | shared | 5 | 1,840 | 0 |
| panic location | shared | 9 | 216 | 96 |
| relative string table | exclusive | 1 | 8 | 0 |
| text, length from a slice | shared | 1 | 4 | 4 |
| text, referenced | exclusive | 6 | 262 | 0 |
| text, referenced | shared | 11 | 235 | 0 |

Thirteen jump tables are 368 B: 92 entries of 4 B, one per action variant, read by the per-action selectors and
routers. Eight carry the partition owner action-dispatch; the other five (0x60a1f0, 0x914eb8, 0x915028, 0x915b34, 0x915ca4,
the 1,840 shared bytes above) carry the partition owner
"(uncompared function)" although a registered action-dispatch window reads them now; the partition predates those windows.

## Jump tables already compared with a compiled object

[jumptables.py](jumptables.py) turns each table's cells into block offsets from the start of the reading function and
looks for the same list in committed compiled-object outputs of six packets:
[RE-010-node115-dispatch-switches](../RE-010-node115-dispatch-switches/README.md) (arms.tsv, only routers whose compiled
extent equals the target), [RE-010-node115-vote-event-handlers](../RE-010-node115-vote-event-handlers/README.md)
(records.json data tables), [RE-010-node115-inner-dispatch](../RE-010-node115-inner-dispatch/README.md) (arm_offsets),
[RE-010-node115-key-selector](../RE-010-node115-key-selector/README.md) and
[RE-010-node115-special-addresses](../RE-010-node115-special-addresses/README.md) (source_table_offsets) and
[RE-010-node115-admission-freeze](../RE-010-node115-admission-freeze/README.md) (table_relocations, cell = addend - offset). Each of those
lists comes from the .rodata relocations of the packet's compiled object. Result in [jump-tables.tsv](jump-tables.tsv):

- 27 jump tables, 5,532 B. 11 tables, 2,092 B, equal a compiled table in every cell: the four 92-cell tables 0x609f00
  (central router), 0x60a360 (direct router), 0x927b08 (timed router) and 0x60a080 (key selector 0x2bdb5b0), the 30-cell
  table 0x7c7548 (special_keys 0x4200a50), the 5-cell table 0x60a730 (freeze admission 0x2c202b0) and the 24-cell event drop tables 0x60b434, 0x7bf998, 0x91d8dc, 0x9282d0, 0x93d6c0.
- No committed compiled list of the right length differs from the target.
- The other 16 tables (3,440 B) have no committed compiled cells found by this scan. They are not shown to differ: some
  packets check them without keeping the cells (for example table_arms_verified in
  RE-010-node115-timed-recording-routers-and-admission).

These comparisons are not reflected in the RE-002 partition's equal column, which is why the summary above shows 0.

## Inference

The 0 equal bytes for exclusive objects follow from the partition's inputs: its [harnesses.txt](../RE-002-node115-data-objects/harnesses.txt)
lists no action-dispatch harness, so no compiled action-dispatch object is compared with these tables and constants.

## Next step

Add the action-dispatch harnesses whose functions are already matched (for example the wrapped-action caller and
timed/recording wrapper harnesses) to the RE-002 comparison, then rerun this script with --refresh.

## Reproduce

    python3 research/work-items/RE-002-node115-action-dispatch-data-closure/data.py            # check against pinned inputs
    python3 research/work-items/RE-002-node115-action-dispatch-data-closure/data.py --refresh  # re-read registry and partition
    python3 research/work-items/RE-002-node115-action-dispatch-data-closure/jumptables.py      # check jump-tables.tsv
    python3 -m unittest tests/test_action_dispatch_data_closure_115.py

[offline.log](offline.log) holds every run.
