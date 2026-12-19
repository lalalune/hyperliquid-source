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

## Inference

The 0 equal bytes for exclusive objects follow from the partition's inputs: its [harnesses.txt](../RE-002-node115-data-objects/harnesses.txt)
lists no action-dispatch harness, so no compiled action-dispatch object is compared with these tables and constants.

## Next step

Add the action-dispatch harnesses whose functions are already matched (for example the wrapped-action caller and
timed/recording wrapper harnesses) to the RE-002 comparison, then rerun this script with --refresh.

## Reproduce

    python3 research/work-items/RE-002-node115-action-dispatch-data-closure/data.py            # check against pinned inputs
    python3 research/work-items/RE-002-node115-action-dispatch-data-closure/data.py --refresh  # re-read registry and partition
    python3 -m unittest tests/test_action_dispatch_data_closure_115.py

[offline.log](offline.log) holds both runs.
