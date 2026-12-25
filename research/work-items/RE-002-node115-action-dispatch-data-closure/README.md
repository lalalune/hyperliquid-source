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

699 windows, 147 distinct data addresses, all inside a partition object. 147 objects, 8,153 B; 173 B are marked equal
to a build. The 56 objects used only by action-dispatch ("exclusive", 4,386 B) have 0 B marked equal.
(Refresh of 2026-12-24; the first run had 663 windows and 109 objects / 7,109 B. The 36 windows registered since add
38 objects, all shared by the partition owner column, so the exclusive set is unchanged.)

| Kind | Used by | Objects | Bytes | Equal bytes |
| --- | --- | ---: | ---: | ---: |
| Rust vtable | shared | 3 | 104 | 0 |
| binary data, referenced | exclusive | 2 | 24 | 0 |
| binary data, referenced | shared | 5 | 209 | 0 |
| constant loaded by code | exclusive | 25 | 400 | 0 |
| constant loaded by code | shared | 28 | 380 | 64 |
| jump table | exclusive | 22 | 3,692 | 0 |
| jump table | shared | 6 | 1,900 | 0 |
| panic location | shared | 13 | 312 | 96 |
| relative string table | exclusive | 1 | 8 | 0 |
| string slices | shared | 17 | 544 | 0 |
| text, length from a slice | shared | 2 | 8 | 8 |
| text, referenced | exclusive | 6 | 262 | 0 |
| text, referenced | shared | 17 | 310 | 5 |

Thirteen jump tables are 368 B: 92 entries of 4 B, one per action variant, read by the per-action selectors and
routers. Eight carry the partition owner action-dispatch; the other five (0x60a1f0, 0x914eb8, 0x915028, 0x915b34, 0x915ca4,
the 1,840 shared bytes above) carry the partition owner
"(uncompared function)" although a registered action-dispatch window reads them now; the partition predates those windows.

## Jump tables already compared with a compiled object

[jumptables.py](jumptables.py) turns each table's cells into block offsets from the start of the reading function and
looks for the same list in committed compiled-object outputs of the packets below (and those added in run 5, listed after the result):
[RE-010-node115-dispatch-switches](../RE-010-node115-dispatch-switches/README.md) (arms.tsv, only routers whose compiled
extent equals the target), [RE-010-node115-vote-event-handlers](../RE-010-node115-vote-event-handlers/README.md)
(records.json data tables), [RE-010-node115-inner-dispatch](../RE-010-node115-inner-dispatch/README.md) (arm_offsets),
[RE-010-node115-key-selector](../RE-010-node115-key-selector/README.md) and
[RE-010-node115-special-addresses](../RE-010-node115-special-addresses/README.md) (source_table_offsets) and
[RE-010-node115-admission-freeze](../RE-010-node115-admission-freeze/README.md) (table_relocations, cell = addend - offset). Each of those
lists comes from the .rodata relocations of the packet's compiled object. Result in [jump-tables.tsv](jump-tables.tsv):

- 28 jump tables, 5,592 B. All 28 equal a compiled table in every cell. Added 2026-12-24: the 15-cell FActionSuccess
  table 0x914de4 of the line serializer 0x4d8e0a0, from RE-001-i3906-line-serializer-targets (ROLES_SOURCES: its
  verify_lines.table() requires every .rodata relocation addend of the compiled offset array to equal the SUCCESS_TABLE
  offsets in roles.py, read here with ast). The first 27: the 92-cell tables 0x609f00
  (central router), 0x60a360 (direct router), 0x927b08 (timed router 0x55f99b0), 0x927c78 (timed router 0x55faa80,
  +0xb70 layout build), 0x60a080 (key selector 0x2bdb5b0), 0x60a1f0 (low group router 0x2bdb920), 0x79afb0 (classifier
  0x36c30f0), 0x914eb8 / 0x915028 (nested group routers 0x4d90ba0 / 0x4d90d40), 0x92688c / 0x92671c (timed / recording
  outer routers 0x54a3a00 / 0x54a2f90) and 0x915b34 / 0x915ca4 (nested key routers 0x4e0fd10 / 0x4e10080); the 30-cell
  table 0x7c7548 (special_keys 0x4200a50); the 5-cell tables 0x60a730 (freeze admission 0x2c202b0), 0x60a744 (user-class
  admission 0x2c206b0), 0x926b2c (freeze 0x5551140) and 0x926b40 / 0x926b54 (user-class 0x5551540 / 0x5551920); the
  4-cell venue tables 0x5f270c, 0x9386b8, 0x9386c8 (0x2668210, 0x59f6fa0, 0x59f7180); and the 24-cell event drop
  tables 0x60b434, 0x7bf998, 0x91d8dc, 0x9282d0, 0x93d6c0.
- Sources added in run 5 of the lead: admission-user-class table_relocations; timed-recording-routers-and-admission
  compiled_table_offsets (that packet now keeps the cells read from its compiled objects' .rodata relocations instead of
  only a count); low-group-router compiled_table_hex (decoded against relocations[0].compiled_destination and
  compiled_start, as its decode_table()); and three lists kept without a reader start, bound to the reader their own
  verifier checks them against (FIXED_SOURCES in jumptables.py): dispatch-admission classifier_rust_offsets (0x36c30f0),
  nested-group-selection tables.timed / tables.recording compiled_offsets (0x4d90ba0 / 0x4d90d40) and
  timed-router-second-instance rebuild.json shifted.jumps (0x55faa80).
- No committed compiled list of the right length differs from the target.
- Two sources keep target cells rather than compiled ones, and count only because their own verifier requires the
  target cells to equal the compiled object's .rodata relocation arms: venue-name-handlers copies[].relocations[].arms
  (verify.py: target_arms == arms) and recording-key-pair census.json table_words (routers.py: entries == start + jump
  - table for the compile_nested() jumps). ARMS_SOURCES and WORDS_SOURCES in jumptables.py.

## Other data objects compared with compiled bytes

[datacmp.py](datacmp.py) does the same for the 82 objects that are not jump tables (1,577 B; 34 / 694 B used only by
action-dispatch). An object counts when a byte string kept by a committed packet covers its whole extent, equals the
target bytes here, and that packet's own verifier requires the string to equal its compiled object's data (sources in
the datacmp.py docstring: venue-name-handlers literals, special-addresses first_16 keys, the batch-and-link-handlers
linked text at 0x937c0d, the trailing-stop-handler formatter table at 0x458ca8). Result in
[data-compared.tsv](data-compared.tsv):

- Used only by action-dispatch: all 34 objects, 694 B, equal compiled bytes: 21 special-address key
  constants 0x7c8803..0x7c89a7 (16 B each), 6 venue messages (0x5f3d49 / 0x5f3d7b / 0x5f3d9f and 0x93a17d / 0x93a1af /
  0x93a1d3), the linked text 0x937c0d / 0x937c1d, the formatter table 0x458ca8, 0x451050, and the two reassess
  literals 0x5ff7b8 / 0x924f14 (12 B each, 1a 40 f6 00 then zeros) read by the direct / timed routers.
- All 119 (2026-12-24 refresh; 82 before): 40 objects, 790 B. No kept string differs from the target.
- The reassess literals come from RE-010-node115-dispatch-switches: its verify.py requires the compiled
  .rodata..Lanon section that the router's reassess_data relocation names to equal pack('<III', 0xf6401a, 0, 0)
  ('wrong literal') and the 12 target bytes at that relocation's target_va to equal the same value ('reassess data
  differs'). datacmp.py checks that both requirements are still in that verifier and takes the addresses from its
  records.json. An earlier version of this README said dispatch-switches compared only the target bytes; that was wrong.

Together with the 22 exclusive jump tables (3,692 B), all 56 exclusive objects, 4,386 B, equal compiled data.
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
    python3 research/work-items/RE-002-node115-action-dispatch-data-closure/datacmp.py         # check data-compared.tsv
    python3 -m unittest tests/test_action_dispatch_data_closure_115.py

[offline.log](offline.log) holds every run.
