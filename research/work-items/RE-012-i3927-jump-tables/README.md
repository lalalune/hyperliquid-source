# RE-012 #3927: 26 jump tables of compared node-runtime functions

- Issue: #3927 (node-runtime), data part of the identity gate
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run
- Claim status: observation, re-derived from the target by `tables.py --verify`
- Scope included: tables of 13 functions whose bodies are registered and equal outside relocation fields
- Scope excluded: tables of functions that are not compared, and those under "What is left"

## Result

The comparison of a function hides its jump tables: the `lea` of a table is a relocation field, and no window held the cells. So two
functions with the same code but with two cases exchanged were equal. 26 such tables (574 cells, 2,296 bytes of `.rodata`) are equal
too. They are registered in `research/data-windows/fp-node-runtime-jump-tables.json`.

| Function | Tables | Bytes | Case offsets from |
| --- | ---: | ---: | --- |
| `0x14aaab0` alert state reader | 3 | 1,872 | build of [RE-008-alt-state-type-decoders](../RE-008-alt-state-type-decoders/README.md) |
| `0x15794e0`, `0x157bf20`, `0x4e26290`, `0x4e27560`, `0x4e28be0` artifact readers | 5 | 96 | records of [RE-008-node115-artifact-map-readers](../RE-008-node115-artifact-map-readers/README.md) |
| `0x2ae27c0` EVM page loop | 2 | 40 | records of [RE-012-node115-evm-kvs-page-loop](../RE-012-node115-evm-kvs-page-loop/README.md) |
| `0x2afae20` node port accept loop | 7 | 120 | records of [RE-012-i3912-node-port-accept](../RE-012-i3912-node-port-accept/README.md) |
| `0x5a645e0` peer rejection | 2 | 32 | records of [RE-012-node115-node-runtime-rejection-poll](../RE-012-node115-node-runtime-rejection-poll/README.md) |
| `0x5a820d0` peer view task | 3 | 48 | records of [wave 39](../RE-012-i3927-node-runtime-dec24-wave39/README.md) |
| `0x5a897e0` | 2 | 32 | records of [wave 41](../RE-012-i3927-node-runtime-dec24-wave41/README.md) |
| `0x5aaa810`, `0x5aaac40` wire readers | 2 | 56 | build of [RE-005-node115-m-serialization-a](../RE-005-node115-m-serialization-a/README.md) |

## Method

A cell is the address of the case less the address of the table. The case is an offset into the compiled function. The packet of the
function recorded it (21 tables), or two builds of this change gave it (5 tables), read by the tool of
[RE-012-node115-node-runtime-jump-tables](../RE-012-node115-node-runtime-jump-tables/README.md). That packet had compared the 5 before and
registered nothing. The address of the function is that of its window, the address of the table comes from the `lea`.

## What is left

16 tables of 8 functions with a window have no cases from a compiler here:

- `0x603058`, `0x603068`, `0x603078`, `0x60308c`, `0x60309c` and `0x607308`, `0x607318`, `0x607328`, `0x60733c`, `0x60734c` of the
  listener bind polls `0x2a64130` and `0x2b905a0`. The rebuilt bodies of these have another length, so they are not matched.
- `0x616608`, `0x938ee8`, `0x939ed4`, `0x9287d4`, `0x92882c`, `0x939be8`, one each of `0x2e464f0`, `0x5a2d540`, `0x5aaa0c0`, `0x564a710`,
  `0x564ad60` and `0x5a8a880`. Their packets keep no build.

## What this does not show

- The table addresses are read from #115. Equal are the offsets, their number and their order, not the placement.
- The two tables of `0x5a645e0` rest on the recorded compiler output. Its packet says that the sources have changed since.
- No function window, owner or gate changes.

## Reproduce

```sh
P=research/work-items/RE-012-i3927-jump-tables
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/tables.py --verify
python3 -m unittest tests.test_node_runtime_jump_table_windows_115
```

`--verify` also moves each of the 574 cases by one byte and refuses all of them. The builds for `--collect work/b/misc-alerts work/b/msa`
are those of the older packet: `build.sh misc` of RE-008 with 16 codegen units, and `rustc` on `wire.rs`. [offline.log](offline.log) has the output.
