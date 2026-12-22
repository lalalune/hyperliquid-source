# RE-012 · jump tables of two node-runtime RE-008 decoders equal a build (issue #3927)

- Component: node-runtime. Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node is read, never run.
- Status: **partial**. 8 data objects (3,832 B of `.rodata` jump tables) that only node-runtime code uses now
  compare equal to a build. No window is registered and no gate is changed.

## Method

`jumptables.py` takes the node-runtime windows of `RE-008-alt-state-type-decoders` that use jump tables, finds each
registered body (by `body_sha256`) in the post-ThinLTO objects of its own build (`build.sh` of that packet), and reads
every relocation field that points into a `.rodata` section with relocations. The compiled cells give, for each
offset in the table, the arm offset from the function start (the RE-007 `extract.py` rule; its ELF reader is reused).
The node table address is read from the node operand (P + 4 + rel32). A table is equal when every node cell
`int32[T + offset] + T` equals window start + compiled arm offset. Covered bytes are mapped onto the data objects of
`RE-012-node115-node-runtime-data-inventory`.

## Result (offline.log, tables.json)

| Window | Build | Tables | Objects wholly equal | Bytes |
| --- | --- | ---: | ---: | ---: |
| 0x14aeeb0 | misc-alerts | 3 | 0x45fad0, 0x45fe54, 0x45fe9c | 1,872 |
| 0x48c7510 | rmp-full | 5 | 0x80d3d8, 0x80d75c, 0x80d7a4, 0x80db28, 0x80db70 | 1,960 |
| 0x14aaab0 | misc-alerts | - | body not found (see below) | 0 |

All 8 objects are exclusive to node-runtime and were open (0 B equal) in the data inventory. No cell differs.

## Observations, inferences, unknowns

- Observation (negative): on this Linux host at the commit in offline.log, the registered body of window
  `alt-state-type-14aaab0` (6,076 B) is not produced by `build.sh misc ... --features alerts`; RE-008
  `census.py --verify misc-alerts=...` stops with `build misc-alerts does not reproduce 0x14aaab0`. Two more clean
  builds gave the same. The packet's own offline.log records a Linux-host verification of all 66 windows on
  2026-12-17, and no harness or vendored dependency path changed since. Its two jump tables (0x45e084, 0x45e450,
  1,800 B) stay open here. Every other RE-008 window of the three builds tried reproduced.
- Inference: a cell run continues into the following tables of the same function (the compiled section holds them
  contiguously), so one field can cover several objects; the byte count is the union, not a sum.
- Unknown: why 0x14aaab0 no longer reproduces (crate registry contents on the build host are a candidate).

## Reproduce

    P=research/work-items/RE-008-alt-state-type-decoders
    $P/build.sh misc work/b/misc-alerts --features alerts
    $P/build.sh state work/b/rmp-full --features full
    D=x86_64-unknown-linux-gnu/release/deps
    python3 research/work-items/RE-012-node115-node-runtime-jump-tables/jumptables.py misc-alerts=work/b/misc-alerts/$D rmp-full=work/b/rmp-full/$D

Test: `tests/test_node_runtime_jump_tables_115.py` checks tables.json against the node bytes without a build.
