# RE-002 #3929 · tokio task harness in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation; credit is `vendored-crates`. Question:
which of the repeated task functions are tokio's generic harness, and for
which future and output sizes?

## Evidence

The panic lines recorded for tokio in #115 all fit release 1.53.1. Allocation
sizes and the waker offset in the target give the size of each task stage.
`src/` spawns stand-in futures and blocking closures of those sizes with
eleven output types, as hand-written futures (`structs`) or async blocks
(`blocks`). It builds tokio 1.53.1 from `src/net-utils/vendor`.

| Function | FDEs | Extent | Raw-equal |
|---|---:|---:|---:|
| `raw::poll` | 34 | 46,910 | 39,915 |
| `Harness::complete` | 45 | 35,225 | 29,726 |
| `raw::drop_join_handle_slow` | 45 | 22,330 | 19,211 |
| `raw::shutdown` | 36 | 11,868 | 10,150 |
| `cancel_task` | 6 | 3,221 | 2,628 |
| drop glue naming tokio types | 6 | 1,654 | 1,367 |
| `Harness::try_read_output` | 2 | 758 | 688 |
| Total | 174 | 121,966 | 103,685 |

The 174 complete FDEs come from 129 compiled shapes: 132 from `structs` with
tokio in two codegen units, 36 from `blocks` with 16 units and 6 from `blocks`
with two. All differences lie in four-byte relocation fields and in 57
initial-exec thread-local loads, whose linker rewrite is checked exactly under
the name `gottpoff-ie-le`. No destination is claimed. Twelve matches with
probe or plain sysroot symbols were rejected.

121 FDEs (86,659 bytes) were unregistered. The other 53 (35,307 bytes) were
registered by `RE-002-i3929-harness-same-extent-wave2` as unmatched
same-extent candidates. They keep their ids, and `previous.json` keeps the
replaced rows as prior candidates.

Inferences: the futures and outputs are stand-ins. A match fixes the size and
drop behaviour of a stage, not which node future runs there. Small layouts
can fit several types. Crates keep their own licenses (tokio is MIT); probe
and allocator adapter are MIT.

## Tool change

`own_placements` in `tools/census_evidence.py` read only the index file of
the registry, not its shards. Since sharding it could not see an upgraded
row, so the verifier of the replaced packet rejected this evidence as an
overlap. It now reads the shards as well.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-tasks
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_tasks_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records.
It skips extents registered by other packets, so later registrations can
shrink its output. Build results are in [offline.log](offline.log).

Open: relocation destinations, and the remaining task functions. Most of
those inline the node's own future into `poll`. No component gate changes.
