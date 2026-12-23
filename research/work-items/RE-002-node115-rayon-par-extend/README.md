# RE-002 #11390 · rayon par_extend trampolines into collect_with_consumer

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

`uestion: what are the three 12-byte functions 0x3d9c4b0, 0x3d9ce60 and 0x3d9d160 (part lists: shape
e28254fd08, labelled from a neighbouring `SpecFromIter` symbol)?

## Result

Each one is rayon 1.10.0 `<Vec<T> as ParallelExtend<T>>::par_extend` for an indexed iterator, with the
known-length branch inlined: `mov rdx,rsi; mov rsi,[rsi+8]; jmp collect_with_consumer`. The harness of
[RE-002-i3912-rayon-collect](../RE-002-i3912-rayon-collect/README.md), built unchanged with its own
build.sh (10 codegen units), compiles a 12-byte `par_extend` body for each one. A body is kept for a
target only if its one relocation names a `collect_with_consumer` instance whose body is the one that
packet stored for the same #115 callee. All three are relocation-qualified: 36 bytes, 27 raw-equal
([census.json](census.json), two identical builds). Three new windows under `foundation` with dependency
`vendored-crates`, the same tag as their callees. No gate changes.

| #115 | Tail call (registered) | Direct callers |
| --- | --- | --- |
| 0x3d9c4b0 | 0x4301b30 | 0x3c6d667 |
| 0x3d9ce60 | 0x4301e90 | 0x2b1e3a9 0x565c468 0x565dc87 0x59edcc5 0x5a6e976 |
| 0x3d9d160 | 0x4301ce0 | 0x37135da |

## Observations and limits

- The length is read at iterator +8, which is the length of a rayon slice iterator at the front of the mapped
  iterator. The element types are the stand-ins of RE-002-i3912-rayon-collect, not the #115 types.
  The body depends only on that layout.
- The verifier recomputes each jump destination from the #115 bytes and checks it against the table.
- Unwind metadata is not compared here (bulk unwind run).

## Evidence

- Change types: non-ui
- Proof of change: [census.json](census.json) and [bodies.bin](bodies.bin), three new windows.
- Test results: [test_rayon_par_extend_115.py](../../../tests/test_rayon_par_extend_115.py)
- Runtime logs: [offline.log](offline.log). No captured code was run.

## Reproduce from repository root

```
research/work-items/RE-002-i3912-rayon-collect/build.sh $TMPDIR/rc
research/work-items/RE-002-i3912-rayon-collect/build.sh $TMPDIR/rc2
python3 research/work-items/RE-002-node115-rayon-par-extend/census.py --write $TMPDIR/rc $TMPDIR/rc2
python3 research/work-items/RE-002-node115-rayon-par-extend/census.py
```
