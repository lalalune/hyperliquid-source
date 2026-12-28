# RE-001 #3906 and RE-002 #11364 · Ordered map insertions

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 8cc90088d07. Static analysis and offline Rust builds only.
No captured executable or probe ran. This change has no UI.

## Which insertion paths share code?

The [caller and destination plan](plan.tsv) joins 29 decoded direct calls to
18 complete function extents in the provisional Foundation inventory.
The [compiler records](records.json) reproduce all 23,977 previously registered
code bytes after placement. They also agree with all six unwind fields,
including 1,009 bytes of exception tables. The [ledger](results.tsv) adds
18 unwind comparisons. It adds no new function or data windows.

At 0x2dc7250 and 0x2dc7690 the same 1,087-byte method accepts a 64-bit key
and a 216-byte value in the [layout model](../RE-001-foundation-insert-2dc7250/).
Only four of its 26 destination addresses change. The [comparison](placements.json)
records every byte difference and decoded external reference in each callee pair.
The field offsets below point to the displacement in the caller. Method names
are inferred from the compiler symbols.

| Field | Inferred operation | First target | Second target | Bytes per target | Changed destinations |
| --- | --- | --- | --- | ---: | ---: |
| +0xb0 | Collect tree iterator | 0x2373c50 | 0x235f3a0 | 581 | 0 of 15 |
| +0x157 | Collect deque iterator | 0x23ad0f0 | 0x23a1720 | 398 | 3 of 9 |
| +0x1a9 | Insert into deque | 0x24b99c0 | 0x24bea20 | 290 | 1 of 9 |
| +0x2f1 | Insert vacant tree entry | 0x26da950 | 0x26db7e0 | 413 | 0 of 13 |

Each pair has equal unwind fields and differs only inside four-byte external
branch or RIP-relative fields. In the 398-byte pair, fields +0x2d and +0xe5
change direct targets. Field +0x16e uses slots resolving to 0x4f3ea50 and
0x4f43c30. In the 290-byte pair, +0x2b uses slots resolving to 0x57fd480
and 0x57ff560. Deeper behavior and ownership remain open. These are comparisons
between node functions. No compiler match is claimed for these eight callees.

## Compiler evidence

[Build script](build.sh) uses Rust 1.95.0 with ThinLTO, optimization level
3 and overflow checks. It uses the existing MIT sources for the
[paired](../RE-001-foundation-insert-2dc2a60/), [state](../RE-001-foundation-insert-2dc6610/),
[set](../RE-001-foundation-insert-2dc8e90/) and [vector](../RE-001-node115-foundation-vector-insert/)
probes, [handoff](../RE-001-node115-l1map-handoff-inserts/),
[payload](../RE-001-node115-l1map-payload-inserts/), [priority](../RE-001-node115-l1map-priority-insert/)
and [address](../RE-001-node115-foundation-l1map-address-inserts/) models,
plus both [cleanup](../RE-001-node115-l1map-insert-cleanup/) methods.

* Both cleanup methods match in the original build. For the other 16 starts
  each control produces identical code and four additional zero bytes in its
  call frame program at the end of the section. The stored FDE offsets show
  the section alignment in each build. The comparison preserves all padding.
* For the tagged pair, keeping a second word-to-word insertion in the same
  build puts the selected FDE at 88..172 in a 256-byte section. The single
  specialization occupies 88..176 of 176. Other variants change code
  generation unit counts. These choices do not identify the original flags.
* For 0x4dced40 the ten-unit build emits the matching code in `add` and
  the sixteen-unit control emits it in `L1Map::insert`. Code alone cannot
  distinguish an inlined driver from a standalone method.

[Replay](replay.py) checks boundaries against the inventory and FDEs,
decodes each caller from its own FDE start, then places 175 PLT32,
105 GOTPCREL and 62 PC32 fields with signed addend −4. It checks the full
placed bytes without a mask. Destination addresses come from the target.
The three bounds messages, four source locations and shared source path
are already registered. The two distinct source coordinates are 60:13 and
64:17 of `base/src/l1_map/entry.rs`. Exact comparisons here leave provenance,
the original Rust types, untested references and whole-node identity open.

## Reproduction from the repository root

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-inserts
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_insert_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes the clean rebuild, replay and corruption
controls. The tests also reject padding and exception table changes even
when the supplied frame digest is recomputed.
