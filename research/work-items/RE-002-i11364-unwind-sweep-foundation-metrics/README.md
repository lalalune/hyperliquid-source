# RE-001 #3906 and RE-002 #11364 · Metric writers and buffered append

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, baseline `d406fe0a6c9fdb704780179139c041a0a832f99d`.
Static comparison of the pinned ELF and an independently compiled Rust probe.
Only local tests ran. No captured program ran.

## Can a single build reproduce all three writers and the append they call?

Yes. The [earlier writer build](../RE-001-node115-metric-frames/) emitted
169 bytes for the append instead of 171. The calls to the gate and cold
write used direct branches. We reused the [buffered append dependency](../RE-001-node115-foundation-stream-write/support.rs)
to compile the cadence and a buffered write together and included the existing
[RecordWriter](../../../src/node115-base/src/record_writer.rs) unchanged
in the same module as [frame](records.rs). With five codegen units and
ThinLTO's import instruction limit set to 55, the two instructions are
indirect. The eight operands of the append and the eleven operands in
each writer now bind to their observed #115 destinations.

| Caller | Call site | Writer | Serializer | Inferred type |
|---|---|---|---|---|
| 0x1547530 | 0x15489bb | 0x14c3370 | 0x1548f40 | Stats |
| 0x1547530 | 0x1547d71 | 0x14c34f0 | 0x15492c0 | &Sample |
| 0x1545900 | 0x1545c5b | 0x14c3670 | 0x1545eb0 | Delta |

Each writer has a 373-byte FDE range. Stats and Delta have identical
unplaced bytes. Their serializer symbols distinguish them before any
target placement. Sample reads a pointer from the third argument at
+0x11. All three request 128 bytes initially, append LF at +0xea on
success and call 0x14c37f0 at +0xfd. The append calls the gate through
0x64e0008 and the slow write through 0x64e0010. The single shared
destination is also checked in the local linked probe.

| Same build | Start | Bytes |
|---|---|---:|
| Buffered append | 0x14c37f0 | 171 |
| File-open failure closure | 0x14c3ac0 | 103 |
| I/O error cleanup | 0x14c4d00 | 209 |
| Allocation growth | 0x14cab60 | 233 |
| Reserve and handle failure | 0x14cac50 | 142 |
| Display adapter | 0x1500960 | 23 |

[Records](records.json) retain compiler bytes, local linked bytes, symbol
bindings and unwind records. Only numeric ThinLTO promotion suffixes on
names are removed after resolving the original names. [Replay](replay.py)
places 35 GOTPCREL, 24 PLT32 and three PC32 fields, each four bytes with
addend −4. All 2,000 bytes match after placement. No other bytes are
masked. All nine complete unwind comparisons match, including CIE,
CFA, personality and LSDA. The six rows above already had verdicts.
Only the three metric writers add verdicts to the provisional inventory.

## Controls and limits

Changing the import limit to 60 preserves all three writer bodies and
unwind records but inlines the gate in the append. It grows to 387 bytes
and now calls duration conversion and checked calendar addition directly.
This does not recover the original compiler flags. The record names and
layout models are inferences. The six format bytes at 0x4304a5 match.
The panic location at 0x63f8e10 is `base/src/liner.rs:75:29` in #115.
The probe uses the local source at line 33, column 41.

[Placements](placements.json) report twelve callee length differences as
compiler bytes followed by target bytes. These cover all three serializers,
the lazy file opener, flush, gate, cold write and five allocator functions.
Even equal sizes do not prove other callees. No new code windows, ownership
decisions, whole-ELF result or gate change are claimed.

## Reproduction

From the repository root with cached dependencies and Rust 1.95.0, run

```sh
packet=research/work-items/RE-002-i11364-unwind-sweep-foundation-metrics
bash "$packet/build.sh"
python3 -B "$packet/replay.py"
python3 -B -m unittest -v tests/test_foundation_metric_frames_115.py
```

The [build](build.sh) uses the locked node115-base library and the
[JSON writer probe](../RE-012-node115-json-line-writer/) for offline
dependencies. [Compilation](compile.sh) uses the earlier metric models
and retains shared serializer, growth and error paths. The local
[Rust test](tests.rs) rejects partial output, checks escaped newlines
and exercises JSON payloads one byte below, at and above 128 bytes.
The [Python controls](../../../tests/test_foundation_metric_frames_115.py)
reject changed code, symbols, linked calls, locations, sizes and unwind
records. See [offline output](offline.log).
