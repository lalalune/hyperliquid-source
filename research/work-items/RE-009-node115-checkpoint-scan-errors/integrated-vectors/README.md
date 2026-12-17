# RE-009 #3910 storage • checkpoint diagnostic dispatch from discovery

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b9bc249ae6147295583ade81c74f2b8463f5d873. Static ELF virtual addresses.

## Evidence

Change types: non-ui

Proof of change: ../../RE-009-node115-retention-row-count/rejected-references/offline.log
records 526 and 529 bytes with one codegen unit. Keeping that Rust fixture
and the actual discovery source, 16 ThinLTO units leave DebugList::entry
out of line. The caller's PC32 fields +531 and +559 now select two complete
205-byte bodies. This is a compatible build configuration, not proof of
the original flags. The parent matched separate projections previously.

The LEAs at 0x44694bd and 0x44694ce in the scan FDE select 0x3d9ea90
and 0x3d9e9c0. Each emits brackets, steps by 24 or 8 respectively and
dispatches via 0x64dfa40 to 0x167e150. The table operands differ by five
bytes in position. The verifier follows both compiler tables and the ELF
relative relocations at 0x64821a0+24 and 0x6482240+24. The borrowed
method at 0x44dbb60 loads one more pointer than 0x44dbc00. Both tail
dispatch through 0x64df700 to 0x1689750.

Test results: both builds agree. Raw matches in vector order are 190/205
each and method matches are 17/20 and 20/23. All 413 bytes outside ten
PC32 or GOTPCREL operands agree. Each operand destination is checked.
453 individual low-bit mutations and four truncations fail per build.
The fixture exercises empty, rejected, clipped, mixed, duplicate and
missing exact-height cases on synthetic files. Only rebuilt Rust executes.

Runtime logs: offline.log includes tool versions, discovery hash, caller
bytes, table data and results. records.json contains full FDE target bytes
and indexes compiler.hex by decoded byte offset. All four dependencies
already have windows. No new registration or gate. Full caller, indirect
writer, unwinding and linked layout remain open. Next follow both core
helpers into the pretty writer and string escape paths.

## Reproduce

From repository root with Python Capstone and the offline locked packages
of the parent diagnostic-construct packet, run

```sh
q=research/work-items/RE-009-node115-checkpoint-scan-errors/integrated-vectors
w=$(mktemp -d work/vectors.XXXXXXXX)
bash "$q/run.sh" "$w" > "$w/log"
cmp "$w/log" "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```
