# RE-009 #3910 · Storage dependency cleanup and error constructors

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question was which local copies of drop helpers and method tables
supply the remaining 76 fields in 44 [wave 3](../RE-009-i3910-storage-relocations-wave3/)
windows. The code denominator stays at 5,257 bytes. Placement gains 283
raw-equal bytes and removes 304 masked bytes. All 249 compiler fields and
their destinations check against the measured instructions with no masks.
The original registry assignments remain historical context. These
dependency copies alone cannot identify their original source modules or
establish first-party Storage completion.

| Probe role | FDEs | Unplaced equal | Prior equal | Placed equal | Prior fields | All fields |
|---|---:|---:|---:|---:|---:|---:|
| Buffered file cleanup | 25 | 2,009 | 2,489 | 2,575 | 25 | 150 |
| Vec and Arc table layout | 4 | 170 | 185 | 200 | 4 | 8 |
| B-tree sorted iterator | 2 | 143 | 158 | 180 | 6 | 10 |
| Vec consuming iterator | 2 | 413 | 441 | 448 | 2 | 10 |
| Retained RocksDB options | 3 | 399 | 423 | 483 | 15 | 21 |
| RocksDB descriptor and vector | 2 | 221 | 253 | 265 | 3 | 11 |
| B-tree map layouts | 3 | 571 | 594 | 642 | 12 | 18 |
| Three-route aggregate | 1 | 124 | 140 | 160 | 5 | 9 |
| Two anyhow constructors | 2 | 259 | 291 | 304 | 4 | 12 |
| Total | 44 | 4,309 | 4,974 | 5,257 | 76 | 249 |

## Inputs and separation

The [build](build.sh) used rustc 1.95.0, LLVM 22.1.2, checked overflow,
16 codegen units and ThinLTO for Linux x86-64 on an Apple silicon host.
Two fresh offline builds with an empty Cargo home each used locked,
vendored dependencies. The linker command succeeds without creating a
program. No captured node or compiled probe ran. The [build log](build.log)
preserves warnings and replaces the repository prefix with a dot.

[Extraction](capture.py) reads real ET_REL sections, relocations, symbols,
frames and method tables. Both builds gave the same 35 selected function
records. Four more records for rocksdb 0.21.0 come from the unlinked
[options](../RE-009-i3910-options-link/compiler.json) export, with every
instruction byte, relocation location, kind and addend checked against
the [family](../RE-009-i3910-family-link/compiler.json) export. The
[compiler record](compiler.json) and [input hashes](INPUTS.sha256)
identify source files and prior evidence. Rust probes use the existing
B-tree harness, allocation shim, node115-base DailyLiner, anyhow 1.0.86
and independent layout models. The different crate boundaries exercise
the compiler's direct and GOT calls.

[Replay](replay.py) takes only addresses and lengths from [subjects](subjects.json).
Before the [predictor](predict.py) runs, copies filled with 0x55 and
0xcc replace all 44 text intervals together plus all bytes of .eh_frame,
.eh_frame_hdr and .gcc_except_table. Held FDEs and index entries are
removed. The outside FDEs supply instruction boundaries. The common
anchors use [hub-link](../RE-009-i3910-hub-link/replay.py) only for ELF
reading and dynamic resolution. The predictor sees actual disjoint
callers, including four bulk_push bodies, independently of their own
registered reconstructions. This is a test with these 44 bodies hidden
together. A simultaneous link of the callers and these bodies remains
untested.

The two runs must agree on the complete [prediction](predictions.json),
including 272 outside FDE digests. Its digest was fixed before comparison.
For each ELF PC32, PLT32 or GOTPCREL operand, the predictor writes a
four-byte signed destination minus the field address minus four to the
zeroed compiler field. The [comparison](comparison.json) then reads the
old records and native bodies. It records the three sets of raw difference
offsets, disassembled destinations and exclusive ends. Source offsets
index [placed.bin](placed.bin).

## Observations and inference

* Each of 25 buffered file cleanups has one outside caller. The caller's
  normal path supplies the file finalizer, allocator and close sequence
  for its unwind helper. The same rule reproduces all four outside copies.
  Five finalizers call write and __errno_location. Three 442-byte
  finalizers agree with the probe outside its RELA fields. The two
  482-byte variants supply caller evidence only. For four 50-byte table
  drops, three normal Arc releases in each 190-byte owner agree on the
  database GOT slot 0x64e20f0. Two exceptional edges name the same drop.
* Each 1,733-byte B-tree bulk_push caller matches the compiler template
  outside the object's fields. Four Arc uses must agree, as must the
  separate Option drop. The two callers at 0x1d37f40 and 0x4d0be50
  supply the dedup and Vec::IntoIter destinations and slot 0x64e2100.
  Both other groups reproduce the corresponding outside drops in full.
* Ten block and six retained-options copies determine the common cache
  and environment slots. In each outside options copy the block is the
  nearest preceding compatible helper. The same link-order assumption
  gives 0x22f96c0, 0x2a92d10 and 0x2c81cb0 for the three held options.
  Two descriptor-vector users at 0x2a0db40 and 0x2a0e110 each release
  0x230ddf0 four times. That is also the nearest options body to the
  sole held scalar release. The vector and scalar share the destroy slot.
* Six outside maps use five of eight matching guards. The two 163-byte
  owners for 0x247d690 and 0x524a820 also have alternative 394-byte
  storage arms. Each alternative releases slot 0x64e21f8 three times.
  It points to the unique 30-byte Arc release matching the wide probe.
  The nearest available guard with that slot gives 0x2434a80 and
  0x51bed70 respectively. The remaining 0x2433df0 guard uses the other
  bulk Arc slot and supplies 0x2473780. This assumes local placement and
  distinct unused guards, both checked by the held results.
* The 305-byte owner at 0x518d140 reaches the disjoint aggregate at
  0x38f85e0 through 0x3915d30 and 0x38c2690. Both unwind and normal
  paths use the same final Arc slot. The sibling and the probe agree
  on the order of three pending-tree allocation sizes. Among 31 matching
  153-byte route drops, five use the nearest writer 0x51c3960. The
  separate aggregate 0x51c7130 already calls two of them twice each.
  Assuming locality and selecting routes with no other observed direct
  call, tail jump or RELATIVE user leaves one per size pattern. They
  are 0x51b3580, 0x51b2d90 and 0x51b5bf0. Unresolved indirect calls
  could evade the direct-edge census.
* The entry leading to 0x4ece490 follows a 32-bit narrowing check in
  a caller referencing net_utils/src/tcp/write.rs. The 0x4ece5e0
  entry follows six formatting calls across two callers, including
  base/src/curl.rs. The compiler's TryFromIntError and fmt::Error
  TypeId constants, the Debug and Display literals and all six
  methods distinguish the matching error tables. Each class has two
  complete copies. All six methods independently favor the same
  nearer group, selecting 0x649e4a8 and 0x649e538. Two methods in
  each table call 0x582ae20, as required for the constructor's cleanup.
  A third integer table fails the drop and front method checks.
  These external caller paths establish cross-component reuse. They do
  not establish that either error type originated in Storage.

## Unwind evidence and controls

All 44 normalized frames agree on CIE, personality, extent, CFA and
decoded LSDA after zeroing link-time pointers. Twenty-eight require
removing four trailing DW_CFA_nop bytes from one side. The separate
[metadata pass](metadata.py) places nine uncovered intervals directly.
Three trios were disjoint from the 175,431 #115 records in the data
registry and 558 shards inspected before submission. Overlapping
metadata for the remaining functions gets no new registration.

| Text | FDE | LSDA | Header | Raw bytes |
|---|---|---|---|---:|
| 0x2823df0 | 0x114da4c | 0x23d7f0 | 0xbdaa1c | 120 |
| 0x51c3190 | 0x132cb98 | 0x394d20 | 0xc6589c | 108 |
| 0x59cff90 | 0x139c750 | 0x3e0a78 | 0xc80ba4 | 120 |

This pass hides text, FDE, header and LSDA records for all 44, again
using two fills. A matching placed Rust CIE selects the cohort of
predecessor and successor records that bracket both gaps. The compiler
CFA, aligned LSDA and sorted PC rank determine the FDE, exception table
and data-relative header bytes. The [metadata report](metadata.json)
indexes [frames.bin](frames.bin). All 348 bytes compare directly.

The [offline log](offline.log) includes seven rejections of corrupt
outside evidence, 249 shifted operands, 44 shifted starts, 5,257 code
bit flips, six shifted unwind gaps and 348 metadata bit flips. Every
one of the 76 former masks admits a mutation rejected by raw equality.
An early aggregate control failed first at an invalid FDE start.
The predictor now checks route-family membership before following that
edge, so this control fails explicitly at the sibling invariant.

## Limits and replay

Combining the file probe with the larger graph yielded 125 bytes
instead of 103. Keeping the final Arc in the aggregate crate produced
158 bytes with direct calls instead of 160 with GOT references. Two
array-key trials produced 220-byte maps. `IpAddr` and `Arc<[u64; 5]>` are
layout witnesses for the 214-byte form. The original key and value
identities stay open. The narrow and wide iterator callees measured
834 and 938 bytes where the probes gave 850 and 922. The 849-byte
pending-tree children also differ beyond relocation fields. Their
size immediates support ordering only. None of those callees gains a
code window here. Full helper coverage, original crate graph, runtime
semantics and whole-ELF equivalence remain open.

Run from the repository root with Python 3.12 and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-drop-twins
shasum -a 256 -c "$p/INPUTS.sha256"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" --blind
python3 -B "$p/replay.py" --controls
python3 -B "$p/metadata.py"
```

For an optional new object comparison, install the Linux x86-64 standard
library for rustc 1.95.0 beforehand and use two unused scratch paths.
The scripts use local sources only.

```sh
"$p/build.sh" work/drop-twins-a
"$p/build.sh" work/drop-twins-b
python3 -B "$p/replay.py" --objects work/drop-twins-a work/drop-twins-b
```
