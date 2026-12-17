# RE-009 #3910 storage checkpoint skip and ownership cleanup

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on bd8eef8021f7cf0ccb76a7fde32d1397dfc3cc01 plus this packet.
Static reads only. The probe compiles the existing db_home retention module
with the locked checkpoint-scan allocator and Candidate dependency.

## Reproduce

From root with cached packages, rustc 1.95.0 and Python Capstone, run

```sh
q=research/work-items/RE-009-node115-retention-row-count/skip-fold
w=$(mktemp -d work/fold.XXXXXXXX)
bash "$q/build.sh" "$w" > "$w/check.log"
cmp "$q/offline.log" "$w/check.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: offline.log records two ThinLTO object builds sharing locked
dependencies, complete FDE disassembly, 566 single-byte corruption rejections
including native GOT displacements, and two release tests for unsigned order,
aliases, empty and excessive skips. Flags in build.sh are experimental.

Proof of change: Previously only the sorting body had a comparison. The
retention probe's tail call relocation at +91 reaches the collector whose
+70 PLT32 field reaches Map::try_fold over Skip. Native call sites
0x38c529f and 0x3d5daf5 reach 0x3d5dab0 and 0x37c1330. The latter clears
the count, releases nonempty skipped buffers and compacts each surviving
32-byte row to 24 bytes. Propose rust-core 0x37c1330..0x37c1473,
315/323 raw, 315/315 outside two GOTPCREL fields at +115 and +304.
Both resolve via 0x64df4a0 to 0x635de30, consistent with sdallocx.

Runtime logs: offline.log and records.json retain the 478 vs 486 collector
negative, compiler.hex offsets in decoded bytes and all RELA labels.
The 120-byte destination guard and 123-byte source iterator drop match
outside the same allocator operands. Their separate 24/32-byte strides
explain cleanup after partial ownership transfer. Both are already registered
in foundation. No additional credit for them. The local collector has a
different unwind tail. No claim of allocator implementation, final linkage,
whole caller identity or full gate. Next resolve the missing cleanup edge.
