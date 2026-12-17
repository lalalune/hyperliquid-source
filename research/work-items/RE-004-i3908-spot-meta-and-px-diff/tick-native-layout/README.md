# RE-004 #3908 · Does the linked caller walk the observed bucket layout?

Assets. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e31c2430ad7971d40530339c08c849d07e495c0e. MIT. Observed compiled
code, inferred metadata layout. Static target analysis only.

## Reproduce

From the repository root with work/ present

```sh
D=research/work-items/RE-004-i3908-spot-meta-and-px-diff
python3 -B "$D/tick-native-layout/check.py" >work/run3908.log
cmp work/run3908.log "$D/tick-native-layout/offline.log"
python3 -B "$D/indexed-spot-pricing/replay.py"
```

Change types: non-ui
Test results: 15,351/15,351 projected outcomes and 36,750/36,750
indexed pricing regressions passed. Two identical standalone rustc
builds including executable. No new dependencies or Cargo graph.
Runtime logs: offline.log includes versions, compiler options, hashes,
raw comparison and fixture stream digests. Only reconstructed Rust runs.
Proof of change: ../tick-caller established placed objects. Here the
linked functions actually execute on a single allocation with aligned
reverse bucket words before the control pointer. Pair one selects a
nonzero 32-byte stride. Non-key words deliberately hold the search key.

## Evidence

See ../fixed-tick-index/offline.log for FDEs and disassembly and
../indexed-spot-pricing for upstream call slots. The executable calls
the hash and probe symbols directly at local VAs 0x175d8 and 0x175e6.
The runner checks both destinations and every linked byte outside the
object's six and eight four-byte relocations respectively. The same
objects placed at target ELF VAs 0x3d1a200..0x3d1a2b4 and
0x3ed2180..0x3ed2274 match 180/180 and 244/244 bytes. Before placement
both are relocation-only matches. All 16 mutation checks passed.

The RE-014 static hash interpreter supplies the probe start and tag.
The independent ../fixed-tick-index bit-mask oracle orders candidates.
5,117 fixtures include every lane, wraparound, collisions, deleted
controls, short paths, and invalid rows before or after a hit. Empty
markers within the same group do not suppress matches. There were
1,875 misses, 1,744 hits and 1,498 candidate bounds failures at local
37:28 (target 0x3ed2254). Pair length and usize::MAX produced 10,234
pair failures at local 55:24 (target 0x3d1a28b). The two failure sites
are distinguished by a panic hook. Truncated, malformed and unterminated
tables are excluded from this pointer-based test.

No additional registration or gate. Local panic handlers and path data
differ. No ownership, native allocation or whole-node claim. Next compare
the 371-byte hash at 0x47172c0 with an out-of-line eight-byte writer.
