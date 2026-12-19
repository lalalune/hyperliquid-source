# RE-012 #3927 · Which releases belong to the time-lock path collectors?

Node-runtime on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference dcf8b41bb6c387f683dfc1ceb82065d9f710861e. Static ELF VAs.

## Evidence

The [projections](../projections/README.md) build left 0x153b6d0 at 917
bytes, both string drops at 120 and insertion sort at 298. With LLVM
instruction combining and CFG simplification following late loop rotation
these become 958, 124 and 279 respectively. [cleanup.py](cleanup.py)
requires all 14 previous objects to preserve their complete code, relocation
symbols, placed bytes, decoded unwind rules and LSDA contents. It follows
those same symbols through ten more FDEs. See [records.json](records.json)
for target and object bytes, fields and data. [offline.log](offline.log)
records both successful and failed comparisons.

* The alerter 0x5a69f8e reaches 0x15021d0 through 0x64e09d0. The two
  vector builders 0x1540a40 and 0x153f470 and the unwind drop 0x1537df0
  now reach the same placed dying_next at 0x153b6d0. Its four sized
  frees use 0x64df4a0. Its two unwrap sites use 0x63fd858 and
  0x63fd888, pointing to navigate.rs at 600:48 and 198:39.
* At +795 the string vector builders name 0x1539340. At +262 the
  enclosing collectors 0x15b59e0 and 0x15b58c0 name 0x15bf2c0.
  Both 124-byte bodies are identical before placement. Their full
  promoted names differ. The pair collector 0x15b5b00 and its vector
  builder 0x153f900 similarly reach 0x15bfbb0 and 0x1539700, the
  120-byte copies. Each target pair differs in the displacements to
  the same two sized-free references. Incoming symbols distinguish
  copies even where an isolated code comparison is ambiguous.
* 0x1539de0 and 0x1539ce0 release the string and pair IntoIter through
  0x153e3f0 and 0x153e2e0. The latter caller also reaches 0x14994f0.
  Its +2316 field names the 159-byte DedupSortedIter guard at 0x148a830.
  The four node.rs Locations in alloc's btree module resolve to
  367:9, 1538:13, 698:9 and 240:77. Three assertion texts agree.
  The GLOB_DAT symbols name bcmp, memcpy, memmove and, in the string
  insertion sort at 0x14c6d40, memcmp. Dynamic implementations remain open.

## Reproduce

From repository root with the locked offline dependencies and versions
in [projections](../projections/README.md). Two separate builds with
rustc 1.95.0 and rust-lld 22.1.2. [build.sh](build.sh) recompiles all
saved base units uniformly, without editing the bitcode. Use fresh
directories or reuse the two projections builds and omit the first
build command inside the loop. No captured or probe execution.

```sh
set -eu
q=research/work-items/RE-012-node115-node-time-lock-directory/projection-cleanup
for d in work/h74A work/h74B; do
    bash "$q/../projections/build.sh" "$d"
    bash "$q/build.sh" "$d"
done
for opt in '' -O; do
    python3 -B $opt "$q/cleanup.py" work/h74A work/h74B >work/cleanup-check74
    cmp "$q/offline.log" work/cleanup-check74
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Ten additional STT_FUNC and FDE comparisons in this build, zero raw
matches, 4,264/4,264 bytes outside 54 four-byte fields and 4,480/4,480
placed. PC32, GOTPCREL and PLT32 use decoded destination minus field VA
minus four. Each changed byte, displaced destination, shortened and
extended function fails. Swapping either selected source Location fails.
All 24 comparisons together cover 9,288 bytes with 162 fields. These
are overlapping prior registry results. No new window or gate credit.

The mapper at 0x150bad0 remains 501 versus 574 bytes. Pair insertion sort
at 0x14c6f20 is 452 versus 466. String bulk push 0x149bab0 is 2,055
versus 1,662. These failed comparisons have no masks or credit.
The flags are reproduction choices. Original types, linked unwind
layout, remaining transitive callees and complete alerter identity are
open. Next test the mapper's entry ownership against the 0xf8-byte stack
allocation and first path call.
