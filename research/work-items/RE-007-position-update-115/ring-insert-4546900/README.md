# RE-007 #3916 risk | Physical position insertion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0b0fa77c62b83d4ce00b055f5b9206c3a60bbaac could remove but could
only insert into the logical map. Independent MIT Rust in
src/node115-position-transition/src/ring.rs now models ring upsert,
including full wrapped storage and occupied payload replacement.

## Reproduce

From root run
`bash research/work-items/RE-007-position-update-115/ring-insert-4546900/replay.sh`.
[Offline output](offline.log) includes source and lock hashes, tool versions,
raw bytes, FDEs, relocations, Cargo profiles and corruption results. No
new dependencies. Static analysis and synthetic Rust only.

## Evidence

ELF VAs (subtract 4096 for text file offsets). Residual call 0x42064cc
enters [0x3cd9410,0x3cd95aa). Lookup 0x3cd9429 calls [0x3cd25c0,0x3cd29a3).
The ring search at 0x3cd271e bypasses conversion on hits or length <=63.
Hits exchange 64 bytes at slot+8, vacancies stage key plus payload
and call [0x4546900,0x4546a15) at 0x3cd956e. This connects the existing
node115-w20-sysroot-mono-4546900 window to position storage.

* Full storage calls through 0x64eabe0 to 0x455e9d0, then through 0x64e6568
  to 0x43bc2f0. Successful capacity is max(4, twice old) for stride 72,
  alignment 8. For wrapped full storage, SETBE at 0x455ea03 selects high
  segment relocation even on ties. Added space always fits the low part.
* JAE at 0x4546940 chooses prefix if index <= length minus index. Head
  moves backward with wrap. Both paths call 0x45729b0, then the helper
  increments length and writes all nine words.

## Comparison and limits

check.py extends the sibling removal packet's Capstone data flow with
successful growth, vector loads/stores and nested calls. Stack saves
are skipped, callees use separate registers, allocation preserves words
at a symbolic base and libc copies use buffered words. Search feeds the
hit or insertion block directly. Wrapper dispatch and promotion threshold
are inspected separately. All shapes through capacity nine, keys across
bit 63 and unsigned extrema gave 3303 agreements on old size, shape and
161595 live words, including 1155 hits and 423 growths. Both strict tie
mutations failed. 22 tests passed per profile including the 64-row edge.
Valid sorted unique rows only. Spare bytes, panic paths, allocator internals,
tree storage, two-build identity and compiled comparison remain unmeasured.
No masks, registration or gate requested. Next connect residual iteration
and promotion to the caller's count store.
