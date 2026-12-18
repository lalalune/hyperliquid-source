# RE-008 #3928 · Which restored keys pass the first removal filter?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree c0996c5bf2. Independent Rust in [probe.rs](probe.rs) uses only
the pinned sysroot. [census.json](census.json) records the source hash, flags,
full unlinked bodies, placements, unwind records and original edge bytes.
All addresses are link-time ELF VAs. No captured execution.

## Observations

The [restore pass](../RE-017-node115-restore-cstaking-prepare/README.md)
goes through 0x3c1292b and RELATIVE slot 0x64e4f08 to 0x3c374e0..0x3c377a2.
The call at 0x3c375d0 builds a set via 0x451d9a0. Its [key projection](../RE-008-node115-owner-history-key-difference/README.md)
takes 20 bytes at row +0x54. The pass forms a tree iterator from +0x180,
captures the resulting set and the map at +0x1e8, and calls
0x3d6eee0..0x3d6f252 at 0x3c3765f. At 0x3d6ef06 and 0x3d6ef59 that
collector steps via 0x37c5980. It copies a key (16+4 bytes) and passes its
address in RSI to 0x4230920 at 0x3d6ef4d. True branches to 0x3d6ef82 to
start the output vector. False steps again. Later keys take a separate
inlined path, including a ring search at 0x3d6f165. The restore loop
calls the registered tree remove at 0x39038f0 from 0x3c376b8.

The first predicate dereferences RDI to a pair of references. A match in
the first tree branches from 0x42309b4 to the false exit at 0x4230a86.
A miss tests the second container at 0x42309e3. The signed-minimum
sentinel takes the tree arm with keys at +0x168, count at +0x246 and
children at +0x248. Otherwise 0x4230a8d calls the deque search and
`test rax,rax; setne al` accepts a miss. The first tree has keys at +8,
count at +0xe6 and children at +0xe8. Both comparisons use all 20 bytes.

## Inference and comparison

The predicate selects a jailed key absent from both the active signer set
and the retired map. The names follow the [guard](../RE-008-staking-guard-3c377b0/README.md)
and restore layout. Retired payload fields are layout representatives.
Only membership by key affects this predicate.

| Complete FDE | Before placement | After placement | Credit |
| --- | ---: | ---: | --- |
| 0x4230920..0x4230aa7 | 380/391 | 391/391 | one staking window |
| 0x455a9e0..0x455aba7 | 435/455 | 455/455 | existing shared search |

No byte masks. The comparator places only zero RELA fields with addend -4.
Two GOTPCREL operands (+0x33, +0xe2) and all five search fields use the
dynamic memcmp slot 0x64dfb50, independently referenced at 0x3d6f0c3.
PLT32 +0x16e names the exact search symbol in this build and uses the
second search site's destination. [bodies.bin](bodies.bin) holds the placed
predicate. Both FDEs lack LSDA. Compare CIE bytes, PC ranges and CFI after
the FDE address fields, ignoring only trailing zero padding in the CFI.
The rebuild runs twice and checks every single-byte bit-zero mutation,
shifted and shortened boundaries, wrong destinations and altered relocation
metadata. Reversing retired membership yields 393 bytes. Rust cases cover
empty sets, overlapping exclusions, wrapped storage, internal nodes and
first/last key bytes. See [offline.log](offline.log).

## Reproduce

From the repository root on x86-64 Linux with Python 3.12.3, pyelftools
0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2), use

```sh
p=research/work-items/RE-008-staking-restore-filter-4230920
rustc +1.95.0 --edition=2024 --test "$p/probe.rs" -o work/filter-test
work/filter-test --test-threads=1
python3 -B "$p/census.py"
python3 -B "$p/controls.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4230920 --stop-address=0x4230aa7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d6eee0 --stop-address=0x3d6f252 artifacts/node/115/hl-node
```

The isolated collector in this build is 500 bytes against 882. It does
not reproduce the later inlined membership checks. The outer restore,
allocator, dynamic memcmp implementation, linked layout and full staking
denominator remain open. No vtable call in the two compared extents.
No gate requested. Next compare the collector's later tree lookup at
0x3d6f14b against 0x35bdfb0 and reproduce the separate first-item path.
