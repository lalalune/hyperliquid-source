# RE-002 #11391 · GCC optimization in the RocksDB pinned-pointer sort

Foundation / native-libraries, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `89df23d4ac8895ac5c4833c5959f2e13c7e24b18`. Static build provenance.

## Reproduce

From repository root on Ubuntu x86-64 with the tools identified in offline.log
and the GCC 13 libstdc++ headers, run

```sh
p=research/work-items/RE-002-i11391-package-override-pairs/pinned-pair-sort
make fde-index
python3 "$p/replay.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The independent MIT probe instantiates the public libstdc++ algorithm
(GCC runtime library exception applies to the upstream templates).
The type and default comparison follow lines 51, 66 and 89 of
`src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/db/pinned_iterators_manager.h`.
No source from the capture, no target or probe execution. The script builds
with g++ -std=c++17 -fPIC -ffunction-sections -c, varying only -O2 versus
-O3. GNU ld places named input sections at observed ELF VAs, resolving both
PC32 relocations normally. This tests compiler output given layout, without
inferring the production linker from GNU ld. No masks or body patching.

## Evidence

The wave2 native census supplies nine pairs of adjust_heap and insertion_sort
anchors. RE-001-introsort-loop-4a3f0-115 maps the first loop. Neither the
first-loop map nor raw equality at the registered settings distinguishes
these optimization levels. The new test pairs each loop with its actual
heap callee and compares all three complete FDEs in each group. offline.log
records start, exclusive end, FDE VA, body hashes, first-group raw bytes
and every loop's direct call encodings. File offset equals VA minus 0x1000.
The recursive call at +0x1e9 goes to the same entry. Calls at +0x23d and
+0x27f both reach the group's heap entry. For example 0x5d4a62d and
0x5d4a66f both reach 0x5d49530. Insertion sort is a separate helper.

## Implementation and comparison

| GCC flag | Heap (413) | Insertion (213) | Loop (680) | Raw bytes in equal bodies |
|---|---|---|---|---|
| -O2 | 0/9, equal size | 0/9, emitted 210 | 9/9 | 6,120 |
| -O3 | 9/9 | 9/9 | 9/9 | 11,754 |

Zero normalized-only results. The -O2 loop matches despite reaching a
different candidate heap implementation. The 27 last-byte truncations
and 27 single-bit corruptions break equality. Nine displacement flips
also fail the independent destination check.

## Results and limitations

This favors -O3 in this C++ harness only. The nine copies repeat one
instantiation and do not identify nine independent flag choices, Cargo
profiles, Rust CGUs, unique object owners or the complete node link.
Caller placement, deduplication after sorting, unwind payloads and
callback targets are outside the comparison. No registry credit or gate
requested. Next test whether LLD folds these local functions in the
presence of their recursive and cross-section edges.
