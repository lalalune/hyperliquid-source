# RE-002 #11387 · Bucket growth from HashTable::new

Foundation dependency analysis only, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b1be079abe4f924b0745884f46de4638192cd7da. Only this directory changes.

## Evidence

Previously the constructor comparison ended at the indirect call.
[Static replay](offline.log) follows ELF VA 0x5bb658c through
0x64ec190, then direct calls at 0x5bb6924 and 0x5bb6a16. In both
linked parking_lot 0.12.3 probes the corresponding constructor call
at +0x130 reaches the exact specialization defined in the core object.
Target +0x12c remains different. With system allocation it is +0x155.

## Implementation and comparison

Each parking_lot_core release (0.9.10 and 0.9.12) gives these complete
FDE results with tikv-jemallocator 0.6.0.

| ELF VA | Function | Raw object equal | Placed | Fields |
|---|---|---:|---:|---:|
| 0x5bb6920 | grow_one | 34/38 | 38/38 | 2 |
| 0x5bb69e0 | grow_amortized | 109/113 | 113/113 | 1 |
| 0x5bb6950 | finish_grow | 138/144 | 144/144 | 2 |

Signed S-4-P for each listed PLT32 or GOTPCREL field in the log,
using observed target layout. No masks. Endpoint and field bit flips
reject. System builds also match the first two after placement but
emit 248 bytes for finish_grow. Across 12 candidates, zero raw
bodies, ten placed and two unequal extents. Only the last function
distinguishes these allocator builds.

Capacity grows to at least four, with a 64-byte stride. The helper
checks the shift and signed size bound. Nonzero old capacity selects
rallocx at 0x5bb699a, zero selects mallocx at 0x5bb69bb, both with
flags 6. Target slot destinations agree with independently hashed
native records. Probe symbol edges agree, native bodies are outside
this comparison. Error dispatch through 0x64df498 remains to trace.

## Reproduce

Use the [allocator packet](../parking-table-allocator/README.md)
prerequisites, registry archives, FDE index and same upstream licenses.
Two fresh Linux Rust 1.95.0 ThinLTO consumer builds share its locked
allocator. From repository root, static only

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-bucket-growth
for n in d e; do
  bash "$q/../parking-table-allocator/build.sh" work/table87$n work/jc11387
  python3 -B "$q/compare.py" work/table87$n >work/g87$n
  for f in work/g87$n "$q/offline.log"; do
    sed -E 's/17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?/HASH/g' "$f" >work/g87.check
    if [ "$f" = work/g87$n ]; then cp work/g87.check work/g87.ref; fi
    cmp work/g87.check work/g87.ref
  done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both builds agree ignoring symbol suffixes in log text only.
Retain existing parking-lot-5bb6920, revm-w18-5bb69e0 and
w2-thinlto-5bb6950 records. Shared specialization provenance alone
does not select a unique release. No additional coverage or gate.
