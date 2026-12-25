# RE-004 #3908 Assets · tier sort recursion and bulk-load data

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base 5b6d6199f40871540c856daacab4966d36c7c92c. ELF VAs.

## Reproduce

From the repository root on Linux x86-64 run

```sh
q=research/work-items/RE-004-i3908-b9-price-band-and-average/tier-recursion-data
bash "$q/build.sh" >work/recursion.log
cmp "$q/result.log" work/recursion.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

This replays the locked tier-duplicate-order harness, its Rust tests and
two ThinLTO builds, checking the previous log before obtaining symbols
from its actual caller relocations. No target execution. Tool versions,
FDE ends, target instructions, object bytes and bindings are in result.log.

## Evidence

The two drift routines previously ended at quicksort slots. The sort
before deduplication loads 0x64e99c0, resolving to 0x42de850. The tree
sort loads 0x64e9d48, resolving to 0x429b020. Each recursive call uses
its own slot. The zero-counter branches lead to direct calls back to
0x3e08630 and 0x3e3c720 respectively. Both compare the length with 33
before calling the shared small sort for shorter inputs. Each pair of
different pivot and small-sort names aliases one complete section in
both builds. The pivot's three recursive calls resolve to its own start.

0x387b41d calls 0x3564290. RE-007-risk-builtin-tier-callees already
compared this body excluding relocation fields. Here the same build as
the matched constructor places all 27 fields, including seven LEAs for
three assertions and four locations. The comparisons against eleven at
0x356449f and 0x356451f and the capacity assertion support the B-tree
interpretation. No claim that valid tier inputs trigger these panics.

## Implementation and comparison

| Rust dependency and VA | Raw | Placed | Fields |
|---|---:|---:|---:|
| quicksort 0x42de850 | 1340 | 1382 | 11 |
| quicksort 0x429b020 | 1340 | 1382 | 11 |
| bulk_push 0x3564290 | 2147 | 2255 | 27 |
| median3_rec 0x435de30 | 186 | 198 | 3 |
| small_sort_general_with_scratch 0x4398050 | 1525 | 1536 | 3 |

Two builds agree. Zero raw bodies, five complete placed bodies,
6538/6753 raw bytes. No masks. Apply S+A-P to zero PC32, PLT32 and
GOTPCREL fields with A=-4 using decoded target addresses and verified
roles. All 55 one-byte address shifts and 6753 individual byte flips
differ. Independently compare 435 file bytes at 12 distinct addresses
and flip each byte. Six 24-byte locations match before loading, with
zero pointer fields. Check their R_X86_64_RELATIVE addends separately
against the two file paths recovered via object relocations. The four
strings include the shared nine-byte quicksort diagnostic.

## Results and limitations

Controller candidates for dependency deduplication are the two quicksort
bodies and shared pivot and small sort. Treat bulk_push as stronger
placement evidence for an existing comparison. No registry or gate change.
Layout is conditional. Memcpy and memmove end at versioned imports.
Panic and allocator implementations, unwind metadata, full integration
and the initializer mismatch remain open. Next follow the constructor's
0x3d7be90 collection and reserve calls in this same compilation.
