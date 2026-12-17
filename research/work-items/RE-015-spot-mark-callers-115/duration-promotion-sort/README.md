# RE-015 #3909 • Price-key sort inside duration promotion

Component constants. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5ff315ec52356f879ce7de11761171690ea8542b. Independent MIT harness
using duration-search's nested key and opaque 32-byte payload, sysroot
core and alloc MIT OR Apache-2.0. Standalone rustc, no Cargo dependencies.

## Evidence

Change types: non-ui

Proof of change: correct the earlier entry packet's multirow description.
For a flat miss above 63, 0x3cc855f calls 0x387e760. Assuming successful
length-preserving collection at 0x387e78c, the resulting length in R15
is at least 64. The short sort at 0x387e8a3 applies only to 2 through 20.
JAE at 0x387e891 instead leads to 0x387e8ca via GOT 0x64e9240.
R_X86_64_RELATIVE binds it to 0x36f0d60 (driftsort_main), which calls
0x3deffc0 at 0x36f0dfd. Four possible calls inside drift::sort use
0x64e9818, resolving to 0x42be030. The return path rejoins at 0x387e7b8
before bulk_push at 0x387e835. These are static edges. Sorted inputs
can skip quicksort and its children.

Runtime logs: offline.log retains caller slices, FDE and section hashes,
raw object, target and placed hex, actual object relocations, dynamic
bindings and data checks. ELF VAs, exclusive ends. The replay uses
duration-owners for digest and FDE parsing.

## Reproduce

From root with work/ present, Python 3.12.3, Capstone 5.0.7 detail,
GNU binutils 2.42, rustc 1.95.0. No execution of target or objects.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115
d=$p/duration-promotion-sort
rustfmt --edition 2021 --check "$d/promote.rs"
python3 -B "$d/replay.py" | cmp - "$d/offline.log"
python3 -B "$p/duration-entry/replay.py" | cmp - "$p/duration-entry/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: two builds with --edition=2021 --crate-type=lib -O
-Ccodegen-units=16 -Cllvm-args=-inline-threshold=250 --emit=obj.
Five of nine selected full bodies have equal extent. All 5,557 single
byte flips and five truncations rejected for the equal-length group.

| ELF range | core helper | bytes | raw differences | relocations | placed differences |
|---|---|---:|---:|---:|---:|
|4364dc0..4365042|sort4_stable|642|0|0|0|
|4370010..437023a|insertion_sort_shift_left|554|0|0|0|
|435d080..435d222|median3_rec|418|12|3|0|
|4384f40..43856c6|small_sort_general_with_scratch|1926|20|5|0|
|42be030..42be811|quicksort|2017|42|11|0|

No byte masks. Resolve only compiler relocation fields with S-4-P,
using observed target layout. Median references itself. Scratch calls
sort4 twice. Quicksort references scratch, median, drift and its own
slot. Both panic source locations match all 24 bytes plus relocated
95-byte path. Check the nine-byte message, memcpy import, unwind PLT
and three panic slots. External implementations, panic semantics and
unwind tables remain open. Placement tests consistency with known
addresses and does not predict independent final linker layout.

Controller candidates for rust-core dependency credit only are the
two raw bodies above. The remaining three are placement upgrades for
node115-rsc-435d080, node115-rsc-4384f40 and node115-rsc-42be030,
without duplicate coverage. No registry edits or gate requests.

Unequal source/target extents retained without alignment or credit
are Vec collection 478/718 at 3dcbe40, BTree collection 435/418 at
387e760, driftsort_main 302/262 at 36f0d60 and drift 1457/2076 at
3deffc0. These describe this harness only. Next isolate the allocator
and iterator inlining differences in the 718-byte deque collector.
