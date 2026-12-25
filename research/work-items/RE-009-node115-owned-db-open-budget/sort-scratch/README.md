# RE-009 #3910 · Which scratch destructor does the family sort use?

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e.

## Reproduce

From root with work/index, Python 3.12.3, pyelftools 0.33, Capstone
5.0.7, binutils 2.42 and rustc 1.95.0 on Linux x86-64.
The pair-collector build uses an independent Rust rlib and allocator
staticlib, -O, overflow checks, 64 codegen units and ThinLTO. No Cargo
changes, native linking or captured execution.

~~~sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget
for p in pair-collector bulk-builder-data sort-scratch sort-scratch; do
  python3 "$d/$p/replay.py" | diff - "$d/$p/offline.log"
done
~~~

## Evidence

Change types: non-ui

Proof of change: Previously the collector comparison stopped at slot
0x64ec448. Follow its rebuilt symbol and ELF VA 0x5c40b4e through
that slot to 0x5c41320. The scratch count for the large-input path
is max(min(n,250000),ceil(n/2)). Up to 128 records use a 4096-byte
stack buffer. At 129 the heap path requests 4128 bytes. The fifth
argument to 0x5c41840 changes from one to zero at 65. Four indirect
calls there bind to 0x5c3fd30 via 0x64ec440.

Runtime logs: offline.log records complete FDE bytes (file offsets
subtract 0x1000), object bytes, destinations and the 20 exception bytes
at file offset 0x3fdb30. The middle ULEB call-site entry starts at
+194, spans 11 bytes including the call at +200 and selects cleanup
+264 (0x5c41428), action zero. Heap metadata has length zero at +16,
so the local Vec destructor at 0x5c41140 skips the element loop.
The normal heap path calls sized release directly at 0x5c41402.

## Implementation and comparison

Test results: Both previous logs replayed exactly and two fresh builds
agreed. Signed fields use slot or destination minus field VA minus four.
No masks. The section symbol at offset 280 selects the local destructor.
Substituting either previous drop destination failed, as did 2306 code
and 20 exception byte flips.

| ELF VA | Raw equal | Placed equal | Relocations |
| --- | ---: | ---: | ---: |
| 0x5c41320 | 271/292 | 292/292 | 7 |
| 0x5c41140 | 127/136 | 136/136 | 3 |
| 0x5c41840 | 1845/1878 | 1878/1878 | 11 |

## Results and limitations

Three dependency bodies match after placement at observed addresses.
No duplicate text registration or gate requested. Controller can check
the LSDA for overlap. The quicksort child remains 1710 versus 2876 bytes
with both hashes retained. Imports, native release implementation, PLT,
other unwind data and whole-ELF identity remain open. Next isolate
whether the small sort is inlined in the target quicksort.
