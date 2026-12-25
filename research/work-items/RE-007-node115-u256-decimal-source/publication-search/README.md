# RE-004 #3908 assets | Typed publication search and wrapped copy

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 5420af6c086f70d229fc5a8f06e295ebcd005a9e.
Independent MIT probe of src/node115-u256-decimal-scale/src/lib.rs
with the installed Rust 1.95.0 alloc specialization. No dependency or
Cargo.lock changes. Addresses are ELF VAs, text file offset VA minus 4096.

## Evidence

Change types: non-ui

Proof of change: The [prior map](../publication-map/README.md) recovered
the three caller records and hit/miss semantics. Its preliminary standalone
wrapper measured 306 bytes. Taking the function pointer to the generic
search in [probe.rs](probe.rs) isolates the specialization with the actual
DatedRow layout and signed comparison. It matches both 320-byte FDEs raw.
The probe uses the real Publications::publish for physical split checks.

| Publication FDE | Lookup call and destination | Insert call and destination | Both move branches |
| --- | --- | --- | --- |
| 2dc53e0 | 2dc5566 → 24c9d70 | 2dc5659 → 24bba70 | 24de8f0 |
| 4dd2240 | 4dd23c6 → 57f6400 | 4dd24b9 → 57ee350 | 580fa10 |

Each insert compares remaining length with insertion index at +3d.
JAE at +40 takes the head-decrement path including ties. The other
branch shifts the suffix. Both direct calls lead to the listed wrap_copy.
The two indirect slots 64e5d18 and 64df6b8 have RELATIVE addends 57fdd80
and 1680e80. Their implementation remains outside this comparison.

Test results: Two builds reproduced the same three object bodies and
relocations. Of six FDEs, two searches are raw equal, two copies match
after relocation and two insert_mut candidates differ in extent (293
versus 261, no aligned metrics). Each 725-byte copy matches 698 bytes
raw. For each of nine object R_X86_64_GOTPCREL fields, replay applies
slot + addend - field VA with addend -4. The slot 64df568 is the node's
GLOB_DAT for memmove@GLIBC_2.2.5. No masks. The comparison rejects
the adjacent slot, every single byte toggle and the compiled unsigned
search (283 bytes). Each executable matched 144 signed queries over a
50+19 split and 14912 insertion layouts at capacity 64 including 320
ties. Earlier standalone insert and linked-build experiments gave other
extents (305 for insert and 226 for linked insert_mut). They receive
no credit. Only the relocatable build below is evaluated here.

Runtime logs: [Exact calls, complete bodies, hashes, relocations and checks](offline.log).

## Reproduce

Linux x86-64 repo root, GNU readelf 2.42, Python 3.12 with pyelftools
0.33 and Capstone 5.0.7. Rustc 1.95.0 edition 2024 -O with overflow
checks and simultaneous object and executable emission. Only the
synthetic probe runs. All target operations are static.

~~~sh
set -eo pipefail
p=research/work-items/RE-007-node115-u256-decimal-source/publication-search
python3 "$p/replay.py" | diff -u "$p/offline.log" -
~~~

These are typed links to existing foundation and rust-alloc comparisons.
No new byte registration or gate. The generic call shape does not prove
the original source type, whole publication function, dynamic loader,
allocator or unwind equivalence. Next isolate the insert_mut codegen
difference and validate the grow destination 57fdd80.
