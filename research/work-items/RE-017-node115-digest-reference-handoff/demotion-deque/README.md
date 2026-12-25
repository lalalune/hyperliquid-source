# RE-009 #3923 ABCI nested history release after demotion

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 3a80189b068b52ca0d19520566487df113836617. Static ELF VAs.

## Reproduce

From repository root with Python 3.12.3 assertions, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0. No captured execution or linking.
layout.rs is a standalone alloc layout probe. No Cargo dependencies.

    r=research/work-items/RE-017-node115-digest-reference-handoff/demotion-deque
    python3 -B "$r/compare.py" | diff -u "$r/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log preserves raw target disassembly, compiled
sections and RELA records, source hash, compiler identity and differences.
Proof of change: ../demotion-drain stopped at 0x585c6e0. Recheck all
four incoming +0xde edges. The two physical deque spans and their
exception paths call 0x57db080 at row +32 with 96-byte stride. When
the first span unwinds, 0x585c7ed delegates the second to 0x57e1410.
Its two nested calls bind to the same 0x57db080. Both nested flat
paths use slot 0x64df4a0 with sizes capacity * 104 and capacity * 96.
Tree paths reach 0x51dfbc0 and 0x51dda90 respectively. Their count
offsets are 0x482 and 0x3fe. Leaf/internal sizes are 0x488/0x4e8
and 0x400/0x460. Given eleven keys and values after an eight-byte
parent and before two bytes of parent index, these imply 104 and
92 bytes per combined pair. In particular the second tree need not
use the padded 96-byte deque stride. The u64 key and value array
choices model those widths only. Original types remain unknown.

## Implementation and comparison

Test results: two clean rustc --crate-type=lib --emit=obj -Copt-level=3
-Clink-dead-code builds agree on all three extracted sections and their
relocations. Deque and guard match 262/294 and 102/116 bytes raw,
294/294 and 116/116 after zeroing only four bytes per recorded PLT32
or GOTPCREL field. The checker binds nested and guard section identities,
resume PLT destination and panic slot (panic role inferred). It rejects
one low-bit flip at every byte and a compiled 40-byte prefix instead
of 32 for both. The initial iterator check incorrectly required both
size immediates in esi. The log shows eax for leaf and esi for internal.

## Results and limitations

The catalogue already covers the individual foundation windows
node115-rsc-585c6e0 and node115-rsc-57e1410. This adds caller context
and a single-build comparison following their actual relocations.
No new registration or gate. In this same build nested drop differs
in extent (432 versus 362). The outer matches do not close it.
No LSDA, allocator, full iterator or whole-node identity. Next compare
the nested tree loops and extra calls with the 362-byte target.
