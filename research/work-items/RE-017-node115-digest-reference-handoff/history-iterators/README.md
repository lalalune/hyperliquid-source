# RE-009 #3923 ABCI history iterator descent

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at a265b7aa34465db7251c1e879242165985e074f0. Static ELF VAs only.

## Reproduce

From the root with work/ present, Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0. No Cargo dependencies. Compile only.
The model allocator cannot allocate and must never be installed.

    p=research/work-items/RE-017-node115-digest-reference-handoff/history-iterators
    python3 -B "$p/check.py" | diff -u "$p/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log includes full FDE disassembly, Rust sections,
all relocation sites, target and source hashes and mutation results.
Test results: two clean staticlib object builds agree, including their
relocations. Flags are --emit=obj -Copt-level=3 -Clto=thin
-Coverflow-checks=yes -Csave-temps -Cllvm-args=-dse-memoryssa-walklimit=1.
This last tuning limits dead store elimination. Original flags unknown.
Proof of change: ../demotion-nested and the new default O3 control both
produce 922 bytes per iterator. The tuned build retains cursor stores
after leftmost descent and reaches both complete 938-byte extents.

## Implementation and comparison

The Rust probe adapts ../demotion-nested/layout.rs. Map layout witnesses
use 32+72 and 20+72 bytes. These sizes are not unique. For the first,
parent pointer, parent index, length, leaf size and internal size are
0x160/0x480/0x482/0x488/0x4e8. For the second they are
0/0x3fc/0x3fe/0x400/0x460. Both add twelve eight-byte edges.
The three caller PLT32 records agree with the two next wrapper targets
at corresponding offsets in the owning destructors (target calls at
0x57db116, 0x57db1b6, 0x57d8766). This checks edges only.

Each of 0x51dfbc0 and 0x51dda90 has 851/938 raw equal and 883/938
equal after clearing eight four-byte RELA fields with addend -4.
Four GOTPCREL references reach release slot 0x64df4a0, two reach
0x64df830 and two PC32 fields address panic locations. No instruction
reordering or register masks. Zero raw, zero normalized-only, two unmatched.

The differences cluster in child descent and result stores. From +0x50
through the branch to +0x2bd the replay interprets decoded operations
on synthetic disjoint nodes and outputs, index 3, heights 0..33.
The first read selects edge 4, then edge 0 at each lower level.
Height zero instead increments the cursor index. The target writes the
result before the cursor, Rust in reverse order, with rax/rcx roles
changed. Read sequences and final six words agree for these cases.
Changing child displacement, the stored zero or the release slot fails
the corresponding check in each body.

## Results and limitations

Existing foundation rust-alloc census entries cover these two VAs.
No new registration or gate. This does not establish aliasing behavior,
all paths, original types, allocator identity or ELF equality. Next
compare the two panic records and resolve the indirect unwrap target.
