# RE-010 #3919 | Which record shapes select the two entry destructors?

Exchange research allocation, rust-core dependency. Linux x86-64 node
#115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 405a0a38a41865d857838abb9fb6807c25e2fec4 and the adjacent
entry-drop and record-drop probes. MIT, static only. ELF virtual
addresses, exclusive ends. No gate requested.

## Evidence

The outer vector strides are 712 and 696 bytes respectively. 0x2c8a810 calls
0x22feb40 at 0x2c8a840 and 0x2c8a8a0. 0x2c86c40 calls 0x22fcdc0
at 0x2c86c70 and 0x2c86cd0. LEA at 0x2c8a836 and IMUL at
0x2c8a852 use 0x2c8. Their counterparts at 0x2c86c66 and
0x2c86c82 use 0x2b8. The checker also verifies both unwind loops. A .text E8/E9 scan yields 20 and 14
candidate references respectively. The archive retains the surrounding
bytes and enclosing FDEs. This scan cannot establish indirect callers.

Both destructors subtract 2 from the first word, choose 7 on unsigned
borrow and use an eight-entry signed displacement table unless the
index exceeds 7. Each row below gives the entry offset from the
corresponding function start. Table bases are 0x5e9d2c for 0x22feb40
and 0x5e9d0c for 0x22fcdc0.

| First word | Offset | Observed action |
| --- | --- | --- |
| 0, 1, 9 | +0x3f | Tail to element destructor on the record itself |
| 2 | +0x2ef | Return through epilogue |
| 3 | +0xe0 | Nested selector at +8, recursive drop at +8 or +16 and optional 32-byte rows |
| 4 | +0x6f | Byte allocations with capacity at +24 and +128 |
| 5 | +0xa0 | Vector of entries at +8, pointer at +16 and count at +24 |
| 6, 8 | +0x3b | Tail to element destructor on record +8 |
| 7 | +0x55 | Tail to 0x230e2d0 on record +8 |
| above 9 | +0x136 | Split between a ring buffer and ordered tree |

The branch above 9 is an observation about machine code. The probe
does not assume arbitrary input words denote valid Rust values.
For the ring, two loops traverse 48-byte rows and free storage for
8-byte items at row +24. The tree uses 0x24432e0 and tests capacity
at node +8 + 24 times index. The nominal key and value types remain
inferences.

The tag 5 loop at 0x22febf3 uses 0x23023a0 and stride 648. The
loop at 0x22fce73 uses 0x23007c0 and stride 632. A separate call
at 0x2beea63 inside 0x2bee760 also increments by 632. The latter
destructor checks capacities at +184, +88, +472 and +376. Its
conditional dword checks at +48 and +336 differ by 288. The
[648-byte layout](../RE-010-i3919-exchange-entry-drop/README.md)
uses 296 instead. The two halves move earlier by 8 and 16 bytes, accounting
for all ten displacement differences. This establishes the accessed
offsets. Unread padding and the end of the second half are inferred.

## Implementation and comparison

Each layout gets two clean compiler builds. The probe exposes drop
functions to keep nested cleanup out of line and uses a transparent
owner for the element. Its destructor releases the inner value once.
The model assumes valid active variants, uniquely owned allocations,
trivially droppable rows and non-unwinding deallocation. DELTA changes
from 0 to 8 in a temporary copy. Both outer and nested sizes shrink by 16
bytes. Swapping layouts fails at the stride increment and capacity
multiply, offsets 187 and 212, plus ten element offsets outside all
relocations. Identical compiler symbol spellings across separate
builds do not identify identical code.

| Complete FDE and STT_FUNC | Raw equal | Outside fields | Placed |
| --- | --- | --- | --- |
| 0x22feb40..0x22feead | 830/877 | 817/817 | 877/877 |
| 0x22fcdc0..0x22fd12d | 829/877 | 817/817 | 877/877 |
| 0x23007c0..0x230086f | 159/175 | 159/159 | 175/175 |
| 0x23023a0..0x230244f, repeat control | 159/175 | 159/159 | 175/175 |

Each comparison has one match across all same-sized FDEs outside
the fields. Registration excludes the repeat control. The fifteen
four-byte record fields have addend -4. PC32 at 46 binds the table.
GOTPCREL at 128, 489, 607, 668 and 834 binds 0x64df4a0 to 0x635de30.
The remaining PLT32 fields bind the two element references, event,
two recursive calls to 0x230af10, two cursor calls, 0x23125c0 and
unwind resume. The four element GOTPCREL fields use that same slot.
Placements use observed destinations. All eight table PC32 relocations
per build resolve against the compiler function section and reproduce
all 32 target bytes. The checker rejects a one-bit change at every
code and table byte, wrong symbols and addends, and shorter and longer
code extents. census.json retains the operands and raw results.

Each record's 32-byte CIE, 160-byte FDE and 36-byte LSDA agree after
placement. The two landing pads at +850 and +840 release the optional
rows before resuming. The elements have 24-byte CIEs and 52-byte
FDEs without LSDA. No direct vtable operand appears in these bodies.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(59807616e, LLVM 22.1.2). From repository root, census.py runs
cargo +1.95.0 rustc -j 4 --quiet --release --offline --locked
-p exch --lib with -Csave-temps and
-Cllvm-args=-inline-cold-callsite-threshold=0. The locked local
probe uses 16 CGUs, ThinLTO, overflow checks, opt-level 3 and
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
No generated library or target executable is run.

    p=research/work-items/RE-010-i3919-exchange-record-pair
    python3 "$p/census.py" >work/record-pair.log
    cmp "$p/offline.log" work/record-pair.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x22feb40 --stop-address=0x22feead artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x22fcdc0 --stop-address=0x22fd12d artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x23007c0 --stop-address=0x230086f artifacts/node/115/hl-node
    objdump -s --start-address=0x5e9d0c --stop-address=0x5e9d4c artifacts/node/115/hl-node

## Cursor control and limitations

The 16-CGU build's cursor is also 938 bytes, with 798 raw differences
starting at +23 outside its relocation fields. Both versions are
preserved in census.json.

Changing just codegen-units to 2 in the DELTA 0 manifest and
rebuilding twice gives a different cursor at both references.
The checker follows those relocations to the emitted symbol and
compares just the bound FDE at 0x24432e0..0x244368a. The two-CGU
cursor agrees at 906/938 raw bytes and 906/906 outside eight fields.
GOTPCREL at 229, 298, 499 and 904 selects the same deallocator.
At 917 and 932 the slot 0x64df830 resolves to 0x1680c10.
PC32 fields at 911 and 926 select Locations at 0x642fba8 and
0x642fc20. Their lengths, line and column pairs (600,48 and 198,39)
and 95-byte navigate.rs path match. Both path pointers resolve to
0x43a956. All 938 bytes agree after placement. The 32-byte CIE,
80-byte FDE and 20-byte LSDA agree, including the landing pad at
+936. The 877 unplaced record bytes remain identical, but the
element wrapper becomes a five-byte jump to separate drop glue.
This does not establish a single build with both matching callees.
The [existing sysroot result](../RE-002-node115-wave20-mono-link/README.md)
already covers the cursor. No additional cursor credit.

Event and node call
placement does not imply helper identity in this build. The
[separate event comparison](../RE-010-i3919-exchange-record-drop/README.md)
covers 0x230e2d0 under different inlining. The allocator, runtime,
complete component extent and integrated link remain open. Next
check the two outer vector producers for evidence that the
same selector layout holds during construction.
