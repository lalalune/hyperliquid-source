# RE-009 #3923 ABCI nested history cleanup and exceptional map release

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 6a89ab6cd5c2a8f9462b591096c4c5aa2d40d923. Static ELF VAs.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7, GNU binutils
2.42 and rustc 1.95.0. No Cargo dependencies or captured execution.

    n=research/work-items/RE-017-node115-digest-reference-handoff/demotion-nested
    python3 -B "$n/check.py" | diff -u "$n/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log records raw disassembly, object bytes,
relocations and destinations, differences, CIE, FDE and LSDA bytes.
Proof of change: ../demotion-deque traced six calls to 0x57db080
from the two history span destructors. Its 432-byte candidate could
not be compared at equal extent. This Rust variant exposes both
owning iterator next operations to keep dying_next out of line,
and models the observed release ABI (pointer, byte count, flags zero)
using a compile-only allocator. It cannot allocate and must never
be linked into a runtime. Layout representatives retain the earlier
32-byte prefix and two 32-byte flat/tree alternatives. Original
key, value and container types remain unknown.

The PC-relative LSDA at 0x3ce9a8 establishes the exceptional handoff.
A throw at 0x57db116 enters +0x14d, preserves the exception and
passes the second owner at +32 to 0x57d86d0. That function tests
the capacity niche, skips a zero capacity, tail-releases 96 times
capacity through 0x64df4a0 or loops on 0x51dda90. The normal second
tree path uses that same iterator. A failure at +0x157 goes to
+0x164 (negative filter, panic slot), whereas the normal second
iterator call +0x136 has no landing pad. The ordinary resume path
calls 0x63f0a50. See ../demotion-unwind for CIE interpretation.

## Implementation and comparison

Test results: two clean rustc --crate-type=staticlib --emit=obj
-Copt-level=2 -Clto=thin -Coverflow-checks=yes -Csave-temps builds
agree on extracted records and bytes. The object selector excludes
the extra non-CGU object. Both wrapper relocations identify their
specific iterator sections. Only four bytes at each PLT32 or GOTPCREL
field with addend -4 are normalized after destination checks.

| FDE | raw equal | normalized equal | residual differences |
| --- | --- | --- | --- |
| 0x57db080 | 323/362 | 347/362 | 15 |
| 0x57d86d0 | 155/171 | 162/171 | 9 |

Zero raw matches, zero normalized-only matches, two unmatched.
At +0x57 and +0xf9 in the first and +0x52 in the second, the
target loads rdi before the size calculation. Rust loads it after.
The imul or shl/lea reads rax and writes rsi or rax/rsi, independent
of that pointer load for valid inputs. Instruction encodings agree
under this ordering check only. No scheduling masks or byte credit.
The nested LSDA through its type base matches 32/32 raw, excluding
trailing zeros. Rejected a low-bit flip at each of 533 code and 32
table bytes, release flags 1 and the opt-level 3 candidate.

## Results and limitations

The foundation catalogue already covers these addresses with other
builds (node115-rsc-57db080 and node115-w20-unattributed-b-57d86d0).
No new registration or gate. This ties actual exception metadata
and both iterator call relationships to one independent compilation.
Both iterator bodies remain short (890 or 922 versus 938 each).
Next isolate their first divergent branch and allocation call context.
Allocator implementation, personality, full CFI and ELF remain open.
