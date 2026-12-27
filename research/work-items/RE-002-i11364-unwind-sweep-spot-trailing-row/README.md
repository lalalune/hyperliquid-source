# RE-002 · #11364 #3915 · Unwind of the trailing spot writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VA `0x58eeb20..0x58ef281`. The ledger import at `b159dbbb2`
had no verdict for this function.

The [two builds of mapped_row](../RE-006-i3915-trailing-row-destinations/README.md#reproduction)
reproduce the original unplaced body and all 58 relocation spans.
[verify.py](verify.py) uses the object's initial-location relocation to
select the FDE of that symbol. [compiled.json](compiled.json) stores
the compiler CIE, FDE, personality relocation and LSDA. Replay with
`python3 -B research/work-items/RE-002-i11364-unwind-sweep-spot-trailing-row/verify.py`.

Both objects give the same [verdict](results.tsv). The repository's
unwind comparator finds equal range, CIE, personality, call frame program,
exception table and types. The 84-byte FDE includes a 68-byte program
under this convention. All 12 call sites in the 77-byte LSDA agree.
Flipping each byte of the parsed program and table separately gives a
difference in exactly that field (145 controls). Pointers are compared
by their referents under the shared rules. This comparison gives no
whole-section placement or component gate. No node code is executed.
