# RE-010 #3919 exchange funding promotion vector

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision a98d33233fd62f4e1cf90ac8cd950bc5d113acbc. MIT probe,
standard library under upstream terms. The foundation-map-float comparison
left the vector collector unmatched at 436 versus 545 bytes. This checks
its actual output before sorting, including split inputs.

## Reproduce

At repository root with rustc 1.95.0, Python 3.12.3 and GNU binutils 2.42,
run the following offline. Only the authored Rust probe runs natively.

    p=research/work-items/RE-010-node115-exchange-funding/promotion-vector
    bash "$p/run.sh" > work/vector.log
    diff -u "$p/offline.log" work/vector.log

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x2dc157b calls 0x23b9ba0 whose call at 0x23b9bc9
enters [0x236bbf0,0x236be11). The static interpreter follows the collector
from entry to return. It requests length times 16 bytes, transfers the
first slice at 0x236bcc0 and handles a single odd row before pairs at
0x236bd70. It releases the input by capacity and returns capacity, pointer
and count at rdi. Empty output uses address 8. Allocator and release are
contracts at verified relative slots. No real allocation failure or unwind.

Test results: 21,024 valid layouts including 8,124 split cases matched
Rust debug and optimized output across 663,763 pairs. Capacities 0, 1, 3,
16, 63, 64, 65 and 128 cover all heads and lengths through min(capacity,64).
Three synthetic offset changes failed on head 63. The funding path uses
64 rows. Smaller lengths are helper controls. Two standalone ThinLTO
builds agree at 422 bytes, still unequal to 545. No masks or byte credit.

Runtime logs: [offline.log](offline.log) includes FDEs, disassembly,
source and result hashes, negative controls and tool versions. No registry
or gate change proposed. Next verify the tree built from these rows and
locate the separator keys before the incoming miss is inserted.
