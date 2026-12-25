# Where does row cleanup resume after a destructor unwinds?

RE-001 #3929, foundation / rust-core. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| FDE start | Caller and decimal offsets | Stack argument | Capacity offset | Row stride | Payload cleanup |
| --- | --- | --- | --- | --- | --- |
| 0x1d9c060 | 0x1e3d700 +535, +550 | rsp+24 | 0 | 328 | 0x2309b80 |
| 0x1da6e30 | 0x1de8cc0 +995, +1046 | rsp+80 | 24 | 352 | 0x23001a0 |

Both loops start at row+16. They save the next payload in r15 and
decrement the count before the call. The exceptional path walks the
remaining payloads with the same stride and destructor, skipping the
one that failed. Both paths scale nonzero capacity by stride for
deallocation. Overflow from negating the capacity selects the boxed
error instead. That path calls 0x1daeb80 and releases 40 bytes.
The error pointer is at +8 in the first layout and +0 in the second.

[Probe](probe.rs) uses opaque, unwind-capable destructor boundaries.
Only the two Result functions are compared. No payload variant names,
external implementations or complete decoder behavior are inferred.
Both compiler sections span 222 bytes. Swapping them fails even after
masking object relocations. [Records](records.json) bind four caller
sites, fourteen placements and local branches. Of 444 bytes, 395 agree
raw and all 388 fixed bytes agree. Each one-byte mutation must break
fixed equality or the destination sequence.

Run python3 research/work-items/RE-001-i3929-row-unwind-pair/verify.py
from the root with the pinned artifact and Rust 1.95.0 Linux target.
The offline rebuild never executes captured code. Next trace which
variants reach 0x2309b80 from the row producer.
