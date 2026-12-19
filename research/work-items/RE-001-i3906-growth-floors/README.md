# Why do these two grow_one bodies choose different first capacities?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| FDE start | Indirect slot | Calls | Stride | Alignment | Initial capacity | finish_grow |
|---|---|---:|---:|---:|---:|---|
| 0x59622a0 | 0x64e6e60 | 3 | 336 | 16 | 4 | 0x5963650 |
| 0x43bd1d0 | 0x64e6118 | 12 | 1296 | 8 | 1 | 0x43bd550 |

In the first function the doubled capacity is compared with five.
CMOVAE keeps the doubled value above four. Otherwise the result is
four. In the second function CMOVNE selects twice the old capacity
when the old value is nonzero. Zero becomes one. The 15 indirect calls
have a compare and JNE before the argument setup. Their addresses and
skip targets are recorded in records.json.

The Rust probe pushes arrays matching the observed R8 and R9 arguments.
Five host pushes reproduce the capacity sequences 4,4,4,4,8 and 1,2,4,4,8.
The Linux object comparison uses two codegen units and LLVM inline
threshold 100 to keep the two finish_grow calls out of line. The first
callee is registered as node115-coll-w12-5963650 and the second as
node115-w20-unattributed-b-43bd550. Both failure edges use 0x64df498,
whose relative relocation targets 0x141e264. Neither callee is credited.

Two complete FDEs compare 188/199 raw and 183/183 outside four fields.
A single-bit flip at each offset breaks the comparison at 183 positions
and changes an edge at the other 16. Static target analysis only.
Array shapes establish size and alignment. Recover the application types
by following stores after the caller capacity checks.

Run from the repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu,
Capstone and the pinned FDE index

    python3 research/work-items/RE-001-i3906-growth-floors/verify.py
    PYTHONPATH=tests python3 -m unittest test_growth_floors_115
