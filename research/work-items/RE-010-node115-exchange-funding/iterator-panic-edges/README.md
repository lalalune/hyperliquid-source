# RE-010 #3919 exchange position iterator failure edges

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3085830cffcfe7bb6c73d55e7f4af0d5219b809a. From root run
`bash research/work-items/RE-010-node115-exchange-funding/iterator-panic-edges/check.sh`.
Static ELF reads and two local rustc builds under work/ex-iterator-edges.
Independent MIT probe, sysroot MIT OR Apache-2.0. No Cargo dependencies.

## Evidence

Change types: non-ui

Proof of change: [Prior comparison](../position-tree-iteration/README.md)
left both Location and unwrap operands open. [edges.py](edges.py) pairs
the branches by their tests, independent of basic block order. In the
iterator reached from settlement at ELF VA 0x42054ff, the failed eax==1
test at 0x4505139 leads to 0x450531d, Location 0x648f350, navigate.rs
173:36. The null parent test after loading +0x2c0 at 0x4505200 leads
to 0x450530e, Location 0x648f338, navigate.rs 560:47. Both indirect
calls use GOT 0x64df830 resolving to 0x1680c10. The independent linked
Rust next_position has the same guards, panic arguments and callees.
This supports an interpretation as two different failed Option unwraps.

Test results: Both build outputs identical. Two of two full 24-byte
file records and their 95-byte paths agree after following RELATIVE
entries on each side. Two of two calls reach the corresponding helper.
The already registered node115-std-1680c10 matches on 17 invariant bytes
of 25, excluding only RIP displacements [10,14) and [21,25). These
resolve to the same 43 message bytes and the panic edge to 0x1680e60
(local core::panicking::panic). Independently shifting the first path
or the helper relocation by one fails comparison.

Runtime logs: [offline.log](offline.log) preserves full FDE bytes, hashes,
symbols, resolved edges, controls and tool versions. No target execution.
The iterator remains 604 versus 588 bytes, no normalization or identity
credit for it. No duplicate registration or gate requested. Panic internals,
unwind and the initial traversal block ordering remain open. Next check
the compact branch through the caller with both slices populated.
