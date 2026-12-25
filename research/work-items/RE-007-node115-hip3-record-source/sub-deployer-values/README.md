# RE-010 #3920 HIP-3 sub-deployer address sequences

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base aacab7fb4ae6b7fe856310b6e10a582adc09d6d6. Static offline work.

## Evidence

Change types: non-ui

Proof of change: The previous implementation stopped after the key.
src/node115-hip3-disabled-record/associations.rs now emits its paired
address array from separately resolved immutable node images. At ELF VA
0x2255c0f the ring value is row +8. Following tuple setup at 0x2255d2f
and successful key emission, 0x2255d76 calls 0x2296e80 with that pointer.
Negating the sentinel overflows at 0x2296e97 and selects the direct path
to 0x223a820 via 0x2296f51. This identifies a concrete DEX caller for
the generic collect_seq comparison previously labelled caller unknown.

A null root forces zero length. Otherwise the next words give height
and count. The count shifted right 32 selects buffering if nonzero.
In the ordinary path 0x25e7940 frames the array and 0x2387b20 yields
items. The cursor descends at +0xe8, climbs via +0 and the u16 at +0xe4,
compares against +0xe6 and crosses at +0xf0 + 8*i. It returns +8 + 20*i.
This implies eleven key slots. The implementation uses equivalent
in-order recursion and checks the parent edges on descent. At 0x223a9a2
the 20-byte key feeds the 42-byte formatter through slot 0x64e4d08,
RELA file offset 0x144d68, target 0x2eabb50. The untrimmed 0x prefix,
lowercase digits and str8 framing agree with sibling schema-addresses.

## Reproduce

Test results: From repository root run
`bash research/work-items/RE-007-node115-hip3-record-source/sub-deployer-values/replay.sh`.
Rust 1.95.0, Capstone 5.0.7 and Python 3.12.3. Two locked offline release
builds agree. All 13 tests, Clippy and formatting passed. The independent
ordered input generator checks 367 sequences through height two including
15/16 framing, null root, empty leaf and every occupancy through eleven.
Twelve malformed images failed locally. Parent links, exact count and
height below 32 are defensive restrictions for valid u32-sized trees.
These checks do not predict invalid native object behavior.

Runtime logs: [Redacted offline replay](offline.log) contains seven complete
FDEs and unplaced compiled Rust from the two comparison packets named
in check.py. The tuple body matched 261/275 raw and 275/275 placed.
The sequence body matched 654/701 raw and 701/701 placed. All 17
PC-relative fields use the recorded -4 addend and checked target VAs,
without additional masks. Each single-field bit flip failed. Binding
target slots leaves independent allocator, panic data and unwind identity
open. These comparisons concern existing generic bodies. No compiled
identity claimed for the new API. Buffered lengths, allocation failures,
vtables and whole-ELF equivalence remain open. No new registration or
gate requested. Next follow the outer tree cursor at 0x23896a0.
