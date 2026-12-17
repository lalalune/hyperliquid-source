# RE-010 #3919 exchange position iterator through funding settlement

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 11c63ccd12faa4b60b0a92a0767b901b5ca105c5. From root run
`bash research/work-items/RE-010-node115-exchange-funding/position-tree-iteration/check.sh`.
Static target interpretation and local Rust only. MIT probe, Rust sysroot
MIT OR Apache-2.0. Output and intermediates go under work/ex-position-tree.

## Evidence

Change types: non-ui

Proof of change: The prior rate lookup probe varied the rates backing
store with a single compact position. This holds rates in a leaf and
changes the position store. [probe.py](probe.py) follows the mapper
0x3914040 into 0x4205370 and the E8 at ELF VA 0x42054ff to 0x45050e0.
At 0x4205504 it checks both returned pointers against independently
enumerated node slots and the final null key. Values stride 64 from node
base and keys stride eight from +0x2c8. An exhausted child ascends via
+0x2c0 and edge +0x320. The iterator yields the parent pair and resumes
from its right child's leftmost leaf. Two levels require ascending twice
at index 35, the first key above 2^63. All keys alias oracle index zero.

Test results: 65 positions use six leaves of ten and five separators.
71 use twelve leaves of five, two internal nodes of five and one root key.
Each batch supplies up to four consecutive rates of 0.25. Across 35
mapper returns the target visited 2383 pairs, including internal entries.
All 136 positions were selected once, with 134 records after skipping
size zero at index 37 in each tree. Both Rust builds matched all 35 rows.
Redirecting the right child to the left and halving the value stride
failed address checks at indices six and one. [compare.rs](compare.rs)
also checks wrapped deque writes and tree writes through the independent
[iterator](positions.rs) before projecting rows into the existing Rust
settlement implementation. Actual Rust tree shape is unconstrained.

Runtime logs: [offline.log](offline.log) contains versions, hashes, FDEs,
both raw bodies, relocations, disassembly and target rows. Columns are n,
start, record count, total, cross balance, then key/payment/size/notional
per record and isolated balance plus three accumulators per selected
position as unsigned words. Both sides check unselected state separately.

## Full function comparison and limits

One unmatched extent, zero raw or normalized matches. Candidate for
controller review as extent-mismatch only, exchange iterator next_position
at 0x45050e0..0x450532c (588 bytes), SHA-256
260744aab6de67b0a237a754641a031e62bf649004a9796cf479096d24f3cbe8.
The two complete 604-byte compiler sections have SHA-256
b53806b4b0cd3097386d10e234cdd42c1c8c8669a4765f86ef8ed9a3f96e75b7.
No padding, trimming or masks. At offset 0x65 the compiler branches on
zero to initialization while the target branches on nonzero to traversal.
Two Location and two unwrap_failed operands remain unlinked. The iterator
uses standard collection methods. Nominal types, production integration,
allocation and panic paths remain open. Parent allocator and logging
contracts apply. No admission threshold, gate or matched bytes claimed.
Next compare block ordering in the integrated mutable map specialization.
