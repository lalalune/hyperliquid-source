# RE-006 #3915 — when does insertion switch level storage?

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ca713043cbb7f160e486436758a22eee8a3b3900. Independent Rust in
src/node115-order-ring-growth/prune.rs with existing dependencies.

## Reproduce

Run `bash research/work-items/RE-006-node115-order-ring-growth/level-insert/run.sh`
from repository root with Python assertions enabled. offline.log records
tool versions, source pins, test output, FDE hashes and selected instructions
with bytes at ELF VAs. Checkout prefix removed. Static target analysis only.

## Evidence

Both append owners pass level +0x50, saved qword, saved dword and insertion
result into 0x4dbe910. NEG overflow identifies the tree sentinel. A length
below 32 triggers the same collector as tree-drain before lookup, even on a
replacement. Other trees branch to 0x4dbec5e. Flat lookup at 0x4dbeab0 uses
the raw-matched flat-search comparator. A nonzero miss tag AND unsigned
length >=64 takes the old deque into 0x5167840, which calls 0x5ba5be0
and 0x4cba080 and returns the three tree words. The new key is handled
after promotion. At smaller lengths 0x57ef760 inserts at the returned
index. Equal distances move the front. Both directions call 0x5817e50,
the wrap_copy body compared in flat-drain. Each row occupies 24 bytes.

Tree search compares node dword against query then query qword against
node, descending through +0x118 edges. Equality joins flat replacement
at 0x4dbebfa with RSI pointing at the value. RDX gets the previous value
and EAX becomes one. A vacant leaf reaches 0x51edf20, which delegates
nonempty insertion to 0x4c5c0a0 and increments length at 0x51edff3.
Successful new entries return zero in EAX.

## Implementation and comparison

Previously Levels supported expiration only. The new insert models the
observed state transitions for valid unique sorted maps. Two optimized
object builds agree. Rust insert is 3660 bytes vs 1215 in the target,
no masks or aligned credit. Tree collection and insertion use alloc.
Their internal node shape, sorting, allocation and panic paths, complete
caller and callee identity and whole ELF equivalence remain open.

## Results and limitations

15 tests passed. The independent logical oracle enumerates priority ranks
without Key::cmp and checks old payload, every resulting row and storage
form. It checks observed split lengths on spare-capacity flat inputs.
168192 cases include 864 promotions, 14688 large flat replacements,
18432 short trees and 324 split ties. Sizes over 64 and short trees are
synthetic boundary probes. Both threshold bit mutations were rejected.
No registration or gate requested. Next join the map update to the ring
write using the shared call result.
