# RE-006 #3915 · Spot admission by exchange identity

Orderbook, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b6ffb16b6305ac95ab219e758202d22cbc9ab185.

## Evidence

Change types: non-ui

Proof of change: Book::check_first formerly required an injected blocked_user
answer even with every other table supplied. In src/node115-order-group-admission
the consumer now accepts users::Users directly. The replay constructs it
without any SpotChecks implementation. Prior injected callers remain covered.

At ELF VA 0x5af1c16 only zero minus the signed minimum overflows. That
sentinel selects the tree at exchange +0x1590 with height at +0x1598.
20-byte keys begin at node +0x7f0, length +0x8ce, children +0x8d0.
Otherwise 0x5af1ce4 passes exchange +0x1588 and a stack copy of the
identity to [0x57f8ff0,0x57f91cd). Zero in RAX or an inline tree match
stores 0x1d before token classification. Names are inferred. The key is
the only interpreted part of each 208-byte deque entry.

Test results: run from repository root on Linux x86-64 with Python,
Capstone, GNU binutils and rustc 1.95.0

    p=research/work-items/RE-010-node115-order-group-admission
    bash "$p/spot-users/check.sh"
    bash "$p/spot-backlink/check.sh"
    make verify catalogue-check

Runtime logs: offline.log and regression.log (checkout prefix redacted).
Each profile passed 23 tests and 1924 new plus 2160 regression cases.
The static interpreter starts at 0x55650b0 and retains spot-backlink's
heap and scratch assumptions and 345-byte comparison. The old callback
trace is empty. The only added primitive is unsigned 20-byte comparison
at the six memcmp sites. All eight heads, empty, singleton, split and
full rings, empty tree, leaf, separator and both children are included.
Checked RAX and RDX against membership and insertion rank on ring paths.
274 hits, 825 backlink failures and 825 continuations. Flipping the first
or last query byte in Rust alone changed 274 or 548 records respectively.

Two standalone builds of consumer/users.rs compare one complete FDE.
records.json and rebuilt.hex retain the raw section, 462/477 equal bytes
before binding and 477/477 after resolving all five emitted GOTPCREL
fields to the verified memcmp slot. No masks. Six bit flips broke equality.
This reproduces node115-dep-action-wire-vault-57f8ff0, already counted.
Cargo release may outline the search separately. No linked crate, inline
tree identity, corrupt container, whole caller or progress gate claim.
Next follow 0x517c278 into pricing and the spot notional guard.
