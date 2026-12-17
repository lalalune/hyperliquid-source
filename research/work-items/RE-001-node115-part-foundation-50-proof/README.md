# RE-001 #3906 · Foundation 50 · Nested ring selection

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested against base `1b157f6da57ee103d6ebe0dab58b7fa07f735f00` with the
integration test in this change. Which physical row feeds both iterators
when the inner ring wraps?

## Evidence

- Change types: non-ui
- Test results: From the repository root run
  `python3 -u research/work-items/RE-001-node115-part-foundation-50-proof/verify.py`
  with Capstone, pyelftools and Rust 1.95.0. The verifier builds the library
  and test source as objects with overflow checks and opt-level 3, compares
  symbols and runs locked offline release Cargo tests with two build jobs.
  Four library tests and one integration test passed. Run
  `sha256sum -c MANIFEST.sha256` inside this directory.
- Proof of change: The prior census test checked only success for nonempty
  rings. The new Rust test reconstructs the 64-byte row lookup and checks
  physical labels, both half addresses and exact logical indices across
  11,969 layouts. Both element types match the same 83/83 bytes without
  masks or relocations. This adds zero registered bytes.
- Runtime logs: [offline.log](offline.log) contains the static comparisons,
  disassembly, mutation rejection and Rust output. No captured code ran.

## Observations

The [ring packet](../RE-001-node115-ring-offset/README.md) left the
caller unbound. The [expiry analysis](../RE-008-node115-staking-jailing/vote-expiry/README.md)
identifies first and subsequent scans. The verifier checks three PC-relative
FDE records directly and walks direct branches from each entry, assuming
call fallthrough within the extent. It stops at the final call at
0x3d6edc8. An initial walk incorrectly continued to the exclusive end
0x3d6edcd. Exceptional edges and callee return behavior are unproved.

At 0x3d6ec5d R15 receives [RBP]. NEG/JNO selects the ring arm except for
the high-bit-only sentinel. The call at 0x3d6ecb8 passes RBP and 1.
The leaf overwrites RSI before reading it on the nonempty path.
A set AL low bit or RDX >= [RBP+24] branches to 0x3d6ed12. Otherwise
the caller adds [RBP+16], subtracts R15 once if needed, scales by 64
and adds [RBP+8]. Calls at 0x3d6eceb and 0x3d6ecfa pass this address
and this address plus 32 in RSI to 0x3c6d3d0 and 0x3c6d260.

Independently, 0x4230433 enters an inline lookup at 0x42304b8.
For valid capacity C, head H and length N, zero length exits at
0x4230511. The strict branch at 0x42304d7 selects C-H when below N.
Otherwise each halving step adds exactly the decrement until one
remains, yielding N-1. The same single wrap and 64-byte scale appear
at 0x4230517..0x423052f. Changing JB to JBE in a private copy of the
leaf at 0x45514f5 would select N on equality and fail the caller guard.
The raw comparator rejects this mutation.

## Inferences and limits

A valid nonempty deque therefore selects the final occupied slot before
wrap if H+N <= C, and physical slot zero otherwise. With C=5, H=3,
N=4 the index is 2 and the slot is 0, while the back occupies slot 1.
The initial test expected 5,456 disagreements and failed with 4,960.
For capacity C, heads 2 through C-1 contribute H-1 lengths apiece
with at least two wrapped rows. Summing gives choose(32,3) = 4,960.
The test covers capacities 0 through 32 including one zero-capacity case.

The crate uses std/core with no external Cargo dependencies. The census
library holds the leaf and enum visitors. The enums, fields, assets and
expecting wave3 units compile alongside it and have no role in this
lookup. The integration test leaves the hash-pinned library intact.
The seven assigned starts already appear in the catalogue. Only the
ring leaf was re-compared here. Both u64 and opaque paired rows generate
identical leaf code, so the stride comes from the callers. Neither the
original types nor multi-row reachability in the application is established.
No identity claim for either caller, tree arm, iterator internals or gates.
