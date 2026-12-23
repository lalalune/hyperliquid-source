# RE-009 #3923 ABCI ring insertion and publication

Change types: non-ui

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d718358ec051fbd51bacefab7a116a1ba0706cd5. Independent MIT Rust in
src/node115-abci/src/apply_block_115.rs. Dependencies and Cargo.lock unchanged.

## Evidence

ELF VAs in target.log. Both callers 0x5a03fb8 and 0x5a04708 pass to
the map writers, which search via 0x57f8bb0. A miss AND unsigned old count
>=64 at 0x4dd4758 or 0x4dcea48 branches into conversion. A hit uses
the wrapped index to exchange 32 bytes at row +8, including at count 64.
Misses below 64 call 0x57ed830 or 0x57ebe60. For a full buffer the four
RELATIVE slots at the end of target.log link both paths through distinct
wrap handlers to 0x5962770. This requests max(4,2*C) slots of stride 40.
For full C with head H>0 the high span length is C-H. At 0x57fdef0
and 0x57feff0 high <= H selects moving high to the new end, otherwise
low moves beyond the old end. Additional space always fits H. Zero head
bypasses relocation. At 0x57ed870 and 0x57ebea0 unsigned suffix >= index
moves the prefix and decrements head modulo capacity, even on the first
insert. The other arm leaves head unchanged.

Inference assumes successful allocation, valid addresses and sorted unique
logical entries. The length checks at 0x5a03fc1 and 0x5a04711 apply even
after replacement. For the cutoff and packed suffix use sibling work items
RE-009-node115-root-history-flat-retention-rank and
RE-009-node115-root-history-flat-survivor-publication. The returned old
digest and cutoff expose intermediate values for testing.

## Reproduce

From repository root on Linux x86-64 with versions in checks.log and target.log:

    d=research/work-items/RE-009-i3923-apply-block-emulation-115/ring-write
    bash "$d/replay.sh"
    bash "$d/controls.sh"
    cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Static readelf and Capstone only on #115. Complete helper FDE disassembly,
caller prefixes and full body hashes. Offline debug crate plus optimized
standalone Rust comparator. Controls compile private copies under work/.
Test results and runtime logs: checks.log. The host LZ4 test stays ignored.

## Implementation and comparison

Proof of change: the previous adapter could only split a ring. The new
publish_ring_row models writes, old values, physical head and packed
retention. For lengths 0..65, capacities N,N+1,N+7, every head and every
key or gap, the independent standard VecDeque reference fills spare slots
after each operation to observe the head via the second slice. All 576876
supported results agreed. 26398 promotion cases declined unchanged.
Five invalid descriptors were rejected. Three single-condition mutations
were detected. No captured execution, compiled identity comparison,
normalization, registry or gate claim. Allocator failure, physical copies
and whole application wiring remain open. Next recover initial tree
occupancies for a missing row at 64 and above.
