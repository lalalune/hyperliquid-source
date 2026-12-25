# RE-007 #3916 • Tree values in the spot balance guard

Risk, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 58a4090b7fd8a802417a00925de880b09e8f0371.
Independent MIT Rust in src/node115-risk-spot-balance-guards/src/selection.rs
and tests/collector_tree.rs. Previously only the ring branch could supply
collected rows to this guard. The tree variant now borrows entries, supplies
the checked total to the guard and returns the owned tree only on success.

## Evidence

offline.log contains selected instructions with bytes in ELF VA coordinates.
The caller FDE is [0x3bf4430,0x3bf48df). replay.py decodes four rel32 calls,
resolves actual .eh_frame extents and checks the complete target bodies
against the catalogue. The collector at 0x3c6ddd0 and guard at 0x3bf4950
already have relocation-qualified comparisons. The iterator at 0x37c2ef0
and drop at 0x392e6b0 already have raw-equal sysroot comparisons.

* R15 at 0x3bf45b1 minus one gives 1<<63. Equality at 0x3bf4691 selects
  the tree. A null root forces zero remaining, otherwise [rsp+0x28] gives
  the count. Its copy at rsp+0x70 is iterator+0x40, decremented by next.
* For this branch the iterator tag is zero or one. At 0x3bf47d3 the
  iterator returns a key pointer in RAX and value pointer in RDX. At
  0x37c30c1 the key address is node+184+20*i. The value lies at node+16*i.
  The caller stops on null RAX and reads the second qword at RDX+8.
  The adjacent collector-ring packet covers the shared carry path.
* Guard failure forwards the error byte and calls tree drop with rsp+24,
  the original root/height/count. Success copies the entire 32-byte result.
  The type aliases represent layout only. Key semantics and original Ord
  remain unknown. Carry counts can depend on order, so tests use ascending
  byte keys with the representative Rust ordering.

## Reproduce

From the root, Linux AMD64, rustc 1.95.0, GNU binutils 2.42, Capstone
5.0.7, existing Cargo.lock. Only reconstructed Rust executes.

    p=research/work-items/RE-007-node115-risk-spot-balance-guards
    for d in collector-tree collector-ring collector-selection; do
        python3 "$p/$d/replay.py" | diff -u "$p/$d/offline.log" -
    done
    cargo test --release --offline --locked --manifest-path src/node115-risk-spot-balance-guards/Cargo.toml
    (cd "$p/collector-tree" && sha256sum -c MANIFEST.sha256)

Two replay builds produced identical logs. 564/564 cases passed against
a u128 reference with decoded value stride and offset. Wrong word, skipped
entry and suppressed error each failed. All 11 crate tests passed, including
empty trees, multiple levels, repeated carries, synthetic errors and
preservation of the first entry address. Both earlier replays matched.

## Limits

Isolating Iterator::next as a Rust function pointer yielded 520 bytes
against 552 in the target. Both hashes are in offline.log. An exploratory
forwarding wrapper also differed (536 bytes). No padding, masking, aligned
comparison or new registration. The catalogue figures describe earlier
builds. No full caller identity, allocator, cleanup on unwind, or gate claim.
Collection, diagnostics and guard remain callback boundaries. Next trace
the 0x3c6ddd0 choice of representation back to its producer inputs.
