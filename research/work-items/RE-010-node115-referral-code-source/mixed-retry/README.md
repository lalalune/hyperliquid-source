# RE-010 #3924 · Retry referral registration after a code collision

Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base eb6e0edfa3d10615d32e5ef74ac01f2e9921b152. Action dispatch.

## Evidence

The second collision in retry.rs returned NeedsGrowthOrTree on base
(before.log, PID and traceback removed). The FDE and byte checks in
offline.log show why conversion cannot simply run again. At 0x3ccb79d
a 64-entry tree skips flattening. The branch at 0x3ccb8ba takes the
existing root and 0x3ccbaaf follows its edges. At 0x3cc9e77 a hit
skips the conversion at 0x3cc9ebf and the caller emits 0xa7 at
0x3c196fc. A miss above 63 takes the conversion. See paired-tree-write
for the two insertion calls, split operands and independent oracle.

The Rust projection now stages the selected leaf, promoted separator
and shifted backlinks using existing node IDs. On success only the code
deque converts. The address allocation array is deliberately all zero
on retry. Unused bytes are outside the claim.

## Reproduce

From root with Python 3.12, Capstone and rustc versions in offline.log
(the shared runner uses rustc --edition=2021 -O on Rust only).

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in mixed-retry collision-conversion paired-tree-write; do
  python3 $p/$k/replay.py | diff - $p/$k/offline.log
  sha256sum -c $p/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limitations

65/65 retry snapshots match the direct paired oracle byte for byte in
the snapshot format, covering all slots on both sides. 65 repeated
collisions preserve memory, 65 corrupted child indices fail atomically,
12 instruction mutations detected. Both prior replays reproduced and
15 crate tests passed. make verify passed at base. catalogue-check
reported stale README.md before edits. No captured execution, masks,
allocator, placement or full gate claim. Assumes sorted consistent
indexes and fresh allocations. Next handle subsequent paired tree writes.
