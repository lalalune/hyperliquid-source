# RE-010 #3924 · Paired tree conversion and 65th registration

Action-dispatch, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 26d586cadddff851fb5c10ed97033df712107b12 returned NeedsGrowthOrTree
(before.log, PID removed, rank zero on directly populated 64-row rings
using register_at_capacity). The new register_with_trees takes distinct
node IDs, optional split IDs and copy destinations. It emits live fields
from the final sorted order. The collision-only entry point still works.

## Evidence and inference

offline.log records readelf FDEs, target bytes, calls and branches. See
collision-conversion for the address bulk build. The code miss at
0x3cc9ebf goes through 0x38825b0 to 0x35696a0. The root is 0x250 bytes,
leaves 0x1f0. Child backlinks occupy +0 and +0x1ec. Keys start at +8.
The 0x34fb66e scale and stores at +0x110 and +0x120 show 20-byte
values excluding deque padding. At 0x3569cda repair via 0x35273b0
lifts the last leaf to five entries. Both indexes then have leaf
lengths 11,11,11,11,10,5 and five separators.

The accepted path calls 0x370b790 then 0x3709200. Their nonempty
branches call 0x351a320 and 0x34fb550 and increment both map lengths.
With room, shift the suffix and insert. For a full leaf, the comparisons
at 0x351a368 and 0x34fb57a and subsequent equality branches select
old pivot 4 for slots 0..4, 5 for slots 5 and 6, 6 for slots 7..11.
The first six positions insert left. The rest insert right. The parent
has room for the promoted pair and the new right edge. Later children
change parent indices. The Rust projection computes final lengths while
the Python oracle physically separates the original rows before insertion.

## Replay from root

Python 3.12.3. Versions in offline.log. Shared volume-deque runner uses
rustc --edition=2021 -O on independent source only.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in paired-tree-write collision-conversion; do
  python3 $p/$k/replay.py | diff - $p/$k/offline.log
  sha256sum -c $p/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limits

65/65 paired snapshots matched including both headers, ordered nodes,
edges, backlinks, payloads and copies. Each starts empty, exercises the
existing deque API for 64 registrations, then inserts at independently
permuted ranks covering every position per index including empty code.
8450 lookups, 130 repeat reply checks, 65 ID aliases, 61 missing split
cases and 46 instruction mutations passed. 15 crate tests passed.
Collision replay reproduced before updating its live source digest.

Valid sorted snapshots and successful allocation assumed. Distinct IDs
represent separate allocations. Slack, padding and obsolete moved bytes
are zeroed locally. No captured execution, allocator or failure unwinding
model, compiler identity, masks, placement or gate claim. Next handle a
retry from mixed address-tree and code-deque state after a collision.
