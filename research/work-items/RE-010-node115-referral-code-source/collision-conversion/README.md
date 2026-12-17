# RE-010 #3924 · Address conversion survives a taken code

Action-dispatch on Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4ab6590618c8bf27543eaa28c104d67326973ee5 returned the right error
but retained the old ring (before.log, original register call with
copies 5000/5100, PID removed). New insert::threshold::register_at_capacity
accepts explicit allocation IDs and commits the address conversion.

## Evidence

offline.log includes FDE extents, ELF VAs, bytes and operands. From
0x3c19665 address entry runs before code entry and the 0xa7 return.
On a miss above 63, 0x3ccb919 calls 0x387feb0, installing its result
at 0x3ccb9fc. Collection and sorting precede 0x3576110. For consistent
unique sorted input the iterator advances 104 bytes per pair, with
value at +24. Bulk append places 80-byte values first, keys at +0x378.
At 11 keys it climbs, creating a root and right sibling as needed.
Child links start at +0x458 and backlinks at +0x370 and +0x454.
At 0x357672c the last leaf has four keys. Repair reduces its left
neighbor to ten and promotes rank 58, moving rank 59 down to the right.
The code lookup hits and leaves that ring in place (see code-tree).

## Reproduce from root

Python 3.12.3, readelf, Capstone and rustc versions in offline.log.
Shared volume-deque runner compiles independent Rust with --edition=2021 -O.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in collision-conversion deque-registration initial-deques full-deque; do
  python3 $p/$k/replay.py | sed 's/ *$//' | diff - $p/$k/offline.log
  sha256sum -c $p/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limitations

64/64 ring rotations matched a sorted-rank oracle including all seven
nodes, headers, preserved code storage and released ring. 8256 membership
probes, 320 invalid ID and 128 early exit checks passed. 27 instruction
mutations detected. 15 crate tests passed. Three older replays unchanged
before refreshing the live insert.rs digest. Snapshot IDs are distinct
opaque keys. Unused bytes and padding are zero by convention. Assumes
successful allocation and valid sorted indexes. No allocator, transient
copy, sort internals, captured execution, byte identity, placement,
normalization or gate claim. Accepted paired insertion remains open.
