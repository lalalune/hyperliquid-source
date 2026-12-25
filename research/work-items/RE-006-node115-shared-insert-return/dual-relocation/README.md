# RE-006 #3915 simultaneous journal and slab growth

Orderbook, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e.

## Reproduce

From repository root with Python assertions enabled run
`bash research/work-items/RE-006-node115-shared-insert-return/dual-relocation/run.sh`.
offline.log records versions, source hashes, FDEs, file offsets, ELF VAs,
bytes, fixture digest and exit status. Build root and trailing spaces removed.
Only independent Rust runs natively. The offline interpreter uses synthetic
addresses, returning diagnostic and copy hooks and disjoint allocator replies.

## Evidence

The two calls per owner in 0x5911890 and 0x5911b30 lead to
[0x58df360,0x58df78b) and [0x58df790,0x58dfbbb). The replay follows
journal growth through 0x59630a0 or 0x5962310 and 0x5963650, then slab
growth through 0x43bbd40 and 0x43bd550. At the second allocator the new
journal pointer, length and record copy are already visible. Both old
buffers remain unchanged. The inserted row copy targets the moved slab.
See the logged relative slots, caller instructions and full insert bodies.

## Implementation and comparison

Earlier journal-relocation compared the journal projection alone during
simultaneous moves. The new insert_both_relocated in
src/node115-priority-three/insert-return/src/splice.rs stages the slab
transition using the pre-splice neighbors and commits both projections on
success. This models final state only. Short journal rejection preserves
live state and is a Rust API control. Scratch can change on rejection.

Each book crosses four journal lengths (0,1,3,7), five slab lengths
(0 through 4), five carries, two quantities and two initial counts.
Compare index, both headers excluding addresses, total, level, eight rows,
prior journal and 77 prefix bytes. Exclude inactive next index at row
24..32 and journal 16..24 on misses. New journal suffix is outside scope.

## Results and limitations

800/800 normal returns agreed, 348 distinct PCs per book. All 32
one-bit corruptions rejected, 14 Rust tests passed and two optimized
archives agreed. No compiled comparison, normalization, allocator internals,
unwinding, registration or gate claim. Next resolve the inactive fields
against explicitly varied synthetic stack input.
