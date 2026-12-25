# RE-006 #3915 — shared insert growth layout and error dispatch

Linux x86-64 orderbook #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a1786081cb34a49e65d3a9158ab61a5b05821cc4. Independent MIT Rust in
src/node115-priority-three/insert-return/src/journal.rs.

## Reproduce

From repository root run
`bash research/work-items/RE-006-node115-shared-insert-return/growth-layout-dispatch/run.sh`.
Keep Python assertions enabled. offline.log retains tool versions, hashes,
ELF VAs, FDE extents, bytes and direct comparison inputs. Build root and
trailing whitespace removed. The static evaluator uses synthetic addresses
and allocator returns. Only reconstructed Rust runs natively.

## Evidence

See growth-error-state for the actual insert xrefs in 0x58df360 and
0x58df790. This replay starts at their three growth helpers. Journal
helpers 0x59630a0 and 0x5962310 call 0x5963650. Slab helper 0x43bbd40
calls 0x43bd550. Each wrapper multiplies capacity by stride and checks
overflow and the bound 2^63 minus alignment. Here alignment is eight.
The last old capacities permitting a doubled layout are as follows.

| Storage | Stride | Last old capacity |
| --- | ---: | ---: |
| A journal | 696 | 6625985658660040 |
| B journal | 712 | 6477087104532848 |
| Slab | 272 | 16954728008924220 |

One more row in each case bypasses the allocator. The wrapper returns
a zero alignment word and leaves the third word unspecified. The common
dispatcher 0x141e264 selects 0x141e280 on zero, reaching 0x1680e80.
With a null allocation, 0x141e251 swaps the two arguments before
0x5c827a0 receives the requested bytes and alignment eight. Both error
paths preserve the header. The normal return installs capacity and
pointer and preserves length. All indirect targets above are resolved
through relative relocations in the authenticated image.

## Implementation and comparison

Previously relocation checked unsigned products and relied on slice
length to reject unusable destinations. Storage::growth exposes the
representable layout before storage is supplied. Journal relocation
now uses this check. The Rust checker compares route, allocation size,
alignment on null, capacity and installed pointer. The Python replay
also checks preserved length and old pointer on failure. Output columns
are storage index, old capacity, synthetic reply, route (0 size limit,
1 null, 2 success), requested bytes, forwarded alignment or zero,
final capacity and pointer. Nine old capacities per stride include zero,
minimum growth, both sides of the limit and the largest valid old layout.

## Results and limitations

54/54 agreed, including 12 size rejections, 21 null replies and 21
normal returns. Thirty bit corruptions rejected. Thirteen Rust tests
passed and two optimized archives agreed. No real storage allocation at
these sizes, impossible old layouts, handler internals or unwind effects
are claimed. No compiled identity, masks, registration or gate requested.
Next compare successful slab and journal movement together through the
same allocation wrappers and the final neighbor writes.
