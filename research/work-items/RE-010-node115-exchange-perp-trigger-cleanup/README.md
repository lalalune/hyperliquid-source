# RE-010 · Stored-order cleanup on closing or reversing a position

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which orders survive the second owner scan in 0x23ebea0? Scope is
`src/exchange/src/{perp_trigger_cleanup,perp_match_entry,perp_remainder,perp_fill_priority,lib}.rs`
and `src/exchange/tests/trading.rs`. The ordinary limit path now consumes
the [sign-change set](../RE-010-node115-exchange-perp-fill-effects/)
after the [reduce-only queue](../RE-010-node115-exchange-perp-reduce-queue/).
The batch also removes builder entries for these cancellations.

## Observations

* Two 0x90-byte copies at 0x23edae8 and 0x23edbde carry stack +0x1e8
  via +0x820 to +0x768. 0x23efa2b walks that address set in order.
  The lookup at 0x23efc4b and 0x23efc53 uses book +0xe8. The order
  map at owner +0x20 has a flat 0xe0-byte stride, or a tree with keys
  at node +8 and 0xd8-byte values at +0x60. The set, keys, records and
  links agree with the [peer and parent study](../RE-006-book-peer-links-115/).
* 0x23eff47 advances eight bytes on tag 2. In that common body,
  +0xa0 must be 1 and +0x10 must be 0. These are the reduce-only byte
  and absent parent. The ID is excluded if it equals stack +0x2d0 and
  stack +0xd8 is present. Those two fields come from the optional
  incoming ID at +0xb8/+0xc0 (0x23ec174..0x23ec18a). Ordinary new
  orders have no preset ID.
* After the DEX selection, 0x23f0030 looks up the signed position.
  A zero position always selects the order. Otherwise +0xb2 must
  equal the nonpositive bit, selecting bids on a long position and
  asks on a short one. 0x23f00eb calls 0x23cdb30 with code 10 in
  collected ID order. It copies child IDs, recursively visits them,
  then calls 0x23ce3e0 for the parent.
* The secondary-map path clears peer links at 0x23ce773 and erases
  the map entry at 0x23cf295 via 0x2dca280. 0x23cf3bb and 0x23cf3e1
  select different descriptions according to tag 2. A type-3 record
  of width 696 receives the owner and code at +0xfc and +0x110.
  0x23cf7d9 decrements the nonzero open count at 0x23f673f. These
  orders bypass the ordinary slab margin-release call at 0x23d029c.

## Evidence and boundaries

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-trigger-cleanup/verify.py`.
The offline instruction evaluator starts at 0x23efa2b and stops at
0x23f011a. All user lookups use an existing bucket in a flat ring.
It includes a height-one address set, extreme signed positions,
a preset-ID collision with and without presence, attached orders,
peers, child chains, empty maps and zero and maximal counts.

| Order map | Passes | Users | Orders | Finalizer calls |
|---|---:|---:|---:|---:|
| Flat including wrapped | 364 | 726 | 4,913 | 2,394 |
| Tree including 42 height-one maps | 126 | 236 | 1,666 | 700 |

Both sets compare the recursive finalizer sequence by user, ID and code.
Tree cases observe arguments at 0x23ce3e0 and assume disjoint child trees.
Flat runs interpret that finalizer, link updates and the ring deletion,
check event count and headers, and compare surviving IDs, peer and parent
links and owner counts. Fifteen instruction edits change a compared field.
Raw inputs and both unnormalized output streams remain under ignored
`work/exchange115/perp-trigger-cleanup/`.

Hooks provide allocator, copies, comparisons, positions, diagnostic
marker, account and secondary index services. Descriptions are checked
at their variant and ID boundary with zeroed payloads. The fixture
omits client IDs and uses a zero word at body +0x48, excluding the
special value 10 at 0x23f674f. Rust returns the stored removals separately
and treats the shifted body as a trigger. Description contents, order
activation, mixed slab/map links, tree deletion and secondary indices
need separate evidence. The integrated survivor test seeds the map,
closes a position, cancels IDs 22 and 21 in child-first order, and
checks the cleared peer on ID 23 and the surviving count of one.
No complete placement or module gate is claimed.
