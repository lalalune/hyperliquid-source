# RE-006 node 115: order-link twins, adopt 0x58edb20 / 0x58ee320 and link 0x58f87f0 / 0x58f8d30 (partial, unequal extent)

Component: orderbook. Two pairs of twins (spot first, perp second) that rebuild the parent / child / peer links of a
book order.

## Observations (from the node 115 disassembly; numbers recorded in offline.log and compiled.json)

- adopt 0x58edb20..0x58ee311 (spot) and 0x58ee320..0x58eeb11 (perp), 2,033 B each, frame sub rsp, 0x78. The two are
  equal apart from call and rip-relative displacements. Arguments: book, user (20 bytes, by pointer), parent oid,
  children Vec<u64> (by pointer). The parent is looked up inline (by-oid index 0x4ef4010, slab entry 0x110 B with user
  at +0xf8, else the user's waiting orders: L1Map Small search 0x57f7bd0 / Tree walk, waiting search 0x57fbf50 /
  Tree walk). If found, each child id that is not already in terms.links.children (+0x30 Vec, linear compare loop)
  is pushed (grow_one through the GOT). Then, whether or not the parent was found, every child is looked up the same
  way and its terms+0x10 parent link is set to Some(parent). The children buffer is freed at the end.
- link 0x58f87f0..0x58f8d2d (spot, calls find 0x58ec190, pair 0x58e48e0, adopt 0x58edb20) and 0x58f8d30..0x58f926d
  (perp, calls find 0x58ebea0, pair 0x58e4300, adopt 0x58ee320), 1,342 B each, frame 0x78, equal apart from
  displacements. Arguments: book, user (by pointer), oid, terms (by pointer). It reads the parent (+0x10/+0x18),
  group (+0x20/+0x28) and children (+0x30..+0x40) fields first, retains the children for which find returns Some
  (user copied to a stack slot for every find call), calls adopt(user, parent, vec![oid]) when the parent tag is 1,
  and when the group byte has bit 0 set (Peer) and the peer is found inline, pair(user, oid, peer). Then
  adopt(user, oid, children), and the Option<Linked> legs buffer at terms+0x58/+0x60 is freed.

## Result (partial)

record.py builds book.rs (the book.rs of RE-006-node115-orderbook-p03-modify-58f9270 plus the link! macro at the end)
with the build() of RE-006-node115-orderbook-p03-lifecycle/census.py: rustc 1.95.0, rlib at 1 codegen unit,
thin-LTO bin, post-LTO object read; nothing built is run. Built adopt 2,055 B (398 of 465 target instructions equal
with registers masked) and link 1,329 B (234 of 313), frame 0x78 for all four like the target. Spot and perp build to
the same bytes. This is NOT a match. offline.log also records the same source at 2 to 5 codegen units (all worse
in total).

## Inferences and unknowns

- Names (adopt, link, Group::Peer) are guesses; layouts are inferred from field offsets, shared with the earlier
  lifecycle packets; find / pair are the packet bodies of the matched lifecycle functions; callees of the lookups are
  unwind-capable placeholders.
- Source shapes the evidence supports: adopt's second loop consumes the Vec by value (for c in children), link
  destructures terms.links before the retain and passes a fresh copy of user to find (&{ user }).
- Known gaps: the stack-slot layout of adopt differs; in the target grow_one is reached through the GOT (an upstream
  instance), in the build it is a direct call; the target keeps two separate bounds-check panic calls in adopt where
  the build merges them; link register allocation and the placement of the second retain phase differ.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-link-adopt-58edb20/record.py --out SCRATCH

tests/test_orderbook_p03_link_adopt_58edb20_115.py checks the bodies, the records and the registry windows.
