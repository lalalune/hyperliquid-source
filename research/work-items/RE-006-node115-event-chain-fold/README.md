# Node 115: the fold and the iterator drop behind the book event Vec::extend

Two functions of node 115 (301 bytes) are rebuilt from the source in harness/ with rustc 1.95.0 (ThinLTO,
overflow checks, 32 codegen units, jemalloc global allocator). Each body has the extent of the function in
the node and no differing byte outside relocation fields; 279 bytes are equal as they stand. Both are newly
registered. They are standard-library generics (Chain::fold and drop glue), so they carry the rust-core
dependency tag; the component is orderbook, the owner of their only caller.

| Function | Size | Address |
| --- | ---: | --- |
| Chain<option::IntoIter<X>, option::IntoIter<X>>::fold with the extend_trusted push of Event::V7 | 194 | 0x2b7f4e0 |
| drop_in_place::<Map<Chain<option::IntoIter<X>, option::IntoIter<X>>, Event::V7>> | 107 | 0x2308300 |

The caller of both is Vec<Event>::spec_extend 0x233c970, registered by
[RE-006-node115-event-chain-extend](../RE-006-node115-event-chain-extend/README.md), whose README says the
fold was not reproduced and the drop was reproduced but not registered. This harness is that one with one
added line (below).

## What the bodies show

- Observed: 0x2b7f4e0 skips the first half when its first word is above 0x8000000000000002 (0x...03 empty
  item, 0x...04 spent half), otherwise writes tag 7 and the payload word at element len*0x2c8 and copies the
  other 0x90 payload bytes with memcpy through its GOT slot. The second half (+0x98) is the same with the
  test written as word + 0x7ffffffffffffffd < 2. It ends by storing the length through the guard. It has no
  drop call and no cleanup pad.
- Observed: 0x2308300 drops each half that does not hold 0x8000000000000003 through 0x230e2d0 (the payload
  drop, registered as node115-i3919-record-drop-230e2d0), with a cleanup pad for the second half and
  panic_in_cleanup through its GOT slot.

## Build device

- Without the added line the fold is 357 bytes: option::IntoIter::fold keeps the emptied half and drops it
  through an out-of-line drop_in_place::<option::IntoIter<X>> (630 bytes, the payload drop inlined into it).
  negative.py builds the harness without that line and prints these sizes (offline.log).
- The harness adds a.into_iter().chain(b).for_each(drop). That gives the payload drop a second caller in
  the Chain codegen unit, so it stays out of line, the IntoIter drop becomes small enough to inline and
  LLVM removes it (the half is known empty). The fold is then 194 bytes and equal.
- Codegen-unit counts 1, 2, 4, 8, 16, 24, 48 and 64 without the line did not give the 194-byte fold (with
  1, 2 and 4 the spec_extend 0x233c970 also differs). That sweep was a probe and is not in offline.log.
- The line is a build device, not a claim about node code; in the node other users of the payload drop in
  that unit play its part.

## What is not established

- All type names, the payload variants, the map key and value types and the other event variants are the
  stand-ins of RE-006-node115-event-chain-extend.
- Object-file comparison with masked relocation fields, no linked image, nothing executed. No progress gate
  changes.

## Reproduce

    python3 verify.py --self-test             # committed bodies and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

    python3 negative.py                       # the build without the device line

offline.log is the raw output of the second and third commands.
