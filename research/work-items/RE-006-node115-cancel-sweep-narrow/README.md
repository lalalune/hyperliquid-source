# RE-006 · Orderbook #3915 · Reason-12 cancel sweep (partial, narrows)

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF virtual addresses, ends exclusive. Static analysis only. No window is registered.

## Target

| Function | Extent | Size | Per-user call |
| --- | --- | --- | --- |
| sweep | 0x23e8000..0x23e8446 | 1094 | 0x23e33b0 (matched in RE-006-i3915-borrowed-user-cancel) |
| twin | 0x23e8450..0x23e8896 | 1094 | 0x23e3680 (uncompared) |

The twin's normalized listing equals the sweep's; only call and data targets differ
(map clone 0x24637d0 / 0x24f44e0 and map drop 0x242c7c0 in place of 0x2462e90 / 0x24eab70 / 0x242c6a0).

## Observations

- The sweep clones the user map at book+0xe8: tag i64::MIN selects the tree (clone_subtree 0x2462e90
  when the length is nonzero), otherwise the sorted deque of 0x70-byte rows is cloned by 0x24eab70.
- It walks the clone's keys (deque slices with a 0x70 stride, or btree leaves with 20-byte keys at
  node+0x3d0) and calls the per-user cancellation with flag 1 and reason 12 (mov edx,1; mov r9d,0xc)
  for each key, passing the two caller arguments through.
- The clone is dropped by one out-of-line glue call (0x242c6a0) at exit and in the landing pad.
  That glue has BTreeMap::drop inlined (dying_next 0x2442420 and the value drop 0x243a250 stay calls).

## Model

harness/book.rs reuses the RE-006-i3915-borrowed-user-cancel model (MIT) unchanged for the per-user
cancellation (it still compiles to 708 bytes) and adds:

    let users: Map = book.users.clone();
    let users = users;
    let mut keys = users.keys();
    while let Some(u) = keys.next() { cancel(book, *u, true, ex, j, 12); }

with keys() = self.iter().map(key) over an L1Map::iter() enum. Inferences, each backed by a build in
offline.log or in the run notes: the sweep must share a codegen unit with the alloc btree map generics,
otherwise BTreeMap::drop is not inlined into the map drop glue and the glue is inlined into the sweep;
the harness gets that placement with a Sweep trait implemented for the btree map type (a build device,
not a claim about the node source). The rebinding of users gives the target's copy of the clone result
through rsp+0x20 and the 0x68-byte frame; while let (not for) gives the loop shape; iter().map gives
the setne/mov pair.

## Result and limits

The model is 1089 bytes against 1094. The 15 normalized differing lines in offline.log are one
block-placement difference in the inlined first-leaf descent of the btree front handle (the target keeps
the height-multiple-of-eight entry block at the function end and an xor eax,eax in two predecessors).
Not matched, not registered. The real L1Map, Book and user-value types, the CGU partition of the node
and the twin's per-user call (0x23e3680) remain open.

## Evidence

From the repository root, with the toolchain in offline.log:

    python3 research/work-items/RE-006-node115-cancel-sweep-narrow/narrow.py --rebuild
    (cd research/work-items/RE-006-node115-cancel-sweep-narrow && sha256sum -c MANIFEST.sha256)
