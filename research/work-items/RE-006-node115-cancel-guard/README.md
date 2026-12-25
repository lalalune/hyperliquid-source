# Node 115: the book's cancel guard (two identical instances)

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only. Addresses are ELF VAs, ends exclusive.

Two functions of node 115 (1,358 bytes each, the same bytes apart from
rip-relative displacements) are rebuilt from the source in harness/ with
rustc 1.95.0 (ThinLTO, overflow checks, 32 codegen units, jemalloc global
allocator, indexmap 2.7.1 and rustc-hash 2.1.0 from the vendored copies).
Both bodies have the extent of the function's .eh_frame FDE and no
differing byte outside relocation fields; 1,327 bytes of each are equal as
they stand (2,654 of 2,716 in all). offline.log is the raw output.

| Function | Size | Address | Caller |
| --- | ---: | --- | --- |
| guard::cancel_guard | 1,358 | 0x23e58f0 | 0x2c6b1a0 in cancel_order 0x2c6ad70 (spot side) |
| guard::cancel_guard | 1,358 | 0x23e5e40 | 0x2c6b110 in cancel_order 0x2c6ad70 (perp side) |

## What the body shows

- Observed: cancel_order (RE-006-node115-orderbook-cancel-by-id-match)
  calls these two when its check flag is set and treats any result byte
  other than 2 as reject error 0xc9 with that byte as the reason. The
  body returns 0, 1 or 2 in al, so the type is modelled as Option of a
  two-value reason (None = 2).
- Observed: the first part is the order lookup of
  RE-006-node115-order-ref-lookup inlined (IndexMap<u64, usize> with the
  Fx hasher at book+0, slab at book+0x80, user map at book+0xe8, inner
  oid map at +0x20 of the 0x58-byte user value). Unlike the out-of-line
  0x23dd660, it works on copies made on entry: the oid at rsp+0x28 and
  the 20-byte user at rsp+0x30 (16-byte aligned, movdqa). Only the later
  check uses the caller's user pointer, spilled at rsp+0x20.
- Observed: a miss returns 0. On a hit the user map is searched again for
  the user and the oid. A found oid returns 1. The deque branch tests
  the whole search result (test rax,rax) and has no index bounds check,
  so this is contains_key, not get().is_some().
- Observed: otherwise 1 if the order word at +0x40 or the byte at +0x10
  is non-zero, else 2 if the word at +0x20 is zero, else 1 (cmp 1 /
  adc al,1). Offsets are from the order, which is the slab entry plus
  0x20 or the tracked value (plus 8 for its tag-2 variant).
- Observed: all eight direct calls reach functions this build also
  reproduces (get_index_of 0x26f5c10, VecDeque binary searches 0x24c6ea0
  and 0x24c68e0, callee_equal in records.json). The other operands are
  the memcmp GOT slot 0x64dfb50, the bounds-panic GOT slot 0x64df620 and
  the panic Location 0x644ac08, which 0x23dd660 also uses. The callees
  are registered by other packets and are not credited here.

## Source shapes the bytes depend on (from builds in this harness)

- The lookup must take the key as one (u64, User) value and destructure
  it on entry. Separate user and oid arguments, by value or by
  reference, leave no copy (1,369 B). A tuple used without destructuring
  keeps one 8-aligned copy (movdqu, 1,374 B).
- The later check is users.get(user).is_some_and(|s| s.orders
  .contains_key(&oid)); and_then(get).is_some() adds the bounds check.
- The last field test is (word != 0).then_some(Why::Other) after an if
  for the first two fields; one combined condition, or an if/else,
  gives a branchy 1,355 B body.

## What is not established

- Field names, the order body and the user state are stand-ins sized
  from the offsets above (the lib.rs types of RE-006-node115-order-ref-lookup
  plus contains_key). What the three tested order fields mean is not known.
- Why node 115 has two copies is not known. The harness compiles one body
  and both records point at it; the copies have the same callees.
- The company functions in main.rs exist only to keep the generic
  searches out of line, as in the node. All names are ours.
- Object-file comparison with masked relocation fields; relocation
  destinations are read from #115 and checked (function starts of the
  recorded size whose bodies this build reproduces, GOT and
  .data.rel.ro slots). Nothing linked, nothing executed. No progress
  gate changes.

## Reproduce

    python3 verify.py --self-test             (committed bodies and 7 controls)
    python3 verify.py --rebuild --self-test   (also rebuilds the harness)
