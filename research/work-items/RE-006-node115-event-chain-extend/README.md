# Node 115: book event Vec::extend from two optional payloads

One function of node 115 (237 bytes) is rebuilt from the source in
`harness/` with rustc 1.95.0 (ThinLTO, overflow checks, 32 codegen units,
jemalloc global allocator). The body has the extent of the function in the
node and no differing byte outside relocation fields; 214 bytes are equal
as they stand.

| Function | Size | Address |
| --- | ---: | --- |
| `Vec<Event>::spec_extend` (TrustedLen) | 237 | 0x233c970 |

## What the body shows

- Observed: the iterator (0x130 bytes, passed by pointer) is two halves of
  0x98 bytes. Its size hint counts the halves whose first word is not
  0x8000000000000003 (empty item) or 0x8000000000000004 (spent half). The
  vector reserves room for elements of 0x2c8 bytes (align 8), copies the
  iterator and hands it to the fold 0x2b7f4e0 (194 bytes) with the
  length guard. The fold writes tag 7 at +0 and the payload at +8.
- Observed: on unwind it drops the iterator through 0x2308300 (107 bytes)
  and the trailing call is the panic-in-cleanup slot, so the payload drop
  (0x230e2d0, 239 bytes) can unwind. That drop shows a dataful variant
  with four Strings, two unit variants and a variant with two Strings and
  two 0x18-byte values dropped by 0x24722c0 (730 bytes); the harness uses
  BTreeMaps there. Without a drop that can unwind the body is 231 bytes.
- Observed: the only caller 0x2c615a0 (143 bytes) starts an empty vector,
  extends it and passes it to 0x241a3c0, the event consumer also called
  from the spot order path 0x22e8390 and 0x22e81c0. The element is the
  0x2c8-byte book event, so the window is attributed to orderbook.
- This build also reproduces the drop 0x2308300 byte for byte (not
  registered here; it is on another list). The fold 0x2b7f4e0 is not
  reproduced.

## What is not established

- All type names, the map key and value types, the other event variants
  and the consumer are stand-ins.
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             # committed body and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

`offline.log` is the raw output of the second command.
