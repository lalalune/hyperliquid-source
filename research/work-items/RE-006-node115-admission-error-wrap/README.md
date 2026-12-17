# Node 115: order admission error wrap (variant 0xc8 with a spot asset id)

Two functions of node 115 (208 bytes) are rebuilt from the source in
`harness/` with rustc 1.95.0 (ThinLTO, overflow checks, 32 codegen units,
jemalloc global allocator). Both bodies have the extent of their function in
the node and no differing byte outside relocation fields; 185 bytes are
equal as they stand.

| Function | Size | Addresses |
| --- | ---: | --- |
| error wrap, variant 0xc8 | 104 | 0x2894640 0x517a600 |

## What the bodies show

- Observed: the helper takes an out pointer, two pass-through arguments and
  an inner error by pointer. It calls 0x46aae30 (526 bytes) with kind 1 and
  the two pass-through arguments, then writes the 32-byte inner error at +8,
  the returned u32 at +4 and the u16 tag 0xc8 at +0. On unwind it frees the
  String of the inner error (sdallocx with flags 0) and resumes.
- Observed: 0x2894640 is called from 0x2894fa0 (2,061 bytes), which is
  called from the exchange order path 0x2c26ca0 and the action path
  0x2d40ae0; 0x517a600 from 0x517af50 and 0x517c040 in the second region.
  Both copies call the same 0x46aae30.
  [RE-010 exchange spot pretrade](../RE-010-node115-exchange-spot-pretrade/)
  describes 0x46aae30 as the source of the external id of variant 0xc8.
- Inferred from the bytes: the source builds the variant with the inner
  error named before the call (the moved value is held across the call, so
  its String fields are loaded before it), the outer enum is a plain enum
  with a u16 tag (one variant has a byte at +2, else the tag widens to u32),
  and the helper is internal, so the unused sret return is dropped.
- Attributed to orderbook as part of order admission (0x2894fa0 is on the
  orderbook list); the error type itself is shared with the exchange.

## What is not established

- The callee 0x46aae30, the inner error variants other than the String one,
  the other outer variants and all names are stand-ins. The callee is not
  compared here.
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             # committed bodies and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

`offline.log` is the raw output of the second command.
