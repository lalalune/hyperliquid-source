RE-006 - node #115 book user state writers for rmp_serde::to_vec_named (4 functions)
==========================================================================

- Component ID: orderbook (issue 3915; found from the vendored-crates lead list of issue 11389).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14), serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14 from the vendored crates in
  src/ (probe/Cargo.toml). The probe is the one of [RE-006-node115-book-user-pretty](../RE-006-node115-book-user-pretty/)
  with one added entry point, `book_ser::tovec` = `rmp_serde::to_vec_named`, called on an `L1Map<u64, User<Perp>>`.
- Claim status: observation for bytes, offsets, key order and callees; inference for the source shape and types.
  Partial, no gate change.

Registered (4,052 bytes)
------------------------

| Address | Bytes | Clone called | Conversion called | Cleanup called | Market | Caller |
|---|---|---|---|---|---|---|
| 0x23f9df0 | 1,013 | 0x2454c10 | 0x2399fa0 | 0x243a4f0 | perp | 0x2207b60 |
| 0x23fa660 | 1,013 | 0x2454d90 | 0x2399e30 | 0x243a590 | spot | 0x2254550 |
| 0x38cf3b0 | 1,013 | 0x39161e0 | 0x38774d0 | 0x38fe7b0 | spot | 0x4192d80 |
| 0x38cf970 | 1,013 | 0x3916060 | 0x3877640 | 0x38fe710 | perp | 0x414cdb0 |

Market as in the two sibling packets. The two low callers are the user_states collectors registered by
[RE-002-node115-p07-book-user-states](../RE-002-node115-p07-book-user-states/); that packet reports this direct writer
as not reproduced (1,014 bytes built against 1,013). The two high callers are not registered.

Observations
------------

- Same shape as the MessagePack writer of RE-006-node115-book-user-writers, but the serializer is
  `&mut rmp_serde::Serializer<&mut FallibleWriter>`, which `to_vec_named` builds: the writer is a pointer at +0 and the
  named-fields flag byte is at +0xb (+0x1b for the owned `Vec<u8>` writer).
- Keys `b`, `r`, `U`, `u` are written only when the flag is set; the map or array length 4 goes through two out-of-line
  length writers chosen by the same flag.

Relocations are in [records.json](records.json): 88 fields, 52 equal, 36 calls to a registered window (identified by the
window at the destination; the probe own callee compiles to a different body there).

Build note
----------

Called on a `Row` that holds one `User`, as the pretty packet does, the `to_vec_named` writer of `User` is inlined into the
`Row` writer and no separate function exists; called on the map of users it stays out of line with 1,013 bytes. This was
observed while building the packet (listing not kept; only the committed build is in offline.log).

Controls
--------

`packet.py --check` rejects one-bit changes outside the relocation fields and one-byte shifts; counts in [offline.log](offline.log).

Reproduce
---------

    bash research/work-items/RE-006-node115-book-user-tovec/build.sh OUT
    python3 -B research/work-items/RE-006-node115-book-user-tovec/tools/packet.py research/work-items/RE-006-node115-book-user-tovec --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-006-node115-book-user-tovec/tools/packet.py research/work-items/RE-006-node115-book-user-tovec --check

tools/ is copied unchanged from RE-006-node115-book-user-writers.
