# Node 115: both sides of a per-user size walk (0x22f6090 and 0x50ea830)

Two functions of node 115 (726 bytes each) are rebuilt from the source in
harness/ with rustc 1.95.0 (ThinLTO, overflow checks, 256 codegen units in
the l1 crate, 5 in the book crate, as in RE-006-node115-orderbook-ws-thinlto).
Each body has the extent of its .eh_frame FDE in the node and no differing
byte outside relocation fields; 1,384 of the 1,452 bytes are equal as they
stand (verify.py, offline.log).

| Address | Size | Callers | Differs from 0x22f6090 in |
| --- | ---: | --- | --- |
| 0x22f6090 | 726 | 0x2c300a0 | - |
| 0x50ea830 | 726 | 0x5570660, 0x5571e70 | drop-glue callee (0x50ee900, 95 B, against 0x22faca0, 80 B) and the Location pointer (0x64a1510 against 0x642d410; both name l1/src/qtys/impl_sz.rs line 39 column 1) |

Both windows use the one compiled body of the harness; the second differs
only in relocation targets, which verify.py checks against the node.

Owner: component:assets in
research/work-items/RE-001-node115-function-owners/owners.tsv.gz (lead,
rule inlined-location). The callers are dex-registry leads in the same
table. The function is an instance of the book-crate generic both_sides
(the same body as RE-006-node115-orderbook-ws-thinlto book/src/market.rs);
its closure, which makes up the body, comes from the caller side.

## What the body shows

- Observed: fn(out: &mut [T; 2], env: &Closure) with T of 0x120 bytes; the
  closure is called for side A and then side B, the first T is built on the
  stack and copied with memcpy (GOT), the second is written in place, and
  the first is dropped (0x22faca0) if the second panics.
- Observed: the closure environment holds 8 references: a one-byte value at
  +0 compared with 0, two 20-byte keys (+8, +0x10), an i64 (+0x18), a table
  (+0x20, passed as is), a u64 (+0x28), a Vec<u64> (+0x30) and an index
  (+0x38).
- Observed: per side, the key at +8 with the i64 as is, or the key at +0x10
  with the i64 negated (i64::MIN gives i64::MAX), chosen by whether the byte
  value equals the side. v = GOT 0x446bcd0(table, copy of key, u64);
  d = v - price with the overflow alert GOT 0x4524e40(0, Location) and a
  saturating result; val = vec[index] or 0 when out of range.
- Observed: T = { Some(d) at +0, None at +0x10 and +0x20 (u64 tags), tag 2
  at +0x30, i64::MIN at +0xb8, val at +0xf0, key at +0xf8, byte 0 at
  +0x10c }. Drop glue 0x22faca0 frees a Vec of 32-byte elements at +0xb8
  (cap niche) and, when the tag at +0x30 is not 2, one at +0x58.
- Inferred from builds (search.py, offline.log): the store order needs a
  Rust-layout struct declared in the order key, Some(d), val, None(+0x10),
  None-tag byte (+0x10c, here Option<[u8; 16]>, which also gives the size
  0x120), Option(+0xb8), enum(+0x30), None(+0x20); the same fields as
  repr(C) in offset order give 84 differing bytes. The key is taken by
  value by the lookup and escapes (by reference: 688 B). The u64 is read
  before the call (inside the call arguments: 44 differing bytes) after the
  table is reborrowed (without the reborrow the capture order changes:
  730 B). The selector is a two-valued enum compared with the side (a bool
  with if: 2 differing bytes, cmp 1/jne in place of cmp 0/je).

## What is not established

- All names, the meaning of the table, the price and the index, and the
  payload types behind the None fields are stand-ins; only the offsets,
  tags and drop shape above are observed.
- Neither drop-glue callee is reproduced here (verify.py lists them).
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             (committed bodies and 7 controls)
    python3 verify.py --rebuild --self-test   (also rebuilds the harness)
    python3 search.py                         (rebuilds the negative variants)

offline.log is the raw output of the second and third commands.
