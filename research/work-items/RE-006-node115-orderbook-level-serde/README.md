# Order-book price level writer (`Level`, pretty JSON) on node 115

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component and issue: `orderbook`, 3915
- Question: what writes the 128-byte level that `Levels::serialize` (pretty JSON, 0x38ce1d0 and 0x38ce3e0) hands to its
  map entries, and can it be rebuilt?

## Result

Three windows match a rustc 1.95.0 rebuild with 0 differences outside relocation fields (`offline.log`):

| Window | Bytes | Raw-equal | What it is | Tag |
|---|---|---|---|---|
| 0x4495c70..0x449605a | 1,002 | 866 | `Level::serialize`, pretty JSON, reached from the entry writer 0x4611990 of `Levels` 0x38ce1d0 | orderbook |
| 0x4496060..0x449644a | 1,002 | 866 | the same body for the second book family, reached from 0x4612fc0 of `Levels` 0x38ce3e0 | orderbook |
| 0x4650be0..0x4650f81 | 929 | 850 | serde `SerializeMap::serialize_entry` for the field `q` (`VecDeque<PriorityDequeEntry>`), called by both level writers | vendored-crates |

All three were uncompared on main when registered. The two level writers are orderbook credit (2,004 B); the
`serialize_entry` instance is a serde generic and carries `dependency: vendored-crates`.

## Observations

- Both level writers emit `{`, then the keys `f`, `l`, `p`, `q`, `z` and `s` in that order (the six one-byte key literals are
  compared with the compiled constants), and close the object with the pretty formatter's newline, indent and `}`.
- `f` (+0x00), `l` (+0x10) and `z` (+0x20) are `Option`s written by one entry writer (0x4651980, registered) that prints
  `null` or a `u64`; `p` (+0x50) is a 32-byte map with 24-byte entries, compared with an empty map by the map equality
  0x3d22ce0 (registered) before it is written by 0x4668f90 (registered); `q` (+0x30) is a `VecDeque` of 32-byte elements written
  by 0x4650be0 (this packet), whose elements go through 0x4496550 (`PriorityDequeEntry`, registered); `s` (+0x70) is the
  16-byte `{s, n}` summary written by 0x4496bf0 (registered copy).
- `q` is tested by a separate 9-byte function 0x452a880 (`cmp qword [rdi+0x18], 0; sete al; ret`), called twice per writer: once
  while the derive counts fields (the result is unused but the call stays) and once before the key. This build reproduces it:
  31 of the 45 calls reach a callee that the same build reproduces, 0x452a880 included; the other three callees
  (0x3d22ce0, 0x4651980, 0x452cd80) are compared by destination only.
- The field types of RE-008-alt-state-type-decoders (`Level<M> { f, l: Option<BookOrderKey>, p: L1Map<PriorityKey,
  BookOrderKey>, q: VecDeque<PriorityDequeEntry>, z: Option<BookOrderKey>, s: LevelSummary<M> }`) put the fields at the
  offsets the target reads (f 0x00, l 0x10, z 0x20, q 0x30, p 0x50, s 0x70) with no layout attribute.
- `variants.py` rebuilds with one change at a time; each of these misses 0x4495c70 (`offline.log`):
  `Level` made `Freeze` (1,018 B), the Option fields skipped with `Option::is_none` (972 B), `q` skipped with
  `VecDeque::is_empty` (986 B), and the deque test left inlinable (986 B).

## Inferences

- The wire keys and the callers place these writers in `l1/src/book`: they are the per-price level of `Levels`, the
  orderbook's side map. The names `Level`, `LevelSummary`, `PriorityDequeEntry` and `BookOrderKey` follow the decoder harness;
  they are not read from the binary.
- The Option and map fields are skipped when equal to their default (`is_default`), which is the only spelling tried that
  reproduces the call to the map equality with a freshly built empty map and the target's Option tests.

## Build devices (not claims about the node)

- `Level` has a zero-size `Cell<()>` field. It removes `noalias` from `&self`, which reproduces the late reloads of the Option
  tags. What makes the real writer reload them is not known.
- The `q` test is a separate `#[inline(never)]` function in the library crate. The node keeps the out-of-line call; why it
  was not inlined there is not known.
- The rest of the harness (the slab entry types, the `others!` structs and the writer pins) is copied from
  RE-006-node115-orderbook-serde-types and keeps the serde helpers out of line as in that packet.

## Not established

- The six rmp level writers that call the same helpers (0x4495000 1,919 B, 0x4495780 1,263 B, 0x4134730 and 0x418b5c0 1,589 B,
  0x41bc230 and 0x41c09a0 660 B; sizes and call sites in `offline.log`) are not matched by this build and are not registered.
- 0x452a880 (9 B) is reproduced but not registered here: its owner is not established.
- Operands are compared by destination; no linked image was built, and no acceptance gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-006-node115-orderbook-level-serde/verify.py --rebuild --self-test
python3 -B research/work-items/RE-006-node115-orderbook-level-serde/variants.py
python3 tools/run_tests.py --only test_orderbook_level_serde_115.py
```

`verify.py --generate` rebuilds the harness and rewrites `bodies.bin`, `records.json` and `windows.json`; `register.py`
(run from the repository root) writes `windows.json` into `research/byte-windows/fp-orderbook.json` and pins the evidence.
