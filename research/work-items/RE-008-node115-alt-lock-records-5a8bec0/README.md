# RE-008: drop code of the #115 lock records, 0x4e50550, 0x5a41320 (3 copies) and Arc::drop_slow 0x5a8bec0

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the probe is run. No gate change. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate with rustc 1.95.0 (ThinLTO, overflow checks, 16 codegen units, vendored lru 0.16.3 and
hashbrown 0.16.1, empty `CARGO_HOME`) twice. Five complete .eh_frame FDEs, 1,898 bytes, equal the compiled bodies outside
relocation fields: 1,576 bytes raw-equal, 0 non-relocation differences. With the #115 destinations filled in, each body is
the #115 FDE exactly.

| FDE | bytes | raw-equal | function | component / dependency |
| --- | ---: | ---: | --- | --- |
| `0x4e50550` | 338 | 283 | drop of a record with a BTreeMap-or-Vec payload | node-runtime / rust-core |
| `0x5a41320` | 336 | 285 | drop of a record with a Vec payload (120-byte rows) | consensus / rust-core |
| `0x2a9d3c0` | 336 | 274 | same compiled body, other callees | foundation / rust-core |
| `0x2c8a8e0` | 336 | 275 | same compiled body, other callees | foundation / rust-core |
| `0x5a8bec0` | 552 | 459 | `Arc::drop_slow`, three records | consensus / rust-alloc |

`0x4e50550` is registered by `research/byte-windows/fp-node-runtime-3927-dec24-wave5.json`, which reached main first. It stays
here as an independent rebuild and is not registered again.

Components follow RE-001-node115-function-owners. It has no owner for `0x2a9d3c0` and `0x2c8a8e0` (callers with
different owners), so they are foundation, like the sibling record drops of RE-001-node115-lru-record-drop.

## Observations (#115)

- All records share one tail after the payload. Offsets in the `0x5a41320` form: byte buffer (cap +0x10), a field at
  +0x130 released through GOT 0x64e1088 (0x15516f0, registered as the lock-name removal), two 0x2a8-byte fields at +0x158
  and +0x400 with one common drop, and an optional record at +0x28 (absent when the u32 at +0x128 is 1,000,000,000).
  In `0x4e50550` the tail is 0x10 bytes further on. The payload is dropped first and the optional record last.
- Payloads: `0x4e50550` a BTreeMap (tag 0x8000000000000000 at +0x6d0) or a buffer of 40-byte rows that need no drop;
  `0x5a41320` a Vec of 120-byte rows. In `0x5a8bec0` the first payload is an `LruCache`: `Drop` 0x4ecece0, then the
  hashbrown table free with the overflow Locations `hashbrown-0.16.1/src/raw/mod.rs` 2676:9 and 225:43.
- `0x5a8bec0` holds records of 0x6f8, 0x6d0 and 0x6c0 bytes at +0x10, +0x708 and +0xdd8. It drops the first inline, calls
  `0x5a41320` and `0x5a416b0` (already registered), then releases the weak count and frees 0x1498 bytes.
- The unwind paths drop the optional record out of line (0x4e52340, 0x5a5b1e0, 0x2ac80c0, 0x2caaef0, all registered).

## Inference and unknowns

- `src/main.rs` is a layout model, not recovered source. All type and field names are ours. The `At`/`Field` views fix the
  observed offsets and drop order; the real structs, their field types and the lock wrapper are not identified.
- Callees that stay out of line are opaque stand-ins; only the call position and destination are checked.
- Codegen units: 4 and 16 give all five sizes; 1 and 2 give other sizes for the record drops (offline.log). The packet uses 16.
- `<LruCache as Drop>::drop` 0x4ecece0 (362 bytes) is **not** matched or registered. The vendored lru source gives the same
  length and the same instructions, but two of them are scheduled earlier: 15 bytes differ for 10 and 17 bytes for 2 of
  the 12 key, value and hasher types tried. The cause is not known.

## Reproduce

    python3 -B research/work-items/RE-008-node115-alt-lock-records-5a8bec0/verify.py
    python3 -B research/work-items/RE-008-node115-alt-lock-records-5a8bec0/verify.py --self-test

Tests: `tests/test_alt_lock_records_115.py`. The crate is MIT; lru and hashbrown keep their licences in
`../RE-001-node115-lru-record-drop/vendor`.

## Registration (2026-12-25)

`research/byte-windows/consensus-evm-alt-w2.json` registers 0 FDE(s) of this packet. The others reached main in these shards first;
this packet stays an independent rebuild of them and does not count them again:

- `0x5a41320`, 336 bytes: `vendored-crates-p13-drop-layouts.json`
- `0x2a9d3c0`, 336 bytes: `vendored-crates-p13-drop-layouts.json`
- `0x2c8a8e0`, 336 bytes: `vendored-crates-p13-drop-layouts.json`
- `0x5a8bec0`, 552 bytes: `agy-consensus-b2.json`
