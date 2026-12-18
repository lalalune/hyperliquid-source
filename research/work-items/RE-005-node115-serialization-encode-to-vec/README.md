# RE-005: three two-pass encode_to_vec functions of node 115, relocation-qualified (1,470 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization`, except `0x232baa0`, whose value type and encoders belong to `node-runtime`
  (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO,
  16 CGUs (2 for `0x232baa0`). No `-Z` or comparison flags.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Function |
| --- | ---: | ---: | --- |
| `0x232baa0` | 365 | 333/333 | encode a reference to the Gossip EVM page enum (batch of rows, or done) |
| `0x5823210` | 621 | 581/581 | encode a sequence of 0x178-byte elements: length varint, then each element |
| `0x5823bc0` | 484 | 448/448 | encode an optional value: one tag byte, then the block-record Vec of `0x5b57470`/`0x5b571f0` |

- All three functions encode twice: first with a byte-counting writer, then into a Vec allocated once with that size.
- In `0x232baa0` the size pass inlines the enum match: one byte, plus the row vector size `0x232d8b0` for a batch. The
  write pass calls the registered writer `0x2787e80`.
- The element encoders of `0x5823210` are the nine-variant SizeWriter encoder `0x581dc30` and `0x581d360`, which had no
  registered window when this packet was written.
- All 27 relocation fields are resolved in #115 and the destinations of every callee except `_Unwind_Resume` are fixed in
  `rebuild.py`. The bodies are committed unlinked; nothing is placed.
- Negative controls: walking the sequence through `&Vec` instead of a slice gives the same length with 309 different
  bytes; forwarding the last field result gives 470 B instead of 484 B; the batch wrapper built with 16 CGUs has one shorter
  instruction (364 B); a corrupted body is rejected.

## Inferences and build devices

- The code-unit count is a build device. The unit that holds `0x232baa0` in #115 is not recovered.
- Type names are stand-ins. Only the element size (0x178), the encoding order and the Option niche are observed here; the
  element and record encoders in the harness are stand-ins with the observed call interface.
- `varint_usize` and `varint_u64` compile to one body, so the harness calls carry the `varint_u64` name.
- `jem_shim.rs` supplies allocator entry points with the call shape of tikv-jemallocator; the GOT slots are checked
  against the jemalloc functions in #115.
- `reserve_users` keeps the growth helper generic over element size and alignment, as in the target.

## Reproduce

    python3 research/work-items/RE-005-node115-serialization-encode-to-vec/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-encode-to-vec/rebuild.py --rebuild
    python3 research/work-items/RE-005-node115-serialization-encode-to-vec/rebuild.py --negatives
    python3 -m unittest tests.test_serialization_encode_to_vec_115 -v
