# RE-005: five encoders of node 115 that write into a Vec<u8>, relocation-qualified (4,307 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO
  (3 CGUs for the chunk programs, 4 for the others). No `-Z` or comparison flags.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Encodes | Registered SizeWriter counterpart |
| --- | ---: | ---: | --- | --- |
| `0x2a01300` | 597 | 549/549 | three 0x810-byte chunk records of 2048 bytes and two u64, varint with a byte-order argument | `0x2a01180` |
| `0x5b3e0b0` | 585 | 537/537 | the same records, varint without that argument | `0x5b3e300` |
| `0x4e09fe0` | 534 | 494/494 | nine-field state record | `0x4e09dd0` |
| `0x2cd6de0` | 1,305 | 1,213/1,213 | six-variant outer, three-variant inner enum, byte-order varint | `0x2cd6aa0` |
| `0x5820410` | 1,286 | 1,194/1,194 | the same enum, varint without that argument | `0x58200f0` |

- The type definitions and field order are those of `RE-005-node115-serialization-size-frontier-wave1` and
  `RE-005-node115-serialization-enum-size-encoders`. Only the writer changes, so these bodies are a second check of
  those layouts.
- `fde_packet.py` resolves all 80 relocation fields in #115: each compiled callee has one destination, different callees
  have different destinations, and the destinations of the named callees are fixed in `rebuild.py`. Both six-entry jump
  tables have the compiled entry offsets. The bodies are committed unlinked; nothing is placed.
- In the byte-order copy the outer enum tags are written inline and the inner tags are calls to the u32 varint `0x2935c50`.
  One unannotated `varint_u32` source produces both forms.
- Negative controls: four variants and one cross-target comparison have another length; a corrupted body is rejected.

## Inferences and build devices

- Type and field names are stand-ins. Callee bodies in the harness are stand-ins with the observed call interface.
- `VecWriter::write` carries no `inline` attribute. With it, the byte-order enum encoder has a different length.
- `reserve_users` keeps the growth helper generic over element size and alignment, as in the target.
- In `enum_plain.rs`, `m_tag::put` stands for the out-of-line append `0x5b2c010` that the inner tags use in that code
  unit. Why that copy keeps the append out of line is not explained.

## Reproduce

    python3 research/work-items/RE-005-node115-serialization-vec-writer-twins/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-vec-writer-twins/rebuild.py --rebuild
    python3 research/work-items/RE-005-node115-serialization-vec-writer-twins/rebuild.py --negatives
    python3 -m unittest tests.test_serialization_vec_writer_twins_115 -v
