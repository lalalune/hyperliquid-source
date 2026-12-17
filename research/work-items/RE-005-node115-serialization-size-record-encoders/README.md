# RE-005: three size-counting record encoders of node #115, relocation-qualified (3 FDEs, 905 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units=16`. No `-Z` or comparison flags.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Encodes, in order |
| --- | ---: | ---: | --- |
| `0x5b3e300` | 362 | 330/330 | three 0x810-byte records, each: usize at +0x800, usize at +0x808, 2048 bytes at +0 |
| `0x58290f0` | 277 | 257/257 | signature at +0, 20 bytes at +0x50, 20 bytes at +0x64, u32 at +0x78, usize at +0x48 |
| `0x5b569b0` | 266 | 246/246 | 0x180-byte header, then a length and the byte vector behind each pointer of the slice at +0x180 |

- `0x5b569b0` takes a reference to the record reference, and its encoder holds a pointer to the counter at +0x10. The
  other two hold the counter itself there.
- The bodies are committed unlinked. All 12 calls reach registered windows whose labels name the expected callee (signature,
  signed block header, u32, u64 and usize encoders). The 6 panic operands are the location and the GOT slot used by
  the overflow panic. None of these 18 relocations is placed, so no raw-equal claim is made.
- The codegen unit split decides the match. The same source in one unit gives 446 B, 287 B, and 266 B with 30
  differing bytes.
- Other negative controls: returning the last result directly gives 356 B and 245 B; taking the signature's reference
  field last gives 277 B with 17 differing bytes; leaving out the wrapper around the header gives 245 B. A corrupted
  body is rejected.

## Inferences

- The inner record encoders were compiled in other codegen units than these three functions and inlined at the ThinLTO
  step. The stack layouts and the overflow comparisons follow from that; one-unit builds do not produce them.
- The primitive encoders are not marked `#[inline]` in the model. This agrees with the finding in
  `RE-005-i3907-serialization-size-encoders-wave1`.

## Unknowns and limits

- Type and field names, and the error variant names, are placeholders. `harness/lib.rs` models only the size-counting path.
- The signature and header callees in the harness are stand-ins. Their target bodies are registered by other packets.

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-size-record-encoders/rebuild.py --check
python3 -B research/work-items/RE-005-node115-serialization-size-record-encoders/rebuild.py --rebuild
python3 -B research/work-items/RE-005-node115-serialization-size-record-encoders/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_size_record_encoders_115
```
