# RE-005: three composite VecWriter encoders of node #115, relocation-qualified (3 FDEs, 659 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Crelocation-model=pie`, `--emit=obj`. No `-Z` or comparison flags.
- The bincode-fork harness is used in place from `RE-005-node115-serialization-addr20-u64-decode/harness`.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Encodes, in order |
| --- | ---: | ---: | --- |
| `0x5b56bf0` | 289 | 269/269 | length, then per 64-byte row: u64 at +0, small/large map at +8, 24-byte field at +0x28 |
| `0x5ab7ba0` | 188 | 168/168 | 32 bytes at +0x40, small/large map at +0, small/large map at +0x20 |
| `0x582bf00` | 182 | 166/166 | 24-byte field at +0, 24-byte field at +0x18, u64 at +0x30, one byte at +0x38 |

- All 14 relocations are PLT32 calls. The bodies are committed unlinked; `records.json` reports the destination of each
  call as read from the target. Those destinations are not placed independently, so no raw-equal claim is made.
- The same generic source built for `SizeWriter` equals the registered windows `0x5b56ac0` (289 B) and
  `0x5ab7ae0` (184 B) outside their calls. `0x5b56bf0` and `0x5b56ac0` have the same non-relocation bytes; the two varint calls of
  `0x5b56bf0` land on the registered VecWriter varint `0x5822910`, which tells the two apart.
- Negative controls: encoding the row inline in the loop instead of through its own `encode` gives 257 B; encoding the
  32 bytes last gives 175 B; a varint callee with an endian argument gives 184 B. A corrupted body is rejected.

## Inferences

- The map fields are two-variant enums with a deque-like variant (niche in its capacity) and a tree-like variant.
  This follows the registered writers they call; the element types in the harness are placeholders.
- `reserve_users` in the harness is a build device. It keeps the growth helper generic over element size, as it is in the
  target, where `0x582bf00` passes alignment 1 and size 1 to `0x5963a10`.

## Unknowns and limits

- `0x542d5a0`, `0x51ffaa0`, `0x5827760` and `0x5827110` are callees without a registered window. Their bodies are not
  claimed here, and the harness callees are stand-ins.
- Type and field names are unknown. The VecWriter encoders `0x5b56d20` (235 B), `0x5b56e10` (352 B) and `0x58272e0`
  (280 B) were tried with the same harness and do not match yet (scratch results, not in offline.log).

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-composite-vec-encoders/rebuild.py --check
python3 -B research/work-items/RE-005-node115-serialization-composite-vec-encoders/rebuild.py --rebuild
python3 -B research/work-items/RE-005-node115-serialization-composite-vec-encoders/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_composite_vec_encoders_115
```
