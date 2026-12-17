# RE-005: node #115 decoders of {20-byte address, signature} and {20-byte address, u64, signature} (4 FDEs, 1,659 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Crelocation-model=pie`, `--emit=obj`. No `-Z` or comparison flags.
- The bincode-fork harness is used in place from `RE-005-node115-serialization-addr20-u64-decode/harness`.
- Claim status: observation for the compiled bytes; source names and types are inferred.

## Observations (offline.log)

| FDE | Bytes | Compiled function | Calls (offset -> callee) |
| --- | ---: | --- | --- |
| `0x2455370` | 428 | `addr_sig` | +24 -> `0x2cd7d20`, +96 -> `0x2cd7830` |
| `0x24e80f0` | 428 | `addr_sig` | +24 -> `0x2cd7d20`, +96 -> `0x2cd7830` |
| `0x29357b0` | 428 | `addr_sig` | +24 -> `0x2cd7d20`, +96 -> `0x2cd7830` |
| `0x2935960` | 375 | `addr_u64_sig` | +24 -> `0x2cd7d20`, +81 -> `0x2cd7ac0`, +108 -> `0x2cd7830` |

- Outside the call fields, the compiled `addr_sig` equals exactly three target FDEs and `addr_u64_sig` exactly one.
- Calls are placed without reading the measured displacement, at the nearest target copy of the callee:
  `decode_u8_array::<20>` by body equality; `u64` and `Signature` decode by registered window label.
  After placement all 1,659 bytes are raw-equal. None of the four extents was registered before this packet.
- Negative controls: keeping the decoded signature as one value gives 455 B and 373 B. Swapping the two signature
  rebuild forms gives 273 B for `addr_sig`, and 375 B with 8 differing bytes (swapped registers) for `addr_u64_sig`.
  A corrupted committed body is rejected.

## Inferences

- The records hold the address at offset 0, then the optional u64, then the signature (`r`, `s`, `v`). `#[repr(C)]`
  is how the harness gets that order, as in the addr20-u64 packet.
- The signature is rebuilt field by field after `Signature::decode` returns, not moved as one 72-byte value. A
  conversion between a wire type and an in-memory type would do this, but the original source is unknown.

## Unknowns and limits

- One signature form does not cover both records: `addr_sig` needs `r` moved as an array and `addr_u64_sig` needs it
  moved limb by limb. The common original source is not identified.
- Type, field and crate names are unknown. No function outside these four is claimed. The harness `Signature`
  decoder is a stand-in whose body differs from `0x2cd7830`; that call rests on the existing registry label.
- The u64 and Signature callee labels come from other packets and are not re-proved here.

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-addr20-signature-decode/rebuild.py --check
python3 -B research/work-items/RE-005-node115-serialization-addr20-signature-decode/rebuild.py --rebuild
python3 -B research/work-items/RE-005-node115-serialization-addr20-signature-decode/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_addr20_signature_decode_115
```
