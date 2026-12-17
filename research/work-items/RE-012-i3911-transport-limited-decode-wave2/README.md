# RE-012 · Transport `limited_decode` wrappers (Wave 2) · Issue #3911

Component: `transport` (`net_utils/src/tcp/typed.rs`).
Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of three uncovered
first-party `transport` `limited_decode<D>` FDEs totaling **+5,563 bytes**
with **0 non-relocation diffs** and **149 / 173** strictly zero-peeking
relocations placed (**5,477 / 5,563 B = 98.45%** raw-equal, **5,467 / 5,467**
unmasked bytes exact, **+618 B** raw-equal gain over unlinked):

| FDE VA Range | Size | Payload `D` Layout | Placed Relocs | Raw-Equal |
|---|---:|---|---:|---:|
| `0x26fe940..0x26ff205` | 2,245 B | 160 B 6-variant Drop enum (`Err` niche `0x80000000_00000005`) | 48 / 56 | 2,216 / 2,245 B (98.71%) |
| `0x26ff210..0x26ff830` | 1,568 B | 48 B 5-variant Drop enum (`Err` niche `5`) | 47 / 55 | 1,539 / 1,568 B (98.15%) |
| `0x27005e0..0x2700cb6` | 1,750 B | 400 B 8-variant Drop enum (`Err` niche `0x80000000_00000007`) | 54 / 62 | 1,722 / 1,750 B (98.40%) |
| **Total** | **5,563 B** | **3 FDEs, 0 non-reloc diffs** | **149 / 173** | **5,477 / 5,563 B (98.45%)** |

## Zero-Peeking Relocation Policy

All 149 placed relocations (including 12 `R_X86_64_GOTTPOFF` IE→LE TLS
relaxations) are predicted without reading any byte in the three target FDEs:
- `memcpy@GOT` (`0x64df508`) and `_Unwind_Resume@plt` (`0x63f0a50`) from ELF
  `.rela.dyn` / `.rela.plt` + `.plt`.
- 27 shared runtime/Tokio/panic/location/TLS operands from one untouched
  disjoint sibling FDE (`0x26ff830..0x270000c`, not in this packet and not used
  by `RE-012-node115-transport-limited-decode`), guarded by `GuardedImage`.
- The 24 per-type callees (`with_scheduler`, `decode_value`, `drop_in_place<D>`,
  `drop_in_place<Result>`) remain in `records[i]["relocations"]`.

## Reproduce

```sh
python3 -B -O research/work-items/RE-012-i3911-transport-limited-decode-wave2/verify.py \
  --verify --double-build --test-rust
python3 -B -O -m unittest -v tests.test_transport_i3911_limited_decode_wave2_115
```
