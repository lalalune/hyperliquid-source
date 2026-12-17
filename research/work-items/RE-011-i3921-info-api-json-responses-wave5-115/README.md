# RE-011-i3921-info-api-json-responses-wave5-115

Clean-room Rust 1.95.0 reconstruction of the remaining **8 first-party `info-api` (`#3921`) HTTP JSON response constructor FDEs** (`+8,764 B` total, completing `53/53 = 51,296 B` across Waves 4 + 5) in Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Templates (`8` FDEs, `8,764 B`, `0` non-reloc diffs)

All 8 functions implement `serde_json::to_vec` -> `HeaderMap` (`Content-Type: application/json`) -> `(HeaderMap, Bytes, StatusCode::OK)` with `#[repr(u16)] InfoError::SerdeJson = 0xc2`:

| Template | Node #115 VA | Size (B) | Payload Shape | Placed Relocs |
|---|---:|---:|---|---:|
| `jr_opt_bool` | `0x2ef7ac0` | `807` | `Option<bool>` (by value) | `17 / 26` |
| `jr_u64` | `0x2f00030` | `896` | `u64` (non-inlined `serialize_u64`) | `13 / 25` |
| `jr_sd104` | `0x2ef94c0` | `1,148` | `SetOrDeque<Elem104>` (`BTreeSet` / `VecDeque`, 104 B stride) | `13 / 26` |
| `jr_sd48` | `0x2ef9940` | `1,160` | `SetOrDeque<Elem48>` (48 B stride) | `13 / 26` |
| `jr_sd96` | `0x2efd200` | `1,160` | `SetOrDeque<Elem96>` (96 B stride) | `13 / 26` |
| `jr_sd80` | `0x2eff060` | `1,160` | `SetOrDeque<Elem80>` (80 B stride) | `13 / 26` |
| `jr_opt_sd40` | `0x2efbad0` | `1,206` | `Option<SetOrDeque<Elem40>>` (40 B stride, double `Cap` niche) | `13 / 26` |
| `jr_opt_pair` | `0x2f003b0` | `1,227` | `Option<(Vec<ElemA>, Vec<ElemB>)>` (2-tuple JSON array) | `22 / 35` |

## Zero-Peeking Relocation Discipline

- `0` target `.text` reads during relocation prediction.
- Every placed relocation (`117 / 216`) derives exclusively from Node `#115` `.plt` stubs, `.got` `GLOB_DAT` slots, unique `.got`-filtered `R_X86_64_RELATIVE` slots / direct calls to disjoint non-`info-api` registered windows, or unique printable-ASCII `.rodata` anchors (`application/json`, `null`, `true`, `false`, `]`).
- All per-payload serializer calls, vtables, and non-ASCII constants remain explicitly masked.

## Reproduction & Verification

```bash
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-011-i3921-info-api-json-responses-wave5-115/Cargo.toml
python3 -B -O research/work-items/RE-011-i3921-info-api-json-responses-wave5-115/verify.py --build --double-build --verify
python3 -B -O -m unittest -v tests/test_info_api_i3921_json_responses_wave5_115.py
```

MIT licensed clean-room implementation (`#![forbid(unsafe_code)]`, 21-crate offline locked Cargo graph).
