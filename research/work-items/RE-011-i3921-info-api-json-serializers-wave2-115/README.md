# RE-011-i3921-info-api-json-serializers-wave2-115

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **11 brand-new, zero-overlap first-party `info-api` (`#3921`) `serde_json::Serializer<&mut Vec<u8>>` FDEs (`+5,919 B`)** in Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Results

| # | Struct / Enum | Node `#115` Span | Size | Non-Reloc Diffs | Placed Relocs (Zero-Peeking) |
|---|---|---|---:|---:|---:|
| 1 | `SpotBalance` | `0x2f0e8c0..0x2f0eb2b` | `619 B` | `0` | `20/22` |
| 2 | `SpotClearinghouseState` | `0x2f0eb30..0x2f0ed5c` | `556 B` | `0` | `15/18` |
| 3 | `OutcomeSpecEntry` | `0x2f16720..0x2f16872` | `338 B` | `0` | `11/12` |
| 4 | `AssetPosition` | `0x2ee20a0..0x2ee21bc` | `284 B` | `0` | `7/8` |
| 5 | `PerpAssetInfo` | `0x2f186b0..0x2f1890c` | `604 B` | `0` | `19/20` |
| 6 | `SpotToken` | `0x2f18c00..0x2f18e75` | `629 B` | `0` | `22/23` |
| 7 | `SubAccount` | `0x2f13750..0x2f138e1` | `401 B` | `0` | `13/14` |
| 8 | `FrontendOpenOrder` | `0x2f143b0..0x2f145b1` | `513 B` | `0` | `19/20` |
| 9 | `WebData3UserState` | `0x2f12e00..0x2f13003` | `515 B` | `0` | `18/20` |
| 10 | `PortfolioLinkStatus` | `0x2ed8c30..0x2ed8e75` | `581 B` | `0` | `10/15` |
| 11 | `UserRole` | `0x2ee27b0..0x2ee2b1f` | `879 B` | `0` | `18/27` |
| **Total** | **11 first-party FDEs** | **zero overlap** | **`5,919 B`** | **`0`** | **`172/199` (`5,811/5,919 B = 98.18%` raw-equal)** |

## Zero-Peeking Relocation Discipline

- Every placed relocation resolves solely from registered windows in `research/byte-windows/*.json`, unique `.rela.dyn` `R_X86_64_RELATIVE` GOT/`.data.rel.ro` slots, or unique printable-ASCII `.rodata` string anchors (zero `.text` peeking).
- All 27 remaining relocations (unregistered `serialize_entry` callees, non-unique `.data.rel.ro` `&str` entries, `UserRole` jump table, and non-ASCII string boundary) are honestly masked with exact ELF `width`/`kind`/`addend` records validated against `tools/byte_progress.py:compare`.

## Reproduction

```bash
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-011-i3921-info-api-json-serializers-wave2-115/Cargo.toml
python3 -O research/work-items/RE-011-i3921-info-api-json-serializers-wave2-115/verify.py --build --double-build --negative-controls
python3 -O -m unittest -v tests/test_info_api_i3921_json_serializers_wave2_115.py
```
