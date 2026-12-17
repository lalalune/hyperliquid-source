# RE-012 · Node #115 `info-api` `InfoRequest` JSON Visitor & Asset-Context Serializers Independent Relocation Placements (3 Complete FDEs -> 100% Raw-Equal)

- **Issue**: `#3921` (`info-api`, `info_server/*`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: Static ELF analysis and independent relocation placement only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Upgrades **3** complete first-party `info-api` FDEs (**3,642 B**, **60 remaining relocations**) from partially placed to **3/3 100.00% raw-equal (`relocations: []`)**, lifting complete raw-equal `info-api` FDE bytes by **+355%** (from `1,025 B` across 41 tiny expecting FDEs to **`4,667 B`** across 44 complete FDEs once merged by `@integrator`). Zero coverage extent inflation, `identity` gate remains `false`.

## Independent Derivation (Zero Native-Displacement Reading)

Every one of the **60** remaining relocation fields is derived independently without reading the target window's native displacements:

| Window | Size | Relocations Placed | Independent Derivation Basis |
| --- | ---: | ---: | --- |
| `node115-fp-w3-enum-info-request-json-2744200` (`InfoRequest` 55-variant JSON `visit_str`) | 2,554 B | 41 `PC32` | Blind 24-cell `.rodata` instruction-boundary jump-table scan (switch bound `0x17 + 1 = 24` decoded from compiler `cmp rcx, 0x17`) (1) + unique 16-byte-aligned `.rodata.cst16` (`[0x44f000, 0x458000)`) singleton scan for all 40 SIMD string chunks (40) |
| `node115-fp-ser4-info-api-2ed7ce0` (`PerpAssetCtxApi::serialize`) | 592 B | 11 (`9 PLT32` + `2 PC32`) | Non-`info-api` `fees` witness `node115-fp-ser-fees-2ed6910` (`serialize_str_field`, 6), non-`info-api` `risk` witness `node115-fp-ser2-risk-2f0fd90` (`serialize_opt_str_field`, 3), non-`info-api` `exchange` witness `node115-fp-ser3-exchange-2ed62e0` (closing brace `}`, 1), unique `.rodata` band `[0x458000, 0x45b000)` singleton for `"oraclePx"` (1) |
| `node115-fp-ser4-info-api-2ed7f30` (`SpotAssetCtxApi::serialize`) | 496 B | 8 (`7 PLT32` + `1 PC32`) | Non-`info-api` `fees` witness `node115-fp-ser-fees-2ed6910` (6), non-`info-api` `risk` witness `node115-fp-ser2-risk-2f0fd90` (1), non-`info-api` `exchange` witness `node115-fp-ser3-exchange-2ed62e0` (closing brace `}`, 1) |
| **Total** | **3,642 B** | **60** | **3/3 100.00% raw-equal (`0` remaining relocations)** |

## Negative Controls & Cross-Host Determinism

- **Reversibility (3/3)**: restoring every placed 4-byte field recovers exact `previous.json` `source.body_sha256` bytes.
- **+8 displacement shift (60/60)**: shifting any placed destination by `+8` fails raw equality.
- **+4 jump-table shift (1/1)**: shifting the 24-cell jump-table placement by `+4` fails raw equality.
- **1-bit body flip (3/3)**: flipping byte 0 of any placed body fails raw equality.
- **Cross-host & `-O` safety**: `rebuild.py` embeds no runtime Python/library version strings in `comparison.json` and raises `RuntimeError` for every invariant check.

## Limitations

- Covers the 3 complete first-party `info-api` FDEs whose remaining relocations have unambiguous zero-peeking derivations (`3,642 B`). The `abci_state_info_handler` `async_trait` vtable pointers (55 outer polls) and per-variant inner `NodeInfoRequest` callees remain honestly masked until an unambiguous non-circular mapping is established.
- Shared registry `research/byte-windows.json` is intentionally not edited here; all prior entries are preserved in `previous.json`.

## Reproduce & Verify

```bash
(cd research/work-items/RE-012-i3921-info-api-enum-and-ctx-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3921-info-api-enum-and-ctx-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_info_api_i3921_enum_and_ctx_raw_equal_115.py
```
