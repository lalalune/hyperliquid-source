# RE-006 `#3915`: Orderbook `FrontendOrder` MessagePack Serializer (`0x25ddab0`)

Part of `#3915`. No gate change.

## Scope

Clean-room offline Rust reconstruction (`rustc 1.95.0`, `opt-level = 3`, `codegen-units = 16`, `lto = "thin"`, `overflow-checks = true`, `cdylib`) of the open `orderbook` function in Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only, never executed):

| Window | Function | Size | Non-reloc bytes | Reloc slots | Unwind |
| --- | --- | ---: | ---: | ---: | --- |
| `0x25ddab0..0x25ddf26` | `<FrontendOrder as serde::Serialize>::serialize` (`rmp-serde` 1.3.0 `RuntimeConfig`) | `1,142 B` | `970 / 970` (`0` diffs) | `43` (`172 B`, zeroed RELA) | `equal` (FDE `72 B`, LSDA `21 B`, digest `8804db858db40791`) |

## Reconstructed Types & Layout

- `FrontendOrder` (`#[serde(rename_all = "camelCase")]`, 16 unconditional fields): `coin: ApiCoin`, `side: Side` (`"B"`/`"A"`), `limit_px: FloatString`, `sz: FloatString`, `oid: Oid`, `timestamp: u64`, `trigger_condition: String`, `is_trigger: bool`, `trigger_px: FloatString`, `children: Vec<FrontendOrder>`, `is_position_tpsl: bool`, `reduce_only: bool`, `order_type: String`, `orig_sz: FloatString`, `tif: Option<Tif>`, `cloid: Option<Cloid>`.
- All 16 `.rodata` string literals (`"coin"`, `"side"`, `"A"`, `"B"`, `"limitPx"`, `"sz"`, `"oid"`, `"triggerCondition"`, `"isTrigger"`, `"triggerPx"`, `"isPositionTpsl"`, `"reduceOnly"`, `"orderType"`, `"origSz"`, `"tif"`, `"cloid"`) and all 27 call targets (including GOT-indirect `float_to_string` -> `0x64e5bd8`, `sdallocx` -> `0x64df4a0`, and `_Unwind_Resume@plt` -> `0x63f0a50`) are verified against `hl-node`.
- Dual clean offline rebuilds (`pass A` and `pass B`) produce byte-identical `bodies.bin` (`f769d2671bf946d3c0442462957bbb902e12e9234b0cb83c288a97adc20c17e3`), identical 43-entry RELA tables, and identical `.eh_frame` + LSDA unwind metadata (`8804db858db40791`).

## Denominators (Node `#115` baseline `bdf0209e0`)

- `orderbook`: `2,234,238` -> `2,235,380` B (`+1,142 B`, `1,687` -> `1,688` windows, `1,687` -> `1,688` relocation-qualified).
- `node115` total: `79,063,545` -> `79,064,687` B (`+1,142 B`, `134,545` -> `134,546` windows, `134,527` -> `134,528` relocation-qualified).

## Reproduction

```bash
python3 research/work-items/RE-006-i3915-orderbook-frontend-order-rmp-25ddab0/verify.py --rebuild --check --self-test
python3 research/work-items/RE-006-i3915-orderbook-frontend-order-rmp-25ddab0/register.py --check
(cd research/work-items/RE-006-i3915-orderbook-frontend-order-rmp-25ddab0 && sha256sum -c MANIFEST.sha256)
python3 -m unittest -v tests/test_orderbook_frontend_order_rmp_25ddab0_115.py
```
