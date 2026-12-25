# RE-006-node115-agy-orderbook-cancel-twap

Independent clean-room Rust 1.95.0 reconstruction and audited relocation-field placement for the 3-copy `orderbook` `cancel_twap` family in Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

| Window VA | Size | Layout | Compiled Symbol | Raw-Equal | Audited Relocs |
| --- | ---: | --- | --- | --- | ---: |
| `0x2c2f020..0x2c2f7c2` | 1,954 B | `ExM` | `_ZN8exchange15cancel_twap_exm17h0bd019673699fa93E` | 1,954 / 1,954 B | 37 |
| `0x556e360..0x556eb02` | 1,954 B | `ExL` (+`0xb70`) | `_ZN8exchange15cancel_twap_exl17ha8511e1086fe4fc7E` | 1,954 / 1,954 B | 37 |
| `0x556eb10..0x556f2b2` | 1,954 B | `ExM` | `_ZN8exchange15cancel_twap_exm17h0bd019673699fa93E` | 1,954 / 1,954 B | 37 |

## Summary

- **Net-new matched `orderbook` FDEs**: **3** (`0x2c2f020`, `0x556e360`, `0x556eb10`), **+5,862 B** (`100.00%` raw-equal, `0` non-relocation byte diffs against `hl-node` directly from compiled `rebuilt.bin`, `111` audited 4-byte relocation fields placed in `placed.bin`, `prior_candidate` preserved on all 3 windows).
- **Clean-room build**: `#![forbid(unsafe_code)]`, `rustc 1.95.0 (59807616e 2026-04-14)`, ThinLTO, `opt-level = 3`, `overflow-checks = true`, `codegen-units = 16` (`l1` `codegen-units = 1`), zero `registry+` / external crates in `Cargo.lock`, deterministic double-build under empty `CARGO_HOME`.
- **Semantics**: Dispatches `OuterAsset::Perp(p)` (`pdi = p / 10_000`, validates `perp_books` and `perp_dexs` against `L1Err::UnknownPdi`, removes TWAP via `remove_perp`, builds `OuterDiff2b8::TwapCancel(TwapCancelEvent)` with `TwapStatus::Terminated`, flushes perp events) vs `OuterAsset::Spot(_)` (guards `spot_disabled` -> `L1Err::SpotDisabled`, removes TWAP via `remove_spot`, builds `OuterDiff2c8::TwapCancel(TwapCancelEvent)`, flushes spot events). All type/function names are descriptive.

## Verification

```bash
(cd research/work-items/RE-006-node115-agy-orderbook-cancel-twap && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-006-node115-agy-orderbook-cancel-twap/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_agy_orderbook_cancel_twap_115.py -v
```
