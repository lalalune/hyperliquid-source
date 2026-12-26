# RE-006-node115-agy-orderbook-add-twap

Independent clean-room Rust 1.95.0 reconstruction and audited relocation-field placement for the 3-copy `orderbook` `add_twap` family in Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

| Window VA | Size | Layout | Compiled Symbol | Raw-Equal | Audited Relocs |
| --- | ---: | --- | --- | --- | ---: |
| `0x2c2e230..0x2c2e7d2` | 1,442 B | `ExM` (read-only spot apply) | `_ZN8exchange16add_twap_2c2e23017hdb633f9f28f5dda3E` | 1,442 / 1,442 B | 20 |
| `0x556caa0..0x556d0a2` | 1,538 B | `ExM` (mutating spot apply) | `_ZN8exchange16add_twap_556caa017hbe116e34cb82f8fcE` | 1,538 / 1,538 B | 20 |
| `0x556d0b0..0x556d6b2` | 1,538 B | `ExL` (+`0xb70`, mutating spot apply) | `_ZN8exchange16add_twap_556d0b017hc12dfa584a903c97E` | 1,538 / 1,538 B | 20 |

## Summary

- **Net-new matched `orderbook` FDEs**: **3** (`0x2c2e230`, `0x556caa0`, `0x556d0b0`), **+4,518 B** (`100.00%` raw-equal, `0` non-relocation byte diffs against `hl-node` directly from compiled `rebuilt.bin`, `60` audited 4-byte relocation fields placed in `placed.bin`, `prior_candidate` preserved on all 3 windows).
- **Clean-room build**: `#![forbid(unsafe_code)]`, `rustc 1.95.0 (59807616e 2026-04-14)`, ThinLTO, `opt-level = 3`, `overflow-checks = true`, `codegen-units = 16` (`l1` `codegen-units = 1`), vendored offline `tikv-jemallocator` (zero `registry+` / `source =` entries in `Cargo.lock`), deterministic double-build under empty `CARGO_HOME`.
- **Semantics**: Resolves `TwapAction.asset` via `resolve_asset(asset, ex.perp_dexs(), ex.spot_meta())` into `OuterAsset`. For `Perp` builds `TwapOrder<Perp>`, calls `validate_perp`, if `!reduce_only` looks up `ex.perp_dexs().get(pdi)` (`pdi = asset / 10_000`) and validates via `check_perp_user`, then applies via `apply_perp`. For `Spot` guards `ex.spot_disabled()` -> `L1Err::SpotDisabled`, builds `TwapOrder<Spot>`, calls `validate_spot`, and applies via `apply_spot_ro` (`0x2c2e230`, readonly `TwapOrder` eliding the 88-byte argument copy) or `apply_spot_rw` (`0x556caa0`, `0x556d0b0`). All type/function names are descriptive.

## Verification

```bash
(cd research/work-items/RE-006-node115-agy-orderbook-add-twap && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-006-node115-agy-orderbook-add-twap/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_agy_orderbook_add_twap_115.py -v
```
