# RE-006 Node #115 Live-Emulated `orderbook` Differential Behavior Suite

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `orderbook` (Issue #3915)
- **Claim status:** Observation of pinned `#115` machine code interpreted offline via `tools/x86_115.py` (target binary is never executed natively) differentially checked against independently authored Rust implementations in `src/node115-orderbook` and its component crates. Supports the `orderbook` `behavior` gate (`identity` remains `false`).

## Purpose (Closes Dec 11 `review.json` `behavior` Objections)

The December 11 review rated `orderbook` `behavior` `partially_supported` because `src/node115-orderbook` tests were author-derived scenarios rather than differential vectors driven from `#115` machine code across order insertion, cancel/unlink, matching/impact rounding & overflow, price shaping, modify, crossed-book gating, TIF codec, and `priority_three`.

This packet interprets **20 distinct `#115` `.eh_frame` FDEs** across **8 core `orderbook` subsystems** live inside `tools/x86_115.py`, commits **426 deterministic differential vectors** in `vectors.tsv`, verifies **6/6 live instruction-mutation negative controls**, and differentially asserts **426/426 exact matches** in `src/node115-orderbook/tests/differential_node115_emulation.rs` under an empty `CARGO_HOME` (`--offline --locked`, `0` `crates.io` registry entries).

## Emulated `#115` Subsystems (20 FDEs / 426 Vectors)

| Subsystem | `#115` FDE(s) | Vectors | Rust Differential Target |
| --- | --- | ---: | --- |
| Slab order insertion & FIFO level link | `0x58df360`, `0x58df790` | 12 | `OrderSlab::insert_and_link` (`slab.rs`) |
| Order cancel & level unlink | `0x58dfbc0`, `0x58dff20` | 18 | `OrderSlab::unlink` (`slab.rs`) |
| Impact walk (rounding & `0x7fff_ffff_ffff_fffe` overflow) | `0x46a6370` | 16 | `impact_walk_levels` (`impact_walk.rs`) |
| 5-sig-fig tick ladder (14 rungs × 5 decimals + panics) | `0x5a01110`, `0x2891f50` | 264 | `tick_size_with_cap` (`mid_market_order_builder`) |
| Modify cancel/replace row wrappers (perp & spot) | `0x52087b0`, `0x5208890` | 24 | Modify row split & `0x1a2 -> 0x0e / else -> 0x0f` |
| Crossed-book mode-0 early-return gate (all 4 CGU copies) | `0x58e74c0`, `0x58e8970`, `0x23d4790`, `0x23d76c0` | 4 | `Book::assert_not_crossed` (`matching.rs`) |
| TIF wire codec (`visit_str` & `visit_bytes`, 4 copies) | `0x25cee60`, `0x4447430`, `0x25ced60`, `0x4447330` | 58 | `Tif::from_name` / `Tif::from_bytes` (`tif_name_codec`) |
| Priority-three 3-copy normal-path projection | `0x1839480`, `0x2fbf570`, `0x48117a0` | 30 | `priority_three::project` (`node115-priority-three`) |

## Negative Corruption Controls (6/6 Rejected)

`emulate.py --self-test` patches real `#115` instruction bytes in memory across 6 distinct FDEs (`0x25cee94` TIF tag, `0x46a638b` impact-walk product cap, `0x5a01119` tick rung threshold, `0x5208819` modify Ok tag, `0x58dfbf5` unlink vacant sentinel, `0x18394aa` priority-three cursor step) and proves every single mutation changes the emulated output and is rejected.

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-behavior-emulation/emulate.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_orderbook_behavior_emulation_115 -v
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
```
