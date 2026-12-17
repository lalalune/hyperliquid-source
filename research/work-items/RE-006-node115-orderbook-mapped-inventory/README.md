# RE-006 Node #115 Unified `orderbook` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `orderbook` (Issue #3915)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.data.rel.ro` `Location` structs, `.rodata` literals, `.text` instruction anchors, and static `E8` call edges. Supports the `orderbook` `mapped` gate only (`total_function_windows_for_identity` stays `null` pending uncompared outbound callee attribution).

## Purpose (Closes Dec 11 `review.json` & Verifier `mapped` Gaps)

The December 11 review rated `orderbook` `mapped` `partially_supported` because `RE-006-node115-orderbook-closure` was a panic-`Location` census that:
1. Omitted non-panicking `book`/`slab`/`level`/`relations`/`twap`/`priority_three` FDEs outside the 4 hand-picked extras.
2. Did not reconcile `l1/order_wire.rs` against `#115` `.rodata` or sibling wire-codec components.
3. Mixed 140 `books.rs` callers (`549,681 B`, 73% of its total) into `orderbook` bytes without separating sibling/external callers.
4. Depended on ignored, generated `work/index/node-115-fde.tsv` instead of parsing `#115` `.eh_frame` directly.

This unified inventory resolves all four gaps directly from raw `#115` ELF bytes:

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Core `book/*` + `slab/*` + `level.rs` Location FDEs | 36 |
| Extra business FDEs (impact walk + 3x 12-step price shaper CGUs) | 4 |
| Registered `orderbook` byte-windows at snapshot (`0` extent mismatches) | 507 (`169,229 B`) |
| `src/node115-*` cited non-panicking `#115` FDEs (16 crates + 9 nested `priority_three` sub-crates) | 61 |
| Strictly `orderbook`-bracketed residual `.eh_frame` FDEs (35 CGU runs) | 189 |
| **Unified owned distinct `#115` `.eh_frame` FDEs** | **749** |
| **Unified owned `.text` span** | **836,426 B** |
| Excluded external `books.rs` callers (`external_books_rs_callers.tsv`) | 82 (`476,374 B`) |
| Verified `.data.rel.ro` `Location` structs via `.rela.dyn` (6 source files) | 35 / 35 |
| Verified `.rodata` literals / `.text` instruction anchors | 3 / 12 |
| Static `E8` call edges internal to unified owned set | 366 |
| Distinct uncompared outbound `E8` callees | 490 |

## Ownership Partition & Scope Reconciliations

- **Zero-inflation `books.rs` caller partition (140 legacy FDEs):** `51` are registered `orderbook` windows and `7` are strictly inside `orderbook` CGU brackets (included in `inventory.tsv`), while **`82` external callers (`476,374 B`)** — `11` `dex-registry`, `3` `risk`, `1` `evm`, and `67` uncompared external callers — are formally excluded into `external_books_rs_callers.tsv`.
- **`l1/order_wire.rs` reconciliation:** Verified `0` occurrences of `l1/src/order_wire.rs` / `order_wire.rs` in `#115` `.rodata` and `0` `.data.rel.ro` `Location` structs. Wire-level `OrderWire`/`Tif`/`Tpsl`/`OrderType`/`Grouping` codecs are accounted for across `orderbook` (`73` windows), `action-wire` (`45` windows), and `action-dispatch` (`5` windows), matching `src/node115-orderbook/README.md`.
- **`priority_three` reconciliation (`28` FDEs):** `7` owned `orderbook`/uncompared FDEs (`0x58df360`, `0x58df790`, `0x28cd7a0`, `0x369f950`, `0x36a1330`, `0x538cd30`, `0x5397b50`) are in `inventory.tsv`; `21` shared `foundation`/`assets` helpers (including the 3 prefix copies `0x1839480`, `0x2fbf570`, `0x48117a0`) are recorded in `records.json["priority_three_reconciliation"]` without double-counting.

## Outbound Call Graph

Static `E8` calls leaving the unified owned `orderbook` set reach registered sibling components (`action-dispatch: 25`, `action-wire: 84`, `assets: 31`, `consensus: 6`, `dex-registry: 34`, `evm: 20`, `exchange: 9`, `fees: 16`, `foundation: 1231`, `node-runtime: 19`, `risk: 4`) plus `490` distinct uncompared outbound callees.

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_orderbook_mapped_inventory_115 -v
```
