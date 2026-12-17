# RE-001 · Node #115 `bridge` `BridgeEvent::serialize` & `visit_seq` Independent Relocation Placements (11 First-Party FDEs -> 100% Raw-Equal)

- **Issue**: `#3917` (`bridge`, `l1/src/bridge2.rs` & `l1/src/bridge_request.rs`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: Static ELF analysis and independent relocation placement only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Upgrades **11** remaining masked first-party `bridge` windows (**4,959 B**, **129 relocations**) to **11/11 100.00% raw-equal (`relocations: []`)**, bringing `bridge` raw-equal readiness from `121/139` to **`132/139` (95.0%)** once merged by `@integrator`. Zero new coverage extent, zero dependency drift, `identity` gate remains `false`.

## Independent Derivation (Zero Native-Displacement Reading)

Every one of the **129** placed relocation fields across all 11 windows is derived independently without reading the target window's native displacements:

| Family | Windows | Bytes | Relocations Placed | Independent Derivation Basis |
| --- | ---: | ---: | ---: | --- |
| `BridgeEvent::serialize` (`Fam34`, `0x291ee60`, `0x291f0a0`, `0x44d2b50`, `0x5afbd90`, `0x5afbfd0`) | 5 | 2,805 B | 75 (`35 PC32` + `40 PLT32`) | Blind 6-cell `.rodata` instruction-boundary jump-table scan (5); exact 3-hit contiguous 5-variant `.rodata` block (`Deposit..FinalizedValidatorSetUpdate`) indexed 1-to-1 by CGU (`0..2`) (25); unique 1-hit `.rodata` singleton `RequestedValidatorSetUpdateEvent` (5); CGU-scoped `serialize_str` + `write_str_len` `.text` callees recovered from non-bridge `risk` witnesses `node115-fp-ser-risk-{22e3a20,366c890,4d72e00}` (40) |
| `UserAndUsd::visit_seq` & `DestinationAndUsd::visit_seq` (`0x1802cc0`, `0x18099e0`, `0x2f87190`, `0x2f8e3b0`, `0x47d9fd0`, `0x47e10f0`) | 6 | 2,154 B | 54 (`30 PC32` + `18 PLT32` + `6 GOTPCREL`) | CGU-scoped `Expected` vtable, `invalid_length`, element deserializer, `serde_core/src/de/value.rs:1096:17` panic `Location`, and `.got` panic slot recovered from non-bridge `fees` witnesses `node115-fp-wst-w1-fees-{180de20,2f92e00,47e5740}` (42); `.data.rel.ro` `&str` fat-pointer labels uniquely located via `.rela.dyn` `R_X86_64_RELATIVE` scan inside `[vtable, vtable + 0x1000)` (12) |
| **Total** | **11** | **4,959 B** | **129** | **11/11 100.00% raw-equal (`0` remaining relocations)** |

## Negative Controls & Cross-Host Determinism

- **Reversibility (11/11)**: restoring every placed 4-byte field recovers exact `prior_candidate.source.body_sha256`.
- **+8 displacement shift (129/129)**: shifting any placed destination by `+8` fails raw equality.
- **+4 jump-table shift (5/5)**: shifting any jump-table placement by `+4` fails raw equality.
- **1-bit body flip (11/11)**: flipping byte 0 of any placed body fails raw equality.
- **Cross-host & `-O` safety**: `rebuild.py` embeds no runtime Python/library version strings into `comparison.json` and enforces every check via explicit `RuntimeError` guards (safe under `python3 -O`).

## Limitations

- Covers 11 of the 18 remaining masked first-party `bridge` windows (`4,959 B`). The final 7 masked `bridge` serializer windows (`ser2` ×2, `ser3` ×3, `ser5` ×1, `state-ser` ×1 — `3,765 B`) and unmatched `bridge` business-logic FDEs remain open.
- Shared registry `research/byte-windows.json` is intentionally not edited here; all original unlinked entries are preserved in `previous.json` for registry integration.

## Reproduce & Verify

```bash
(cd research/work-items/RE-001-i3917-bridge-serialize-and-seq-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-001-i3917-bridge-serialize-and-seq-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_bridge_i3917_serialize_and_seq_raw_equal_115.py
```
