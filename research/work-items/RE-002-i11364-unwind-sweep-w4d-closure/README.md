# RE-002 #11364 — W4-5d Multi-Component Unwind Closure (exchange, node-runtime, orderbook, l1-shared)

Part of #11364 (also advances #3919, #3927, #3915, #3914). No gate change.

## Scope & Summary

This packet registers **20** genuinely compiled offline `rustc 1.95.0 (59807616e 2026-04-14)` `.eh_frame` / `.gcc_except_table` (LSDA) unwind records for Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), harvested from existing committed offline-buildable first-party packets with `same_code=True`, `relaxed=True`, and exact `unwind_compare_115.cause` in `("equal", "padding")`:

- **Total newly closed unwind records**: `20` (`12` `equal`, `8` `padding`; `1688` FDE bytes, `1273` LSDA bytes across `15` LSDAs)
- **Full-repo ledger coverage** (measured over all `128` committed ledger files at base `b823d9e99`): `131379` -> `131399` (`+20`, `0` overlap with existing committed ledgers, `0` overlap with PR #65099's 9 VAs, `0` overlap with PR #66583's 21 VAs, and `0` overlap with PR #66786's 20 VAs)
- **Auto-import**: `tools/unwind_registry.py` automatically discovers `research/work-items/RE-002-i11364-unwind-sweep-*/results.tsv`, requiring zero edits to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Component Impact (Base `b823d9e99`, Full-Repo Ledger Baseline)

| Component | First-Party Before | First-Party After | Dependency Before | Dependency After | Combined Before -> After |
| --- | ---: | ---: | ---: | ---: | ---: |
| `exchange` | `1031 / 1202` | `1038 / 1202` (+7) | `185 / 278` | `185 / 278` (+0) | `1216 / 1480` -> `1223 / 1480` (+7) |
| `node-runtime` | `749 / 872` | `755 / 872` (+6) | `331 / 379` | `331 / 379` (+0) | `1080 / 1251` -> `1086 / 1251` (+6) |
| `orderbook` | `1406 / 1687` | `1411 / 1687` (+5) | `125 / 164` | `125 / 164` (+0) | `1531 / 1851` -> `1536 / 1851` (+5) |
| `l1-shared` | `764 / 856` | `766 / 856` (+2) | `33 / 46` | `33 / 46` (+0) | `797 / 902` -> `799 / 902` (+2) |

## Verified Records (`20` VAs)

| Start VA | Component | Ownership | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `0x22d9600` | `exchange` | `first_party` | `padding` | `da4ab10b4a1e35d2` | `68` | `16` | `RE-010-node115-optional-text-check-22d9600` |
| `0x233c470` | `orderbook` | `first_party` | `padding` | `1dbd747080439717` | `76` | `0` | `RE-006-node115-user-status-rows` |
| `0x27039f0` | `exchange` | `first_party` | `equal` | `eaaa86ff48fb77d3` | `108` | `32` | `RE-010-node115-exchange-child-rows-fold-27039f0` |
| `0x27622f0` | `exchange` | `first_party` | `padding` | `f850a0b878e93b6a` | `84` | `37` | `RE-010-node115-exchange-bole-quote-27622f0` |
| `0x2c2f020` | `orderbook` | `first_party` | `padding` | `ca67aedbcbe75203` | `84` | `145` | `RE-006-node115-agy-orderbook-cancel-twap` |
| `0x2c845c0` | `node-runtime` | `first_party` | `equal` | `f4ca2cd1e767f91e` | `88` | `73` | `RE-012-i3927-node-runtime-dec24-wave29` |
| `0x4dfe550` | `node-runtime` | `first_party` | `equal` | `a5f3ffe9d571ced1` | `84` | `29` | `RE-012-i3927-node-runtime-1226-peers` |
| `0x4e40990` | `l1-shared` | `first_party` | `padding` | `6c5a3b49b40ef1b3` | `84` | `37` | `RE-001-i3914-tracker-pending-count-4e40990` |
| `0x4e41510` | `l1-shared` | `first_party` | `equal` | `ec740ee874c3005a` | `84` | `37` | `RE-001-i3914-tracker-pending-count-4e41510` |
| `0x54c6c90` | `exchange` | `first_party` | `padding` | `80e43d0decd1bbdc` | `84` | `45` | `RE-004-node115-daily-fee-sweep-twins` |
| `0x556e360` | `orderbook` | `first_party` | `equal` | `d2b91d220fcfe7af` | `84` | `145` | `RE-006-node115-agy-orderbook-cancel-twap` |
| `0x556eb10` | `orderbook` | `first_party` | `padding` | `ca67aedbcbe75203` | `84` | `145` | `RE-006-node115-agy-orderbook-cancel-twap` |
| `0x5609df0` | `exchange` | `first_party` | `equal` | `c822fd0c0b2225d1` | `76` | `0` | `RE-001-i3923-abci-blp-mode-dispatch-5609df0` |
| `0x5609fb0` | `exchange` | `first_party` | `equal` | `c822fd0c0b2225d1` | `76` | `0` | `RE-001-i3923-abci-blp-mode-dispatch-5609fb0` |
| `0x561b550` | `node-runtime` | `first_party` | `equal` | `668ba9ca6a1ca649` | `80` | `0` | `RE-012-i3927-node-runtime-1226-peers` |
| `0x56467d0` | `node-runtime` | `first_party` | `equal` | `511142b82e7b871c` | `84` | `161` | `RE-009-i3910-storage-dec25-bootstrap-finish` |
| `0x5a3d030` | `node-runtime` | `first_party` | `equal` | `f4ca2cd1e767f91e` | `88` | `73` | `RE-012-i3927-node-runtime-dec24-wave29` |
| `0x5a6bfb0` | `node-runtime` | `first_party` | `equal` | `2bf0b96ef31c93cc` | `112` | `237` | `RE-009-i3910-storage-dec25-engines` |
| `0x5b6d440` | `orderbook` | `first_party` | `padding` | `1dbd747080439717` | `76` | `0` | `RE-006-node115-user-status-rows` |
| `0x5b95910` | `exchange` | `first_party` | `equal` | `4c51e67430ef8cc7` | `84` | `61` | `RE-008-i3919-exchange-l1map-kept-rows` |

## Methodology & Honest Limits

- Every record was obtained by compiling the listed committed source packet offline with `rustc 1.95.0`, scanning the emitted relocatable x86-64 ELF objects via `tools/unwind_compare_115.py` (`same_code=True`, `relaxed=True`), and verifying every frame and digest via `tools/unwind_registry.py:validate_unwind_record`.
- Captured binaries (`artifacts/node/115/hl-node`, `artifacts/visor/captured/hl-visor`) are read-only static inputs and are never executed.
- Remaining missing first-party unwinds in these components belong to relocation-only packets, exact-copy registrations, or Cargo harnesses requiring external crates/fixtures outside this packet's offline scope and are left honestly open for follow-up.

## Verification Commands (from repo root)

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w4d-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w4d-closure/verify.py --check --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w4d_closure_115.py
```
