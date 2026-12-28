# RE-002 #11364 — W4-5e Multi-Component Unwind Closure (foundation, orderbook, node-runtime, exchange)

Part of #11364 (also advances #3906, #3915, #3927, #3919). No gate change.

## Scope & Summary

This packet registers **21** genuinely compiled offline `rustc 1.95.0 (59807616e 2026-04-14)` `.eh_frame` / `.gcc_except_table` (LSDA) unwind records for Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), harvested from existing committed offline-buildable packets with `same_code=True`, `relaxed=True`, and exact `unwind_compare_115.cause` in `("equal", "padding")`:

- **Total newly closed unwind records**: `21` (`18` `equal`, `3` `padding`; `1616` FDE bytes, `707` LSDA bytes across `13` LSDAs)
- **Full-repo ledger coverage** (measured over all `129` committed ledger files at base `7a00db508`): `131399` -> `131420` (`+21`, `0` overlap with existing committed ledgers, `0` overlap with PR #65099's 9 VAs, `0` overlap with PR #66583's 21 VAs, `0` overlap with merged PR #66786's 20 VAs, and `0` overlap with PR #67075's 20 VAs)
- **Auto-import**: `tools/unwind_registry.py` automatically discovers `research/work-items/RE-002-i11364-unwind-sweep-*/results.tsv`, requiring zero edits to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Component Impact (Base `7a00db508`, Full-Repo Ledger Baseline)

| Component | First-Party Before | First-Party After | Dependency Before | Dependency After | Combined Before -> After |
| --- | ---: | ---: | ---: | ---: | ---: |
| `foundation` | `6292 / 6515` | `6296 / 6515` (+4) | `99263 / 100802` | `99270 / 100802` (+7) | `105555 / 107317` -> `105566 / 107317` (+11) |
| `orderbook` | `1410 / 1687` | `1415 / 1687` (+5) | `125 / 164` | `125 / 164` (+0) | `1535 / 1851` -> `1540 / 1851` (+5) |
| `node-runtime` | `749 / 872` | `752 / 872` (+3) | `331 / 380` | `331 / 380` (+0) | `1080 / 1252` -> `1083 / 1252` (+3) |
| `exchange` | `1018 / 1181` | `1018 / 1181` (+0) | `185 / 278` | `187 / 278` (+2) | `1203 / 1459` -> `1205 / 1459` (+2) |

## Verified Records (`21` VAs)

| Start VA | Component | Ownership | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `0x1549610` | `foundation` | `first_party` | `equal` | `22a1defe0d29d664` | `40` | `20` | `RE-001-node115-foundation-publisher-role-path` |
| `0x15642f0` | `foundation` | `first_party` | `equal` | `168a81c73b28957d` | `56` | `0` | `RE-001-node115-foundation-elapsed-seconds` |
| `0x21cded0` | `orderbook` | `first_party` | `equal` | `5f910086ebb55a32` | `64` | `0` | `RE-001-i3929-trigger-newtype-variant-21cded0` |
| `0x21cea90` | `orderbook` | `first_party` | `equal` | `c70ebcd7ed74375e` | `56` | `0` | `RE-001-i3929-trigger-newtype-variant-json-21cea90` |
| `0x2d35520` | `orderbook` | `first_party` | `padding` | `38e312d04a409a1b` | `76` | `0` | `RE-001-i3906-foundation-dec24-wave1` |
| `0x2ed2e40` | `foundation` | `dependency` | `equal` | `470d6451d2481c2d` | `76` | `0` | `RE-001-node115-p05-float88-sorts` |
| `0x36a1330` | `foundation` | `first_party` | `equal` | `788b0ab0284d5413` | `84` | `37` | `RE-001-i3906-foundation-dec24-wave31` |
| `0x3d6c090` | `foundation` | `dependency` | `padding` | `cf6c89c571a97d39` | `84` | `73` | `RE-002-node115-queued-rows-by-time` |
| `0x3d73f20` | `foundation` | `dependency` | `equal` | `f7545d6d7cae38e3` | `112` | `54` | `RE-002-node115-queued-rows-by-time` |
| `0x3da5ac0` | `foundation` | `dependency` | `equal` | `85f496e55935840c` | `76` | `0` | `RE-001-i3906-foundation-dec24-wave20` |
| `0x3da6cd0` | `foundation` | `dependency` | `equal` | `07b7cbef6a801919` | `76` | `0` | `RE-001-i3906-foundation-dec24-wave20` |
| `0x3dcee80` | `foundation` | `dependency` | `equal` | `3ee2d0d8fee29eb5` | `84` | `57` | `RE-001-node115-template-row-collects` |
| `0x4550060` | `foundation` | `dependency` | `equal` | `c3441c53b1c23a0d` | `84` | `81` | `RE-002-node115-queued-rows-by-time` |
| `0x4facd10` | `node-runtime` | `first_party` | `equal` | `2ca40272311d934f` | `84` | `109` | `RE-012-i3927-node-runtime-dec24-wave38` |
| `0x579c740` | `orderbook` | `first_party` | `equal` | `5f910086ebb55a32` | `64` | `0` | `RE-001-i3929-trigger-newtype-variant-579c740` |
| `0x57e69b0` | `foundation` | `first_party` | `padding` | `3497454677d66d80` | `84` | `41` | `RE-001-node115-alt-dec24-bounded-map` |
| `0x58f40f0` | `orderbook` | `first_party` | `equal` | `2480a6940221d8df` | `84` | `37` | `RE-006-i3915-book-user-cancel` |
| `0x5a6d390` | `node-runtime` | `first_party` | `equal` | `c65ffdf09429bd4a` | `84` | `73` | `RE-012-i3927-node-runtime-dec24-wave31` |
| `0x5a70660` | `node-runtime` | `first_party` | `equal` | `7f51d5127cb1a4ee` | `80` | `61` | `RE-012-i3927-node-runtime-dec24-wave35` |
| `0x5b8fed0` | `exchange` | `dependency` | `equal` | `cf8f4f6ca28c166c` | `84` | `32` | `RE-010-node115-exchange-pair-collectors-5b8fed0` |
| `0x5ba37b0` | `exchange` | `dependency` | `equal` | `cf8f4f6ca28c166c` | `84` | `32` | `RE-010-node115-exchange-pair-collectors-5b8fed0` |

## Methodology & Honest Limits

- Every record was obtained by compiling the listed committed source packet offline with `rustc 1.95.0`, scanning the emitted relocatable x86-64 ELF objects via `tools/unwind_compare_115.py` (`same_code=True`, `relaxed=True`), and verifying every frame and digest via `tools/unwind_registry.py:validate_unwind_record`.
- Captured binaries (`artifacts/node/115/hl-node`, `artifacts/visor/captured/hl-visor`) are read-only static inputs and are never executed.
- Remaining missing unwinds in these components belong to relocation-only packets, exact-copy registrations, or Cargo harnesses requiring external crates/fixtures outside this packet's offline scope and are left honestly open for follow-up.

## Verification Commands (from repo root)

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w4e-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w4e-closure/verify.py --check --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w4e_closure_115.py
```
