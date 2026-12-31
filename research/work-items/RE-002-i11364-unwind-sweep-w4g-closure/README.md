# RE-002 #11364 — W4-5g Multi-Component Unwind Closure (foundation, node-runtime, orderbook, exchange, risk)

Part of #11364 (also advances #3906, #3927, #3915, #3919, #3916). No gate change.

## Scope & Summary

This packet registers **8** genuinely compiled offline `rustc 1.95.0 (59807616e 2026-04-14)` `.eh_frame` / `.gcc_except_table` (LSDA) unwind records for Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), harvested from existing committed offline-buildable packets with `same_code=True`, `relaxed=True`, and exact `unwind_compare_115.cause` in `("equal", "padding")`:

- **Total newly closed unwind records**: `8` (`6` `equal`, `2` `padding`; `552` FDE bytes, `389` LSDA bytes across `5` LSDAs)
- **Full-repo ledger coverage** (measured over all `130` committed ledger files at base `bdf0209e0`): `131419` -> `131427` (`+8`, `0` overlap with existing committed ledgers and `0` overlap with prior W4-5 unwind PRs `#65099`, `#66583`, merged `#66786`, merged `#67075`, `#67430`, and `#67438`)
- **Auto-import**: `tools/unwind_registry.py` automatically discovers `research/work-items/RE-002-i11364-unwind-sweep-*/results.tsv`, requiring zero edits to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Component Impact (Base `bdf0209e0`, Full-Repo Ledger Baseline)

| Component | First-Party Before | First-Party After | Dependency Before | Dependency After | Combined Before -> After |
| --- | ---: | ---: | ---: | ---: | ---: |
| `foundation` | `6292 / 6515` | `6293 / 6515` (+1) | `99263 / 100802` | `99264 / 100802` (+1) | `105555 / 107317` -> `105557 / 107317` (+2) |
| `node-runtime` | `755 / 872` | `755 / 872` (+0) | `331 / 380` | `333 / 380` (+2) | `1086 / 1252` -> `1088 / 1252` (+2) |
| `orderbook` | `1415 / 1687` | `1417 / 1687` (+2) | `125 / 164` | `125 / 164` (+0) | `1540 / 1851` -> `1542 / 1851` (+2) |
| `exchange` | `1025 / 1181` | `1025 / 1181` (+0) | `185 / 278` | `186 / 278` (+1) | `1210 / 1459` -> `1211 / 1459` (+1) |
| `risk` | `830 / 918` | `830 / 918` (+0) | `123 / 167` | `124 / 167` (+1) | `953 / 1085` -> `954 / 1085` (+1) |

## Verified Records (`8` VAs)

| Start VA | Component | Ownership | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `0x14ca350` | `foundation` | `first_party` | `equal` | `895018b5e83349c9` | `20` | `0` | `RE-007-node115-vaults-identity-batch-7` |
| `0x22e6180` | `orderbook` | `first_party` | `equal` | `563204d24f7de1e7` | `84` | `20` | `RE-006-node115-orderbook-level-step-22e6180` |
| `0x2322cb0` | `exchange` | `dependency` | `equal` | `8ea149dddae6e280` | `84` | `27` | `RE-010-node115-exchange-fill-rows-clone-2322cb0` |
| `0x2a998b0` | `node-runtime` | `dependency` | `padding` | `171bed0180212b08` | `64` | `289` | `RE-008-node115-alt-server-future-drop-2a998b0` |
| `0x37bf830` | `node-runtime` | `dependency` | `equal` | `1359e138225b3ac2` | `84` | `27` | `RE-012-i3927-signer-remap` |
| `0x37c0740` | `risk` | `dependency` | `padding` | `0e790147a32948e5` | `68` | `0` | `RE-007-i3916-risk-tier-links-37c0740` |
| `0x50bd800` | `orderbook` | `first_party` | `equal` | `032d281b590f106e` | `80` | `0` | `RE-006-i3915-spot-side-record` |
| `0x5348950` | `foundation` | `dependency` | `equal` | `7d6329e60da94e9a` | `68` | `26` | `RE-001-i3917-bridge-selection-sets-units` |

## Methodology & Honest Limits

- Every record was obtained by compiling the listed committed source packet offline with `rustc 1.95.0`, scanning the emitted relocatable x86-64 ELF objects via `tools/unwind_compare_115.py` (`same_code=True`, `relaxed=True`), and verifying every frame and digest via `tools/unwind_registry.py:validate_unwind_record`.
- Captured binaries (`artifacts/node/115/hl-node`, `artifacts/visor/captured/hl-visor`) are read-only static inputs and are never executed.
- Remaining missing unwinds belong to relocation-only packets, exact-copy registrations, or Cargo harnesses requiring external crates/fixtures outside this packet's offline scope and are left honestly open for follow-up.

## Verification Commands (from repo root)

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w4g-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w4g-closure/verify.py --check --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w4g_closure_115.py
```
