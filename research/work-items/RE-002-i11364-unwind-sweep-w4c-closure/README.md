# RE-002 #11364 — W4-5c Multi-Component Unwind Closure (orderbook, exchange, l1-shared, risk)

Part of #11364 (also advances #3915, #3919, #3914, #3916). No gate change.

## Scope & Summary

This packet registers **20** genuinely compiled offline `rustc 1.95.0 (59807616e 2026-04-14)` `.eh_frame` / `.gcc_except_table` (LSDA) unwind records for Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), harvested from existing committed offline-buildable first-party packets with `same_code=True`, `relaxed=True`, and exact `unwind_compare_115.cause` in `("equal", "padding")`:

- **Total newly closed unwind records**: `20` (`18` `equal`, `2` `padding`; `1576` FDE bytes, `819` LSDA bytes across `11` LSDAs)
- **Full-repo ledger coverage** (measured over all `124` committed ledger files at base `06c1fb2ac`): `131357` -> `131377` (`+20`, `0` overlap with existing committed ledgers, `0` overlap with PR #65099's 9 VAs, and `0` overlap with PR #66583's 21 VAs)
- **Auto-import**: `tools/unwind_registry.py` automatically discovers `research/work-items/RE-002-i11364-unwind-sweep-*/results.tsv`, requiring zero edits to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Component Impact (Base `06c1fb2ac`, Full-Repo Ledger Baseline)

| Component | First-Party Before | First-Party After | Dependency Before | Dependency After | Combined Before -> After |
| --- | ---: | ---: | ---: | ---: | ---: |
| `orderbook` | `1419 / 1700` | `1423 / 1700` (+4) | `125 / 164` | `125 / 164` (+0) | `1544 / 1864` -> `1548 / 1864` (+4) |
| `exchange` | `1041 / 1212` | `1049 / 1212` (+8) | `185 / 278` | `185 / 278` (+0) | `1226 / 1490` -> `1234 / 1490` (+8) |
| `l1-shared` | `764 / 856` | `769 / 856` (+5) | `33 / 46` | `33 / 46` (+0) | `797 / 902` -> `802 / 902` (+5) |
| `risk` | `867 / 958` | `870 / 958` (+3) | `123 / 167` | `123 / 167` (+0) | `990 / 1125` -> `993 / 1125` (+3) |

## Verified Records (`20` VAs)

| Start VA | Component | Ownership | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `0x2bba100` | `l1-shared` | `first_party` | `equal` | `667ba8f99d681438` | `80` | `0` | `RE-001-node115-bole-max-amount` |
| `0x2c6a640` | `exchange` | `first_party` | `equal` | `7cd75ef3d0c978d5` | `84` | `93` | `RE-006-node115-timed-place-match` |
| `0x2c6b3b0` | `exchange` | `first_party` | `equal` | `717f3ac2c0298c7e` | `84` | `85` | `RE-006-node115-timed-place-match` |
| `0x2d27720` | `exchange` | `first_party` | `equal` | `dd4556137e37acbb` | `76` | `0` | `RE-001-node115-bole-legs-usdc-5a090d0-2d27720` |
| `0x3c41fd0` | `risk` | `first_party` | `equal` | `04949d8a8af3f96e` | `36` | `0` | `RE-007-node115-perp-max-leverage-3c41fd0` |
| `0x42044d0` | `risk` | `first_party` | `equal` | `06e964006c5d7529` | `76` | `0` | `RE-007-node115-risk-adjust-size-42044d0` |
| `0x44889f0` | `risk` | `first_party` | `equal` | `1508c0d4c4f2e2e2` | `76` | `0` | `RE-001-node115-fill-closed-pnl-dir-44889f0` |
| `0x5378220` | `l1-shared` | `first_party` | `equal` | `9461465c2da2be07` | `84` | `153` | `RE-001-i3914-global-vote-add-5378220` |
| `0x548f430` | `l1-shared` | `first_party` | `equal` | `667ba8f99d681438` | `80` | `0` | `RE-001-node115-bole-max-amount` |
| `0x55f7090` | `exchange` | `first_party` | `equal` | `7cd75ef3d0c978d5` | `84` | `93` | `RE-006-node115-timed-place-match` |
| `0x55f7e00` | `exchange` | `first_party` | `equal` | `7cd75ef3d0c978d5` | `84` | `93` | `RE-006-node115-timed-place-match` |
| `0x55f8b70` | `exchange` | `first_party` | `equal` | `717f3ac2c0298c7e` | `84` | `85` | `RE-006-node115-timed-place-match` |
| `0x55f9290` | `exchange` | `first_party` | `equal` | `717f3ac2c0298c7e` | `84` | `85` | `RE-006-node115-timed-place-match` |
| `0x58f4c70` | `orderbook` | `first_party` | `equal` | `cc7cfd9bd7ed3162` | `84` | `33` | `RE-006-i3915-mid-builders` |
| `0x58f5060` | `orderbook` | `first_party` | `equal` | `cc7cfd9bd7ed3162` | `84` | `33` | `RE-006-i3915-mid-builders` |
| `0x58f5450` | `orderbook` | `first_party` | `equal` | `cc7cfd9bd7ed3162` | `84` | `33` | `RE-006-i3915-mid-builders` |
| `0x58f5840` | `orderbook` | `first_party` | `equal` | `cc7cfd9bd7ed3162` | `84` | `33` | `RE-006-i3915-mid-builders` |
| `0x5a090d0` | `exchange` | `first_party` | `equal` | `dd4556137e37acbb` | `76` | `0` | `RE-001-node115-bole-legs-usdc-5a090d0-2d27720` |
| `0x5a0b300` | `l1-shared` | `first_party` | `padding` | `a256394f3eae4094` | `76` | `0` | `RE-001-bole-reserve-update-5a0b300` |
| `0x5a0b6e0` | `l1-shared` | `first_party` | `padding` | `ea14c74f9f60699f` | `76` | `0` | `RE-001-bole-reserve-update-5a0b300` |

## Methodology & Honest Limits

- Every record was obtained by compiling the listed committed source packet offline with `rustc 1.95.0`, scanning the emitted relocatable x86-64 ELF objects via `tools/unwind_compare_115.py` (`same_code=True`, `relaxed=True`), and verifying every frame and digest via `tools/unwind_registry.py:validate_unwind_record`.
- Captured binaries (`artifacts/node/115/hl-node`, `artifacts/visor/captured/hl-visor`) are read-only static inputs and are never executed.
- Remaining missing first-party unwinds in these components belong to relocation-only packets, exact-copy registrations, or Cargo harnesses requiring external crates/fixtures outside this packet's offline scope and are left honestly open for follow-up.

## Verification Commands (from repo root)

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w4c-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w4c-closure/verify.py --check --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w4c_closure_115.py
```
