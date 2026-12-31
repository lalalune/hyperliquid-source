# RE-002 #11364 — W4-5b Multi-Component Unwind Closure (`dex-registry`, `assets`, `consensus`, `abci`)

Part of #11364 (also advances #3920, #3908, #3926, #3923). No gate change.

## Scope & Summary

This packet registers **21** genuinely compiled offline `rustc 1.95.0 (59807616e 2026-04-14)` `.eh_frame` / `.gcc_except_table` (LSDA) unwind records for Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), harvested from existing committed offline-buildable packets with `same_code=True`, `relaxed=True`, and exact `unwind_compare_115.cause` in `("equal", "padding")`:

- **Total newly closed unwind records**: `21` (`14` `equal`, `7` `padding`; `1744` FDE bytes, `700` LSDA bytes across `20` LSDAs)
- **Full-repo ledger coverage** (measured over all `123` committed ledger files at base `e25807286`): `131356` -> `131377` (`+21`, `0` overlap with existing committed ledgers and `0` overlap with PR #65099's 9 VAs)
- **Auto-import**: `tools/unwind_registry.py` automatically discovers `research/work-items/RE-002-i11364-unwind-sweep-*/results.tsv`, requiring zero edits to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Component Impact (Base `e25807286`, Full-Repo Ledger Baseline)

| Component | First-Party Before | First-Party After | Dependency Before | Dependency After | Combined Before -> After |
| --- | ---: | ---: | ---: | ---: | ---: |
| `dex-registry` | `621 / 631` | `625 / 631` (+4) | `147 / 151` | `151 / 151` (+4) | `768 / 782` -> `776 / 782` (+8) |
| `assets` | `1019 / 1033` | `1025 / 1033` (+6) | `62 / 63` | `63 / 63` (+1) | `1081 / 1096` -> `1088 / 1096` (+7) |
| `consensus` | `749 / 759` | `754 / 759` (+5) | `130 / 130` | `130 / 130` (+0) | `879 / 889` -> `884 / 889` (+5) |
| `abci` | `2345 / 2359` | `2346 / 2359` (+1) | `328 / 458` | `328 / 458` (+0) | `2673 / 2817` -> `2674 / 2817` (+1) |

Notably, both **`dex-registry` dependency unwinds (`151 / 151`)** and **`assets` dependency unwinds (`63 / 63`)** reach **100%** closure.

## Verified Records (`21` VAs)

| Start VA | Component | Ownership | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `0x23446c0` | `assets` | `first_party` | `padding` | `ea2c0c9fea39bc6b` | `84` | `26` | `RE-004-node115-universe-assets` |
| `0x234b000` | `assets` | `first_party` | `padding` | `abf6f0f58421975d` | `84` | `27` | `RE-004-node115-token-total-rows` |
| `0x2357a10` | `assets` | `first_party` | `equal` | `5fb287ab00433f5d` | `84` | `38` | `RE-004-node115-oracle-price-rows` |
| `0x2375e90` | `dex-registry` | `dependency` | `equal` | `3ffc47eb4eea4dda` | `84` | `39` | `RE-007-node115-category-row-collector` |
| `0x273f660` | `dex-registry` | `first_party` | `equal` | `8afc545542a631e4` | `84` | `69` | `RE-007-node115-child-netting-entry` |
| `0x294af20` | `consensus` | `first_party` | `padding` | `a970add24edf75ba` | `84` | `37` | `RE-008-node115-jail-actions-fold` |
| `0x294bd80` | `consensus` | `first_party` | `equal` | `aa31af71f9f158ec` | `80` | `0` | `RE-008-node115-consensus-timeout-search` |
| `0x2a83ae0` | `dex-registry` | `first_party` | `equal` | `de0ac205ba2f0a26` | `84` | `37` | `RE-007-i3920-transfer-checks` |
| `0x2a88650` | `dex-registry` | `first_party` | `equal` | `1a19f834fcf8b6a2` | `84` | `37` | `RE-007-i3920-transfer-checks` |
| `0x2a918f0` | `assets` | `first_party` | `padding` | `ae7dd60213c8ea4e` | `84` | `104` | `RE-004-node115-deployed-token-closure` |
| `0x2cc00c0` | `consensus` | `first_party` | `padding` | `bc4abf2a16efd2bc` | `128` | `37` | `RE-012-i3927-node-runtime-1226-peers` |
| `0x3c31160` | `abci` | `first_party` | `padding` | `663791c8edf74534` | `40` | `25` | `RE-010-node115-advt-default-ctor-3c31160` |
| `0x3db7110` | `dex-registry` | `dependency` | `equal` | `5bf3e26d6ceda693` | `84` | `32` | `RE-008-node115-dex-market-rows-collect` |
| `0x3dc5dd0` | `assets` | `dependency` | `equal` | `974473170a459ef7` | `84` | `20` | `RE-004-i3908-quote-vec-3dc5dd0` |
| `0x4d603d0` | `dex-registry` | `first_party` | `padding` | `da4ab10b4a1e35d2` | `68` | `16` | `RE-010-node115-optional-text-check-22d9600` |
| `0x5b70590` | `assets` | `first_party` | `equal` | `528861ec2a991418` | `84` | `34` | `RE-004-node115-live-market-ids` |
| `0x5b7fca0` | `consensus` | `first_party` | `equal` | `f8ccaeb4b235a55c` | `84` | `21` | `RE-008-i3926-unjailed-stake-vec-5b7fca0` |
| `0x5b845f0` | `dex-registry` | `dependency` | `equal` | `4ad2cffa9d5fbe68` | `84` | `20` | `RE-007-node115-dex-position-close-orders` |
| `0x5b90e10` | `dex-registry` | `dependency` | `equal` | `4ad2cffa9d5fbe68` | `84` | `20` | `RE-007-node115-dex-position-close-orders` |
| `0x5b96cd0` | `assets` | `first_party` | `equal` | `528861ec2a991418` | `84` | `34` | `RE-004-node115-live-market-ids` |
| `0x5ba4680` | `consensus` | `first_party` | `equal` | `7d39a035c172f927` | `84` | `27` | `RE-008-node115-payloads-by-owner` |

## Methodology & Honest Limits

- Every record was obtained by compiling the listed committed source packet offline with `rustc 1.95.0`, scanning the emitted relocatable x86-64 ELF objects via `tools/unwind_compare_115.py` (`same_code=True`, `relaxed=True`), and verifying every frame and digest via `tools/unwind_registry.py:validate_unwind_record`.
- Captured binaries (`artifacts/node/115/hl-node`, `artifacts/visor/captured/hl-visor`) are read-only static inputs and are never executed.
- Remaining missing unwinds in these four components belong to packets whose Cargo harnesses depend on external crates absent from the offline vendor cache (e.g., `tokio = "=1.53.1"`, `RE-007-node115-dex-own-position-sales`, `RE-008-node115-validator-config-visit-seq`, `RE-008-node115-consensus-identity-batch-4`, `RE-008-node115-traced-link-send`, `RE-009-node115-apply-block`, `RE-009-node115-class-value`) or external sibling source files outside this packet's scope; those are left honestly open for follow-up.

## Verification Commands (from repo root)

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w4b-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w4b-closure/verify.py --check --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w4b_closure_115.py
```
