# RE-002 #11364 — Wave 5b Multi-Component First-Party Unwind Closure (`l1-shared`, `orderbook`, `foundation`)

Target: `artifacts/node/115/hl-node` (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only — never executed).
Base commit: `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline.
Scope: `Part of #11364`. `No gate change.`

## Summary

This sweep independently compiles and verifies **74 previously unregistered first-party `.eh_frame` / LSDA unwind records** across three components (`l1-shared`, `orderbook`, `foundation`) from **23 committed source packets**, achieving **`66` `equal` + `8` `padding` verdicts** (`0` differing; **`5736` FDE bytes** and **`5721` LSDA bytes** across **`68` LSDA tables**).

All records are auto-imported by `tools/unwind_registry.py` via `research/work-items/RE-002-i11364-unwind-sweep-w5b-closure/results.tsv`. Zero edits are made to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Per-Component & Global Unwind Delta (on `bdf0209e0`)

| Component | Registered FP FDEs | Before W5b (`bdf0209e0`) | Added by W5b | After W5b (`bdf0209e0` + W5b) | Covered by Open/Staged PRs | Remaining Unclosed FP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `l1-shared` (`#3914`) | `857` | `771` | `+29` (`25` equal, `4` padding) | `800/857` | `0` | `57` |
| `orderbook` (`#3915`) | `1697` | `1412` | `+39` (`35` equal, `4` padding) | `1451/1697` | `7` | `239` |
| `foundation` (`#3906`) | `6515` | `6292` | `+6` (`6` equal, `0` padding) | `6298/6515` | `7` | `210` |
| **3-Component FP Subtotal** | **`9069`** | **`8475`** | **`+74` (`66` equal, `8` padding)** | **`8549/9069`** | **`14`** | **`506`** |

- **Global unwind ledger count (`tools/unwind_registry.py`)**: `131419` -> **`131493`** (`+74` records; registered byte-windows covered `131418/134571` -> **`131492/134571`**).
- **Disjointness**: `0` overlap with all `131419` committed ledger VAs on `bdf0209e0`, `0` overlap with all `73` VAs in open unwind PRs (`#65099` [9], `#66583` [21], `#67430` [21], `#67438` [14], `#67726` [8]), `0` overlap with `#62988` (`4` `dex-registry` VAs), `0` overlap with `#61679`, and `0` overlap with staged Wave 5 Lane A (`06b87fab0`, `24` VAs) — `101` total open/staged PR VAs strictly excluded.

## Verified Unwind Records (`74` total: `66` `equal`, `8` `padding`)

| Start VA | Component | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | ---: | ---: | --- |
| `0x23f9980` | `orderbook` | `equal` | `01f96df504906aa3` | `68` | `45` | `RE-006-i3915-book-user-state-encoders` |
| `0x23f9df0` | `orderbook` | `equal` | `de142c2e6a942f3a` | `84` | `41` | `RE-006-i3915-book-user-state-encoders` |
| `0x23fa1f0` | `orderbook` | `equal` | `01f96df504906aa3` | `68` | `45` | `RE-006-i3915-book-user-state-encoders` |
| `0x23fa660` | `orderbook` | `equal` | `de142c2e6a942f3a` | `84` | `41` | `RE-006-i3915-book-user-state-encoders` |
| `0x23faa60` | `orderbook` | `equal` | `729ee43c62881e75` | `52` | `41` | `RE-006-i3915-book-user-state-encoders` |
| `0x23fac20` | `orderbook` | `equal` | `729ee43c62881e75` | `52` | `41` | `RE-006-i3915-book-user-state-encoders` |
| `0x28ad910` | `l1-shared` | `equal` | `7e3eaf151c73029d` | `84` | `121` | `RE-001-i3914-round-prune-115` |
| `0x28aeac0` | `l1-shared` | `equal` | `a0f378caff8ec7b1` | `84` | `153` | `RE-001-i3914-digest-vote-pair-115` |
| `0x28b2f10` | `l1-shared` | `equal` | `a0f378caff8ec7b1` | `84` | `153` | `RE-001-i3914-digest-vote-pair-115` |
| `0x2d31530` | `orderbook` | `equal` | `6f207f12a38fa371` | `84` | `17` | `RE-006-i3915-twap-due-drain` |
| `0x2d319c0` | `orderbook` | `equal` | `6f207f12a38fa371` | `84` | `17` | `RE-006-i3915-twap-due-drain` |
| `0x2d34a60` | `orderbook` | `equal` | `3beab9df43f2bb90` | `84` | `22` | `RE-006-i3915-twap-user-cancel` |
| `0x2d34fc0` | `orderbook` | `equal` | `3beab9df43f2bb90` | `84` | `22` | `RE-006-i3915-twap-user-cancel` |
| `0x3689150` | `l1-shared` | `padding` | `91d364220cb274ba` | `60` | `37` | `RE-011-i3917-bridge-tracker-start` |
| `0x368c5b0` | `l1-shared` | `equal` | `15645f1383cc8d6f` | `84` | `65` | `RE-011-i3917-bridge-withdrawal-final-votes` |
| `0x38cef40` | `orderbook` | `equal` | `01f96df504906aa3` | `68` | `45` | `RE-006-i3915-book-user-state-encoders` |
| `0x38cf3b0` | `orderbook` | `equal` | `de142c2e6a942f3a` | `84` | `41` | `RE-006-i3915-book-user-state-encoders` |
| `0x38cf7b0` | `orderbook` | `equal` | `729ee43c62881e75` | `52` | `41` | `RE-006-i3915-book-user-state-encoders` |
| `0x38cf970` | `orderbook` | `equal` | `de142c2e6a942f3a` | `84` | `41` | `RE-006-i3915-book-user-state-encoders` |
| `0x38cfd70` | `orderbook` | `equal` | `01f96df504906aa3` | `68` | `45` | `RE-006-i3915-book-user-state-encoders` |
| `0x38d01e0` | `orderbook` | `equal` | `729ee43c62881e75` | `52` | `41` | `RE-006-i3915-book-user-state-encoders` |
| `0x3d973d0` | `l1-shared` | `equal` | `ce4aab4b9dccbbe9` | `76` | `0` | `RE-010-node115-agent-link-collect` |
| `0x3f0e380` | `l1-shared` | `equal` | `bfb0783111d69e52` | `64` | `29` | `RE-001-i3917-bridge-vote-tracker-new` |
| `0x3f0e460` | `l1-shared` | `padding` | `bdda8b6fbceed0e9` | `76` | `37` | `RE-001-i3917-bridge-signature-accept` |
| `0x3fda730` | `orderbook` | `equal` | `d6fb020000e490da` | `84` | `201` | `RE-002-node115-vendored-p16-json-readers` |
| `0x3fea760` | `l1-shared` | `equal` | `4bae8f09826e688f` | `84` | `205` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x4008df0` | `l1-shared` | `equal` | `5d5c310c9dac2cfb` | `84` | `205` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x4018390` | `foundation` | `equal` | `af74067c17dbdae4` | `84` | `269` | `RE-002-node115-vendored-p16-json-readers` |
| `0x4029300` | `foundation` | `equal` | `1d68fe505204b148` | `84` | `157` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x402b240` | `l1-shared` | `equal` | `5d5c310c9dac2cfb` | `84` | `205` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x4035850` | `l1-shared` | `equal` | `828e86f1e84aa88a` | `84` | `209` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x403fd60` | `foundation` | `equal` | `af74067c17dbdae4` | `84` | `269` | `RE-002-node115-vendored-p16-json-readers` |
| `0x4041a60` | `l1-shared` | `equal` | `828e86f1e84aa88a` | `84` | `209` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x404db80` | `l1-shared` | `equal` | `016c00d7dcc6768a` | `84` | `189` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x40c3180` | `l1-shared` | `equal` | `d7f50882eeacde25` | `84` | `209` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x40cc700` | `l1-shared` | `equal` | `b46aff97d9fa37b5` | `84` | `213` | `RE-002-node115-vendored-p16-json-readers` |
| `0x40da1f0` | `l1-shared` | `equal` | `5d5c310c9dac2cfb` | `84` | `205` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x40ead90` | `l1-shared` | `equal` | `016c00d7dcc6768a` | `84` | `189` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x4105ad0` | `l1-shared` | `equal` | `dcb713a54e061a35` | `84` | `213` | `RE-002-node115-vendored-p16-json-readers` |
| `0x411e5d0` | `l1-shared` | `equal` | `33a53756e1a023fc` | `84` | `213` | `RE-001-node115-foundation-p07-json-second-band` |
| `0x4228310` | `l1-shared` | `equal` | `188c4015cf4a2152` | `76` | `0` | `RE-010-node115-nonce-admit-wrapper-identity` |
| `0x430a340` | `l1-shared` | `equal` | `1bb319a19c54aff4` | `76` | `0` | `RE-011-i3917-bridge-stake-quorum` |
| `0x4351a50` | `l1-shared` | `equal` | `c0bf7e669c189f10` | `80` | `0` | `RE-001-i3914-open-pair-votes-4351a50` |
| `0x4353610` | `l1-shared` | `equal` | `7a6cc2a685b965f2` | `80` | `0` | `RE-011-i3917-bridge-open-vote-counts` |
| `0x46e7ec0` | `l1-shared` | `equal` | `010682bf12b38dce` | `40` | `0` | `RE-001-node115-l1shared-high-tag3` |
| `0x4d54eb0` | `foundation` | `equal` | `72a72a64895ae84f` | `52` | `26` | `RE-001-i3919-l1map-from-iter-more` |
| `0x4d56400` | `foundation` | `equal` | `8400f57eed7f77ef` | `52` | `26` | `RE-001-i3919-l1map-from-iter-more` |
| `0x4d56560` | `foundation` | `equal` | `72a72a64895ae84f` | `52` | `26` | `RE-001-i3919-l1map-from-iter-more` |
| `0x5373ab0` | `l1-shared` | `equal` | `8c4b36079462623f` | `84` | `61` | `RE-010-node115-votes-quorum-5373ab0` |
| `0x537aa60` | `l1-shared` | `padding` | `2cd1cdb0ce46499f` | `84` | `65` | `RE-001-i3914-hash-signature-add-537b870` |
| `0x537b870` | `l1-shared` | `padding` | `2cd1cdb0ce46499f` | `84` | `65` | `RE-001-i3914-hash-signature-add-537b870` |
| `0x5483f50` | `l1-shared` | `equal` | `c9a9e6632be13962` | `84` | `45` | `RE-010-i3914-block-start-tip-5483f50` |
| `0x59160a0` | `orderbook` | `equal` | `4cd59d94bcb4915e` | `84` | `77` | `RE-006-i3915-book-user-state-encoders` |
| `0x5916810` | `orderbook` | `equal` | `6cae1aa0184139c5` | `52` | `81` | `RE-006-i3915-book-user-state-encoders` |
| `0x5916b60` | `orderbook` | `equal` | `5bb59e407bd4ddd5` | `84` | `89` | `RE-006-i3915-book-user-state-encoders` |
| `0x5917360` | `orderbook` | `equal` | `6cae1aa0184139c5` | `52` | `81` | `RE-006-i3915-book-user-state-encoders` |
| `0x59176b0` | `orderbook` | `equal` | `5bb59e407bd4ddd5` | `84` | `89` | `RE-006-i3915-book-user-state-encoders` |
| `0x5917cd0` | `orderbook` | `equal` | `4cd59d94bcb4915e` | `84` | `77` | `RE-006-i3915-book-user-state-encoders` |
| `0x5a10db0` | `orderbook` | `equal` | `42a6680b79fa520f` | `84` | `20` | `RE-006-i3915-twap-cancel-all` |
| `0x5a110a0` | `orderbook` | `equal` | `42a6680b79fa520f` | `84` | `20` | `RE-006-i3915-twap-cancel-all` |
| `0x5a11390` | `orderbook` | `equal` | `42a6680b79fa520f` | `84` | `20` | `RE-006-i3915-twap-cancel-all` |
| `0x5a11680` | `orderbook` | `equal` | `42a6680b79fa520f` | `84` | `20` | `RE-006-i3915-twap-cancel-all` |
| `0x5a15290` | `orderbook` | `equal` | `6f207f12a38fa371` | `84` | `17` | `RE-006-i3915-twap-due-drain` |
| `0x5a15720` | `orderbook` | `equal` | `6f207f12a38fa371` | `84` | `17` | `RE-006-i3915-twap-due-drain` |
| `0x5a15bb0` | `orderbook` | `equal` | `6f207f12a38fa371` | `84` | `17` | `RE-006-i3915-twap-due-drain` |
| `0x5a16040` | `orderbook` | `equal` | `6f207f12a38fa371` | `84` | `17` | `RE-006-i3915-twap-due-drain` |
| `0x5a164d0` | `orderbook` | `padding` | `75393a1f28eaa7ed` | `84` | `34` | `RE-006-i3915-twap-sweep` |
| `0x5a16b10` | `orderbook` | `padding` | `75393a1f28eaa7ed` | `84` | `34` | `RE-006-i3915-twap-sweep` |
| `0x5a17150` | `orderbook` | `padding` | `75393a1f28eaa7ed` | `84` | `34` | `RE-006-i3915-twap-sweep` |
| `0x5a17790` | `orderbook` | `padding` | `75393a1f28eaa7ed` | `84` | `34` | `RE-006-i3915-twap-sweep` |
| `0x5a1bcb0` | `orderbook` | `equal` | `3beab9df43f2bb90` | `84` | `22` | `RE-006-i3915-twap-user-cancel` |
| `0x5a1c210` | `orderbook` | `equal` | `3beab9df43f2bb90` | `84` | `22` | `RE-006-i3915-twap-user-cancel` |
| `0x5a1c770` | `orderbook` | `equal` | `3beab9df43f2bb90` | `84` | `22` | `RE-006-i3915-twap-user-cancel` |
| `0x5a1ccd0` | `orderbook` | `equal` | `3beab9df43f2bb90` | `84` | `22` | `RE-006-i3915-twap-user-cancel` |

### Method & Honest Limits
- Every unwind record was compiled 100% offline with `rustc 1.95.0 (59807616e 2026-04-14)` from its recorded committed source packet and matched against `artifacts/node/115/hl-node` via `tools/unwind_compare_115.py` requiring `same_code=True`, `relaxed=True`, and `cause in ("equal", "padding")`, then validated by `tools/unwind_registry.py` (`validate_unwind_record`).
- Where a compiled monomorphization matches multiple byte-identical `.text` / `.eh_frame` clones in `#115` (e.g. `RE-006-i3915-book-user-state-encoders` across `orderbook` book-user clones, `RE-006-i3915-twap-*` across TWAP variants, `RE-001-node115-foundation-p07-json-second-band` across `l1-shared`/`foundation` JSON readers), each matched VA is independently verified against its own `#115` FDE/LSDA extent.
- The `8` `padding` verdicts (`0x3689150`, `0x3f0e460`, `0x537aa60`, `0x537b870`, `0x5a164d0`, `0x5a16b10`, `0x5a17150`, `0x5a17790`) have byte-identical CIE, personality, LSDA, types, and trimmed CFA programs, differing only in trailing `DW_CFA_nop` alignment padding.
- Remaining unregistered FP unwinds across `l1-shared` (`57`), `orderbook` (`239`), `foundation` (`210`), `risk` (`88`), `exchange` (`156`), and `node-runtime` (`114`) are left for follow-up Wave 5c+ sweeps.

## Verification

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w5b-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5b-closure/verify.py --check
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5b-closure/verify.py --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w5b_closure_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
make doctor
make verify
```
