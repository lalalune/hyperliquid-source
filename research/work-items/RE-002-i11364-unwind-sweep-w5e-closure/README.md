# RE-002 #11364 — Wave 5e Multi-Component First-Party Unwind Closure (9 Components)

Target: `artifacts/node/115/hl-node` (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only — never executed).
Base commit: `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline.
Scope: `Part of #11364`. `No gate change.`

## Summary

This sweep independently compiles and verifies **85 previously unregistered first-party `.eh_frame` / LSDA unwind records** across 9 components (`foundation`, `orderbook`, `exchange`, `node-runtime`, `risk`, `action-wire`, `l1-shared`, `action-dispatch`, `consensus`) from **67 committed source packets**, achieving **`68` `equal` + `17` `padding` verdicts** (`0` differing; **`6760` FDE bytes** and **`5360` LSDA bytes** across **`59` LSDA tables**). Strict first-party partition: zero dependency (`vendored-crates`/`rust-alloc`/`rust-core`/`rust-std`) records are included.

All records are auto-imported by `tools/unwind_registry.py` via `research/work-items/RE-002-i11364-unwind-sweep-w5e-closure/results.tsv`. Zero edits are made to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Per-Component & Global Unwind Delta (on `bdf0209e0`)

| Component | Registered FP FDEs | Before W5e (`bdf0209e0`) | Added by W5e | After W5e (`bdf0209e0` + W5e) | Covered by Open/Staged PRs (`#65099`/`#66583`/`#67430`/`#67438`[`w4f`+`W5..W5d`]/`#67726`/`#62988`) | Remaining Unclosed FP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` (`#3906`) | `6515` | `6292` | `+20` (`16` equal, `4` padding) | `6312/6515` | `62` | `141` |
| `orderbook` (`#3915`) | `1697` | `1412` | `+18` (`15` equal, `3` padding) | `1430/1697` | `112` | `155` |
| `exchange` (`#3919`) | `1181` | `1025` | `+13` (`9` equal, `4` padding) | `1038/1181` | `43` | `100` |
| `node-runtime` (`#3927`) | `872` | `755` | `+13` (`11` equal, `2` padding) | `768/872` | `22` | `82` |
| `risk` (`#3916`) | `918` | `830` | `+7` (`5` equal, `2` padding) | `837/918` | `13` | `68` |
| `action-wire` (`#3912`) | `6246` | `6148` | `+6` (`5` equal, `1` padding) | `6154/6246` | `8` | `84` |
| `l1-shared` (`#3914`) | `857` | `771` | `+5` (`5` equal, `0` padding) | `776/857` | `37` | `44` |
| `action-dispatch` (`#3924`) | `760` | `728` | `+2` (`1` equal, `1` padding) | `730/760` | `2` | `28` |
| `consensus` (`#3910`) | `760` | `748` | `+1` (`1` equal, `0` padding) | `749/760` | `8` | `3` |
| **9-Component FP Subtotal** | **`19806`** | **`18709`** | **`+85` (`68` equal, `17` padding)** | **`18794/19806`** | **`307`** | **`705`** |

- **Global unwind ledger count (`tools/unwind_registry.py`)**: `131419` -> **`131504`** (`+85` records; registered byte-windows covered `131418/134571` -> **`131503/134571`**).
- **Disjointness**: `0` overlap with all `131419` committed ledger VAs on `bdf0209e0`, `0` overlap with all `383` FP/open unwind PR VAs (`#65099` [9], `#66583` [21], `#67430` [21], `#67438` [14 `w4f` + 24 `W5` + 74 `W5b` + 90 `W5c` + 118 `W5d` = 320], `#67726` [8], `#62988` [4]), `0` overlap with `#61679`, and `0` overlap with `W6-dep` (`50de74c4e`, `181` dependency VAs; `0` dependency records in `W5e`).

## Verified Unwind Records (`85` total: `68` `equal`, `17` `padding`)

| Start VA | Component | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | ---: | ---: | --- |
| `0x14cf1d0` | `l1-shared` | `equal` | `dd6048497ecec2bf` | `84` | `15` | `RE-001-round-14cf1d0` |
| `0x154a8a0` | `foundation` | `equal` | `d0179940d31f69a3` | `76` | `20` | `RE-015-node115-base-s3-mv-result-retry` |
| `0x1573090` | `foundation` | `equal` | `d237970afbc63157` | `84` | `261` | `RE-008-node115-signed-upload-json-reader` |
| `0x183efe0` | `foundation` | `equal` | `f4d69e8087cad3fc` | `84` | `61` | `RE-002-node115-spot-user-state-readers` |
| `0x1e8c2c0` | `exchange` | `equal` | `206319ae63007a91` | `84` | `405` | `RE-010-node115-settled-history-json-first` |
| `0x1f0e470` | `exchange` | `equal` | `066879a76285bdd2` | `84` | `597` | `RE-010-node115-outcome-tracker-json-first` |
| `0x22f8c70` | `foundation` | `equal` | `7172d3a3b26ec26f` | `76` | `0` | `RE-002-i3929-p12-vote-action-pretty-json-units` |
| `0x2321a30` | `risk` | `equal` | `cbe21664daeca9bc` | `84` | `27` | `RE-007-node115-s1226-risk-row-collects` |
| `0x2327610` | `foundation` | `equal` | `2872e5411cc05fb6` | `84` | `37` | `RE-001-node115-row-vector-drop` |
| `0x232baa0` | `node-runtime` | `padding` | `3c9393ba34d552bb` | `76` | `21` | `RE-005-node115-serialization-encode-to-vec` |
| `0x235f5f0` | `exchange` | `padding` | `0edfe9a32281c82a` | `84` | `27` | `RE-010-node115-exchange-user-row-collect-235f5f0` |
| `0x2360700` | `orderbook` | `padding` | `af6e07a7584fc041` | `80` | `20` | `RE-006-node115-spot-book-refs` |
| `0x23de360` | `orderbook` | `equal` | `0eaa71ae3a2ce950` | `84` | `85` | `RE-012-info-order-slab-115` |
| `0x23de9f0` | `orderbook` | `equal` | `183a8433918c5f1a` | `84` | `73` | `RE-012-info-order-slab-115` |
| `0x23e6570` | `orderbook` | `equal` | `0c1546874c2d429b` | `84` | `20` | `RE-006-i3915-book-user-sweep` |
| `0x23fcb20` | `orderbook` | `equal` | `97d6d2ff1c8f6f3e` | `80` | `0` | `RE-006-i3915-largeengine` |
| `0x2424d90` | `foundation` | `padding` | `1f0dd84a4a597494` | `52` | `0` | `RE-008-node115-mempool-vacant` |
| `0x25034f0` | `node-runtime` | `equal` | `427116994097a0d1` | `84` | `97` | `RE-012-i3927-outcome-lock-placement` |
| `0x26a1e90` | `foundation` | `equal` | `63aa5a3c796045a8` | `60` | `20` | `RE-009-i3923-apply-block-pair-115` |
| `0x28aa370` | `l1-shared` | `equal` | `d3c62794f037e6cd` | `84` | `117` | `RE-001-i3914-vote-quorums` |
| `0x28ab0a0` | `l1-shared` | `equal` | `d3c62794f037e6cd` | `84` | `117` | `RE-001-i3914-vote-quorums` |
| `0x29467e0` | `action-dispatch` | `equal` | `978a9626b20b06f0` | `84` | `181` | `RE-010-i3924-ad23-hipdeploy` |
| `0x296cfa0` | `exchange` | `equal` | `799dd9277ac45adc` | `84` | `20` | `RE-007-node115-s1226-risk-row-collects` |
| `0x296d3c0` | `exchange` | `equal` | `431c49cfe84315d7` | `84` | `20` | `RE-007-node115-s1226-risk-row-collects` |
| `0x2a45950` | `node-runtime` | `equal` | `b340598a9fbdea73` | `84` | `141` | `RE-012-i3927-node-runtime-iter-wave1` |
| `0x2a9ae10` | `node-runtime` | `equal` | `26b8437adf8f3edf` | `56` | `113` | `RE-012-i3927-cli-drop-glue` |
| `0x2bc0050` | `orderbook` | `padding` | `eefdb62d3740c9cd` | `84` | `33` | `RE-006-i3915-inlinedmaker-priority` |
| `0x2bed270` | `action-dispatch` | `padding` | `c65c4bad47dc65ad` | `84` | `45` | `RE-010-i3924-ad23-reassess` |
| `0x2c2e060` | `orderbook` | `equal` | `24a1c68224cb36d0` | `80` | `0` | `RE-006-i3915-perp-resting-lookup` |
| `0x2c58c70` | `exchange` | `padding` | `d720a81f05e5087c` | `84` | `45` | `RE-008-node115-staking-identity-batch-17` |
| `0x2c5bac0` | `exchange` | `equal` | `702412068be0cd32` | `112` | `16` | `RE-010-node115-exchange-outcome-settlement-2c5bac0` |
| `0x2c75620` | `exchange` | `equal` | `da5b02650131948d` | `84` | `60` | `RE-010-node115-approve-agent-direct` |
| `0x2c77640` | `exchange` | `equal` | `97e50c7b9ff0e968` | `76` | `0` | `RE-008-node115-staking-identity-batch-8` |
| `0x2c7f890` | `foundation` | `equal` | `985c658796248abf` | `40` | `0` | `RE-002-node115-json-date-key` |
| `0x2c85400` | `node-runtime` | `equal` | `5f08ed4a5866d71e` | `64` | `177` | `RE-012-i3927-nested-startup-drop` |
| `0x2ca4090` | `node-runtime` | `padding` | `deefceaabf8a0c5b` | `72` | `77` | `RE-012-i3927-async-cleanup` |
| `0x2dafe60` | `foundation` | `padding` | `2a32143aaf99f975` | `60` | `26` | `RE-001-node115-twap-collector-2dafe60` |
| `0x2dc9800` | `orderbook` | `equal` | `1b524e1104c48dbb` | `76` | `37` | `RE-006-level-remove-2dc9800` |
| `0x369a3d0` | `exchange` | `equal` | `24f11ea09569cbb4` | `60` | `29` | `RE-010-node115-exchange-registry-add-369a3d0` |
| `0x36a0200` | `exchange` | `padding` | `ac8ddab042bdb4d4` | `80` | `0` | `RE-010-node115-exchange-accrue` |
| `0x36c3180` | `action-wire` | `equal` | `20a5c8041c28af1f` | `72` | `0` | `RE-010-i3912-multisig-payload-match` |
| `0x36c5b00` | `action-wire` | `padding` | `b06a94df57c5f332` | `20` | `0` | `RE-010-node115-action-delay-seconds` |
| `0x3703e90` | `action-wire` | `equal` | `4e0a18c1d19bcb3a` | `24` | `0` | `RE-010-i3912-multisig-payload-match` |
| `0x37b9d30` | `action-wire` | `equal` | `ee6731d5aebe0206` | `192` | `0` | `RE-005-node115-outcome-eq-units` |
| `0x38d0970` | `orderbook` | `equal` | `7d6e83ffa3a815eb` | `76` | `0` | `RE-004-p15-untriggered-order-pretty` |
| `0x38d1250` | `orderbook` | `equal` | `7d6e83ffa3a815eb` | `76` | `0` | `RE-004-p15-untriggered-order-pretty` |
| `0x3c01a40` | `risk` | `padding` | `ca947be14cb56ab5` | `84` | `33` | `RE-007-node115-outcome-negate-plan` |
| `0x3cd80d0` | `risk` | `equal` | `8876d1e6f9e74cc9` | `76` | `0` | `RE-007-risk-tier-selector` |
| `0x3cd8900` | `foundation` | `equal` | `f58c612ed53a9cc1` | `84` | `33` | `RE-001-node115-l1map-byte-put` |
| `0x3ce9710` | `foundation` | `equal` | `0e5bf6b1104c78f2` | `84` | `26` | `RE-007-node115-dex-registry-sub-deployers-changed` |
| `0x3fc1c70` | `foundation` | `equal` | `d1659b6e56d7a0de` | `84` | `137` | `RE-002-node115-json-pair-set` |
| `0x4095ef0` | `orderbook` | `equal` | `1544b6c413944289` | `84` | `497` | `RE-006-i3915-twap-add-twins-5a10870` |
| `0x41177d0` | `orderbook` | `equal` | `1544b6c413944289` | `84` | `497` | `RE-006-i3915-twap-add-twins-5a10870` |
| `0x4208d00` | `risk` | `equal` | `32e79bf62e52b7d1` | `76` | `0` | `RE-007-node115-reference-oracle-config-change-rmp-4208d00` |
| `0x421e4e0` | `foundation` | `equal` | `cd19757bbef86885` | `56` | `0` | `RE-004-i3913-a-trial-rates-units` |
| `0x433d930` | `risk` | `equal` | `ed5b0c9e2f39cb0c` | `76` | `0` | `RE-007-risk-deviation-115` |
| `0x448b9d0` | `risk` | `equal` | `c45b8ae5ad572d6f` | `76` | `0` | `RE-007-risk-merge-115` |
| `0x4492f10` | `exchange` | `padding` | `77e8cfdd4565f642` | `84` | `27` | `RE-010-i3919-template-keyword-pair` |
| `0x44d9510` | `risk` | `padding` | `ad67ba4bbf1fa998` | `68` | `45` | `RE-007-node115-dex-registry-sub-deployers-changed` |
| `0x46aa760` | `foundation` | `padding` | `7366b23ba325f3b1` | `76` | `0` | `RE-004-node115-asset-name-index` |
| `0x480bee0` | `foundation` | `equal` | `f01d15fbdd2d6cb5` | `80` | `0` | `RE-002-node115-struct-readers-value-unit` |
| `0x4da7e20` | `foundation` | `equal` | `d46376d7e3c1ff66` | `84` | `21` | `RE-001-node115-thread-monitor-step-observer` |
| `0x4dca370` | `foundation` | `equal` | `c240f63a2b883c1a` | `72` | `27` | `RE-012-i3927-node-runtime-dec25-wave2` |
| `0x4e0a200` | `action-wire` | `equal` | `e47fd3fb5e9eeba5` | `152` | `0` | `RE-005-node115-outcome-eq-units` |
| `0x4e44ef0` | `foundation` | `equal` | `794789d427182eb3` | `60` | `33` | `RE-009-i3923-apply-block-pair-115` |
| `0x4ef64c0` | `action-wire` | `equal` | `e47fd3fb5e9eeba5` | `152` | `0` | `RE-005-node115-outcome-eq-units` |
| `0x4fc1660` | `foundation` | `equal` | `8f36345415c4480d` | `84` | `97` | `RE-002-i11390-sysroot-dec25-w2` |
| `0x50d96c0` | `node-runtime` | `equal` | `5bd3300e27639191` | `84` | `81` | `RE-012-i3927-node-runtime-dec24-wave34` |
| `0x51f8a10` | `orderbook` | `equal` | `f593ac2cf5792eb1` | `60` | `37` | `RE-006-node115-orderbook-holder-clone-51f8a10` |
| `0x5373e40` | `l1-shared` | `equal` | `d3c62794f037e6cd` | `84` | `117` | `RE-001-i3914-vote-quorums` |
| `0x5374b70` | `l1-shared` | `equal` | `d3c62794f037e6cd` | `84` | `117` | `RE-001-i3914-vote-quorums` |
| `0x547a100` | `orderbook` | `equal` | `d820424b332cab48` | `60` | `0` | `RE-004-node115-pretty-rate-records` |
| `0x560fa10` | `exchange` | `equal` | `97e50c7b9ff0e968` | `76` | `0` | `RE-008-node115-staking-identity-batch-8` |
| `0x58ed0f0` | `orderbook` | `equal` | `0101573a75a6bd9a` | `84` | `73` | `RE-012-info-order-slab-115` |
| `0x58f8450` | `orderbook` | `equal` | `0c1546874c2d429b` | `84` | `20` | `RE-006-i3915-book-user-sweep` |
| `0x58f8620` | `orderbook` | `equal` | `0c1546874c2d429b` | `84` | `20` | `RE-006-i3915-book-user-sweep` |
| `0x5942c00` | `foundation` | `padding` | `28b67a188e665cbd` | `72` | `33` | `RE-012-i3927-artifact-start` |
| `0x595a6b0` | `node-runtime` | `equal` | `660656a51416b3fe` | `84` | `40` | `RE-012-i3927-node-runtime-dec24-wave24` |
| `0x595ac30` | `node-runtime` | `equal` | `1d0b53f2db2c9a03` | `84` | `51` | `RE-012-i3927-node-runtime-dec24-wave25` |
| `0x5a321c0` | `node-runtime` | `equal` | `5640e84c775f07a8` | `44` | `0` | `RE-012-node115-node-runtime-signer-filter-map` |
| `0x5a72580` | `consensus` | `equal` | `c832deb9319bab1a` | `80` | `0` | `RE-008-i3926-ema-observe` |
| `0x5a89540` | `node-runtime` | `equal` | `121eb5419ed07805` | `84` | `61` | `RE-012-i3927-nv-stream-admission` |
| `0x5a897e0` | `node-runtime` | `equal` | `5b82f1954fc35ef9` | `84` | `121` | `RE-012-i3927-node-runtime-dec24-wave41` |
| `0x5b298d0` | `node-runtime` | `equal` | `f901583f016607f8` | `84` | `49` | `RE-012-i3927-node-runtime-dec25-wave2` |
| `0x5b84420` | `orderbook` | `padding` | `71a37a170855ce16` | `84` | `27` | `RE-006-i3915-slab-id-collection` |

### Method & Honest Limits
- Every unwind record was compiled 100% offline with `rustc 1.95.0 (59807616e 2026-04-14)` from its recorded committed source packet and matched against `artifacts/node/115/hl-node` via `tools/unwind_compare_115.py` requiring `same_code=True`, `relaxed=True`, and `cause in ("equal", "padding")`, then validated by `tools/unwind_registry.py` (`validate_unwind_record`).
- The `17` `padding` verdicts have byte-identical CIE, personality, LSDA, types, and trimmed CFA programs, differing only in trailing `DW_CFA_nop` alignment padding.
- Remaining unregistered FP unwinds across these components (`705` total after `bdf0209e0` + open/consolidated PRs + `W5e`) are left for follow-up sweeps.

## Verification

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w5e-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5e-closure/verify.py --check
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5e-closure/verify.py --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w5e_closure_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
make doctor
make verify
```
