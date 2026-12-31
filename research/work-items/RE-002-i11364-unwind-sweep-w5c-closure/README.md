# RE-002 #11364 — Wave 5c Multi-Component First-Party Unwind Closure (`l1-shared`, `risk`, `orderbook`, `exchange`, `node-runtime`, `foundation`)

Target: `artifacts/node/115/hl-node` (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only — never executed).
Base commit: `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline.
Scope: `Part of #11364`. `No gate change.`

## Summary

This sweep independently compiles and verifies **90 previously unregistered first-party `.eh_frame` / LSDA unwind records** across all six target components (`orderbook`, `foundation`, `exchange`, `risk`, `l1-shared`, `node-runtime`) from **57 committed source packets**, achieving **`63` `equal` + `27` `padding` verdicts** (`0` differing; **`7036` FDE bytes** and **`3542` LSDA bytes** across **`63` LSDA tables**).

All records are auto-imported by `tools/unwind_registry.py` via `research/work-items/RE-002-i11364-unwind-sweep-w5c-closure/results.tsv`. Zero edits are made to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Per-Component & Global Unwind Delta (on `bdf0209e0`)

| Component | Registered FP FDEs | Before W5c (`bdf0209e0`) | Added by W5c | After W5c (`bdf0209e0` + W5c) | Covered by Open/Staged PRs (`#65099`/`#66583`/`#67430`/`#67438`/`#67726`/`#62988`/`W5`/`W5b`) | Remaining Unclosed FP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `l1-shared` (`#3914`) | `857` | `771` | `+2` (`2` equal, `0` padding) | `773/857` | `29` | `55` |
| `risk` (`#3916`) | `918` | `830` | `+12` (`4` equal, `8` padding) | `842/918` | `0` | `76` |
| `orderbook` (`#3915`) | `1697` | `1412` | `+29` (`23` equal, `6` padding) | `1441/1697` | `46` | `210` |
| `exchange` (`#3919`) | `1181` | `1025` | `+20` (`14` equal, `6` padding) | `1045/1181` | `0` | `136` |
| `node-runtime` (`#3927`) | `872` | `755` | `+2` (`2` equal, `0` padding) | `757/872` | `3` | `112` |
| `foundation` (`#3906`) | `6515` | `6292` | `+25` (`18` equal, `7` padding) | `6317/6515` | `13` | `185` |
| **6-Component FP Subtotal** | **`12040`** | **`11085`** | **`+90` (`63` equal, `27` padding)** | **`11175/12040`** | **`91`** | **`774`** |

- **Global unwind ledger count (`tools/unwind_registry.py`)**: `131419` -> **`131509`** (`+90` records; registered byte-windows covered `131418/134571` -> **`131508/134571`**).
- **Disjointness**: `0` overlap with all `131419` committed ledger VAs on `bdf0209e0`, `0` overlap with all `73` VAs in open unwind PRs (`#65099` [9], `#66583` [21], `#67430` [21], `#67438` [14], `#67726` [8]), `0` overlap with `#62988` (`4` VAs), `0` overlap with `#61679`, `0` overlap with staged Wave 5 (`06b87fab0`, `24` VAs), and `0` overlap with staged Wave 5b (`c4e0a03a6`, `74` VAs) — `175` total open/staged PR VAs strictly excluded.

## Verified Unwind Records (`90` total: `63` `equal`, `27` `padding`)

| Start VA | Component | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | ---: | ---: | --- |
| `0x1506c80` | `foundation` | `equal` | `2e64e972e5178efa` | `68` | `26` | `RE-001-node115-l1map-unique-rows-local` |
| `0x1551df0` | `foundation` | `equal` | `a2ed77129d593cc1` | `84` | `57` | `RE-001-node115-lock-name` |
| `0x15dbd20` | `foundation` | `padding` | `3e693266d06e27df` | `84` | `29` | `RE-001-node115-foundation-counted-task-drop` |
| `0x22e7620` | `risk` | `padding` | `c3626972e486164b` | `124` | `25` | `RE-007-risk-routes-115` |
| `0x22e7ad0` | `risk` | `padding` | `c6a9fae1b1b4f4cf` | `124` | `25` | `RE-007-risk-routes-115` |
| `0x22efa60` | `orderbook` | `equal` | `1d406e60a4bf71a2` | `80` | `0` | `RE-006-i3915-spot-side-record` |
| `0x22efec0` | `orderbook` | `equal` | `4c97d108c2c7622f` | `80` | `0` | `RE-006-node115-i3915-step2-a` |
| `0x22f22a0` | `orderbook` | `equal` | `18c46dda3b69b702` | `64` | `20` | `RE-006-node115-event-id-remap-closure` |
| `0x233c1b0` | `orderbook` | `equal` | `281bd33e77135f7b` | `76` | `0` | `RE-006-node115-user-order-lookup` |
| `0x233c970` | `orderbook` | `equal` | `84c971c2174902eb` | `76` | `33` | `RE-006-node115-event-chain-extend` |
| `0x2346ea0` | `exchange` | `padding` | `c64daa7840f188f7` | `84` | `40` | `RE-010-node115-exchange-reduce-queue-filter-2346ea0` |
| `0x239e4b0` | `exchange` | `equal` | `7d4c9b8b76c60c9c` | `48` | `0` | `RE-010-node115-exchange-user-action-count` |
| `0x23def70` | `orderbook` | `equal` | `33e33f4279119152` | `104` | `14` | `RE-006-i3915-linked-cancel-loops` |
| `0x23df070` | `orderbook` | `equal` | `a7fbde2e51fe8bf4` | `80` | `15` | `RE-006-i3915-linked-cancel-loops` |
| `0x23fdb60` | `orderbook` | `equal` | `5ccfeb338f384302` | `84` | `81` | `RE-001-i3906-foundation-dec24-wave32` |
| `0x241e4b0` | `orderbook` | `equal` | `6630744d1b4bbcd3` | `60` | `37` | `RE-006-i3915-crossed-book-format` |
| `0x241f050` | `orderbook` | `equal` | `6630744d1b4bbcd3` | `60` | `37` | `RE-006-i3915-crossed-book-format` |
| `0x2427350` | `orderbook` | `padding` | `72c6573bac27e830` | `68` | `0` | `RE-006-node115-user-order-lookup` |
| `0x242cd80` | `orderbook` | `equal` | `23d62e677d4d61ff` | `52` | `0` | `RE-006-i3915-decision-drop-242cd80` |
| `0x25d5e70` | `risk` | `equal` | `cb9afc88f365c248` | `80` | `0` | `RE-007-node115-reference-oracle-writer-pair` |
| `0x25d63c0` | `risk` | `equal` | `f83df3a7fd106fc2` | `80` | `0` | `RE-007-node115-reference-oracle-writer-pair` |
| `0x275abc0` | `foundation` | `equal` | `e165545d1417b990` | `76` | `0` | `RE-010-i3919-outcome-deployer-serialize` |
| `0x2ae6d70` | `node-runtime` | `equal` | `cea14c20f04088ab` | `84` | `325` | `RE-012-i3927-node-runtime-dec25-wave4` |
| `0x2b47620` | `foundation` | `padding` | `69fcfba045ab9891` | `48` | `29` | `RE-001-node115-foundation-seqmap-debug-direct` |
| `0x2b4f3c0` | `foundation` | `equal` | `5f9ae8c63908f3ac` | `84` | `81` | `RE-001-node115-foundation-dupkey-hint-order` |
| `0x2b528f0` | `foundation` | `equal` | `86da4b491124641f` | `84` | `89` | `RE-001-node115-foundation-dupkey-hint-order` |
| `0x2badf50` | `orderbook` | `equal` | `8397305c29528c87` | `60` | `0` | `RE-002-node115-part-vendored-crates-14-question` |
| `0x2c2e230` | `orderbook` | `equal` | `167f369fc489e660` | `84` | `57` | `RE-006-node115-agy-orderbook-add-twap` |
| `0x2c3cb80` | `exchange` | `equal` | `eab6920f01fa8d5f` | `84` | `61` | `RE-006-i3915-perp-place-closures-match` |
| `0x2c3cf30` | `exchange` | `equal` | `6bb4445146caf504` | `84` | `61` | `RE-006-i3915-perp-place-closures-match` |
| `0x2c56a80` | `exchange` | `equal` | `cd8ee88eb2faec41` | `76` | `45` | `RE-004-spot-freeze-and-links` |
| `0x2c60f60` | `exchange` | `equal` | `33222e65f921ec94` | `84` | `38` | `RE-010-i3919-exchange-deploy-outcome` |
| `0x2c6c800` | `exchange` | `equal` | `122fb7788d06fb8a` | `60` | `0` | `RE-010-node115-exchange-state-json-copy` |
| `0x2c6f290` | `orderbook` | `equal` | `01634964462cfa25` | `20` | `0` | `RE-004-i3908-b-activation` |
| `0x2cb2570` | `node-runtime` | `equal` | `cea14c20f04088ab` | `84` | `325` | `RE-012-i3927-node-runtime-dec25-wave4` |
| `0x2d1ce30` | `foundation` | `equal` | `a25bb6a7db10de47` | `76` | `101` | `RE-001-node115-l1map-json-readers` |
| `0x2d22e00` | `foundation` | `equal` | `74e6e924e2b7ef40` | `76` | `85` | `RE-001-node115-l1map-json-readers` |
| `0x2d357d0` | `orderbook` | `padding` | `38e312d04a409a1b` | `76` | `0` | `RE-001-i3906-foundation-dec24-wave1` |
| `0x2db01c0` | `foundation` | `padding` | `0e8c750669b004fb` | `64` | `25` | `RE-001-node115-l1map-from-vec` |
| `0x2db4d10` | `foundation` | `padding` | `81f8a8b41ae1308e` | `84` | `33` | `RE-001-foundation-entry-2dba5e0` |
| `0x2dceaf0` | `exchange` | `padding` | `1926b926d65a52cd` | `84` | `32` | `RE-001-node115-exchange-l1map-retain-reset` |
| `0x38ba5d0` | `risk` | `padding` | `bca3d2936c6ec900` | `84` | `69` | `RE-007-risk-oracle-clamp-exact-115` |
| `0x38bc000` | `l1-shared` | `equal` | `9771ddfdabc25c29` | `84` | `49` | `RE-001-node115-hyperliquidity-seed-38bc000` |
| `0x38de120` | `orderbook` | `padding` | `4d65e66f31d27c1a` | `84` | `21` | `RE-001-node115-rust-core-p06-u64-record-clone` |
| `0x3bcbb10` | `foundation` | `padding` | `358482b53509b986` | `52` | `53` | `RE-001-vote-map-3bcbb10` |
| `0x3c02d40` | `risk` | `padding` | `5d3d913b4d846ec2` | `84` | `21` | `RE-007-i3916-outcome-leg-plan` |
| `0x3c0ad30` | `exchange` | `equal` | `c224e1b9257993bc` | `76` | `0` | `RE-010-i3919-outcome-deployer-serialize` |
| `0x3c0af60` | `foundation` | `equal` | `e165545d1417b990` | `76` | `0` | `RE-010-i3919-outcome-deployer-serialize` |
| `0x3db4e40` | `risk` | `padding` | `49bf2ad82a387f2c` | `80` | `33` | `RE-007-node115-oracle-kind-rows` |
| `0x447e810` | `risk` | `padding` | `d35330d75f027d91` | `80` | `0` | `RE-007-node115-add-margin` |
| `0x4487db0` | `risk` | `padding` | `303585510f65ab2d` | `80` | `0` | `RE-007-node115-rest-order` |
| `0x448e3b0` | `exchange` | `equal` | `1d8c473c62090378` | `84` | `33` | `RE-007-node115-outcome-check-new-ids-448e3b0` |
| `0x4491460` | `exchange` | `padding` | `e5d83da5b4ed1158` | `84` | `52` | `RE-007-i3916-outcome-name-templates` |
| `0x4497070` | `orderbook` | `padding` | `f7aee36aa0a6d3c4` | `44` | `0` | `RE-006-node115-order-kind-name` |
| `0x44d9060` | `risk` | `equal` | `1199220ec6fd4d8d` | `80` | `0` | `RE-007-node115-agy-risk-funding-premium` |
| `0x469bca0` | `risk` | `equal` | `655b9bbfe954d228` | `76` | `20` | `RE-007-i3916-outcome-name-map-snapshot-469bca0` |
| `0x470a6a0` | `foundation` | `equal` | `5f9ae8c63908f3ac` | `84` | `81` | `RE-001-node115-foundation-dupkey-hint-order` |
| `0x4d9d3b0` | `foundation` | `equal` | `e3848ba5e78a76d6` | `76` | `101` | `RE-001-node115-l1map-json-readers` |
| `0x4dbfbb0` | `foundation` | `equal` | `40bc4ca9903f24b0` | `64` | `25` | `RE-001-node115-l1map-from-vec` |
| `0x4dc9ba0` | `foundation` | `padding` | `81f8a8b41ae1308e` | `84` | `33` | `RE-001-foundation-entry-2dba5e0` |
| `0x4de0910` | `exchange` | `padding` | `1926b926d65a52cd` | `84` | `32` | `RE-001-node115-exchange-l1map-retain-reset` |
| `0x4de2e00` | `exchange` | `padding` | `1926b926d65a52cd` | `84` | `32` | `RE-001-node115-exchange-l1map-retain-reset` |
| `0x4ecf2c0` | `foundation` | `padding` | `69fcfba045ab9891` | `48` | `29` | `RE-001-node115-foundation-seqmap-debug-direct` |
| `0x4fb98f0` | `foundation` | `equal` | `c247e83a0744e960` | `84` | `145` | `RE-001-node115-alt-dec24-quorum-scopes` |
| `0x4fba2f0` | `foundation` | `equal` | `4127ee2469c3bab5` | `84` | `145` | `RE-001-node115-alt-dec24-quorum-scopes` |
| `0x4fbbf50` | `foundation` | `equal` | `85f86be25b154e83` | `84` | `89` | `RE-001-node115-alt-dec24-profiled-locks` |
| `0x4fbd920` | `foundation` | `equal` | `b83a5d948d119f3d` | `84` | `53` | `RE-001-node115-alt-dec24-profiled-locks` |
| `0x50bdcd0` | `orderbook` | `equal` | `701116a8a07097b1` | `80` | `0` | `RE-006-node115-i3915-step2-a` |
| `0x50be0f0` | `orderbook` | `equal` | `701116a8a07097b1` | `80` | `0` | `RE-006-node115-i3915-step2-a` |
| `0x50be510` | `orderbook` | `equal` | `032d281b590f106e` | `80` | `0` | `RE-006-i3915-spot-side-record` |
| `0x50e1ef0` | `foundation` | `equal` | `63b1034eba70e309` | `84` | `40` | `RE-001-node115-report-line-push` |
| `0x50e4180` | `foundation` | `equal` | `d517a8463423eb60` | `84` | `40` | `RE-001-node115-agy-foundation-line-push-50e4180` |
| `0x51fc8f0` | `exchange` | `equal` | `94a12a0f2a2702b5` | `84` | `21` | `RE-004-i3908-p02b-event-writers` |
| `0x556caa0` | `orderbook` | `equal` | `7a8a5e821307699c` | `84` | `57` | `RE-006-node115-agy-orderbook-add-twap` |
| `0x556d0b0` | `orderbook` | `padding` | `4a58b8c2bbf26227` | `84` | `57` | `RE-006-node115-agy-orderbook-add-twap` |
| `0x559c760` | `orderbook` | `equal` | `eab6920f01fa8d5f` | `84` | `61` | `RE-006-i3915-perp-place-closures-match` |
| `0x55cb0a0` | `exchange` | `equal` | `cd8ee88eb2faec41` | `76` | `45` | `RE-004-spot-freeze-and-links` |
| `0x55cb3d0` | `exchange` | `equal` | `cd8ee88eb2faec41` | `76` | `45` | `RE-004-spot-freeze-and-links` |
| `0x55d4420` | `exchange` | `padding` | `f9a02076a33bf1ed` | `108` | `16` | `RE-010-node115-exchange-settle-outcome` |
| `0x55daa20` | `exchange` | `equal` | `08b106b076756dca` | `84` | `28` | `RE-010-i3919-outcome-deployer-register` |
| `0x55dde10` | `exchange` | `equal` | `33222e65f921ec94` | `84` | `38` | `RE-010-i3919-exchange-deploy-outcome` |
| `0x55de450` | `exchange` | `equal` | `33222e65f921ec94` | `84` | `38` | `RE-010-i3919-exchange-deploy-outcome` |
| `0x5919540` | `orderbook` | `equal` | `f9f0122e6f77bb67` | `76` | `0` | `RE-006-i3915-insert-counters` |
| `0x5919660` | `orderbook` | `equal` | `f9f0122e6f77bb67` | `76` | `0` | `RE-006-i3915-insert-counters` |
| `0x5944c30` | `orderbook` | `padding` | `4d65e66f31d27c1a` | `84` | `21` | `RE-001-node115-rust-core-p06-u64-record-clone` |
| `0x5a10250` | `orderbook` | `equal` | `03d6854dbb43b920` | `80` | `0` | `RE-006-i3915-twap-take` |
| `0x5a10560` | `orderbook` | `equal` | `03d6854dbb43b920` | `80` | `0` | `RE-006-i3915-twap-take` |
| `0x5a329e0` | `foundation` | `equal` | `87dd32b3a2d67015` | `76` | `0` | `RE-001-node115-alt-dec24-address-collections` |
| `0x5b3fd50` | `l1-shared` | `equal` | `f2dda6026f3b79a8` | `84` | `61` | `RE-001-node115-alloc-node-tree-clone` |
| `0x5b87d90` | `risk` | `padding` | `dc0316c0630601fd` | `84` | `32` | `RE-007-node115-s1226-risk-row-collects` |

### Method & Honest Limits
- Every unwind record was compiled 100% offline with `rustc 1.95.0 (59807616e 2026-04-14)` from its recorded committed source packet and matched against `artifacts/node/115/hl-node` via `tools/unwind_compare_115.py` requiring `same_code=True`, `relaxed=True`, and `cause in ("equal", "padding")`, then validated by `tools/unwind_registry.py` (`validate_unwind_record`).
- The `27` `padding` verdicts have byte-identical CIE, personality, LSDA, types, and trimmed CFA programs, differing only in trailing `DW_CFA_nop` alignment padding.
- Remaining unregistered FP unwinds across these six components (`774` total after `bdf0209e0` + open PRs + `W5` + `W5b` + `W5c`) are left for follow-up sweeps.

## Verification

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w5c-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5c-closure/verify.py --check
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5c-closure/verify.py --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w5c_closure_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
make doctor
make verify
```
