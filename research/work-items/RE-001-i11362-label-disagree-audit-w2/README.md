# RE-001-i11362-label-disagree-audit-w2: Binary audit of all 286 `label and component disagree` windows

- Component ID: all components with `label and component disagree` entries (Part of issue #11362, Slice 2)
- Target: Linux x86-64 hl-node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Baseline registry commit: `345ae89ae5a2094778a60e9e8865b0023cb741dd`
- Claim status: direct static observation of `.rodata` string loads and 1-hop / 2-hop callee `.data.rel.ro` relocated variant-name tables across all `286` windows (`164,071` B) flagged `label and component disagree` by `RE-001-node115-function-owners/owners.py`. Zero target execution; no gate flip.
- Scope included: all `286` `label and component disagree` windows at `345ae89ae5`, extending the callee-and-literal method of `RE-001-node115-chain-decoder-owners` to all remaining `Chain`, `SignatureTrackerName`, `MarginMode`, `Hip3CrossMarginTradingMode`, `Hip3SubDeployerActionVariant`, `Time`, and `GossipPriorityGasAuctionChange` decoders as well as `.rodata` field-literal `Serialize` bodies.
- Scope excluded: moving windows in `research/byte-windows/*.json` (deferred to the coordinated Slice 1 + Slice 2 registry-move & `moved-windows.tsv` pass so `moved.restore()` replays stay consistent).

## Reproduce

Requires Python 3, `capstone 5.0.7`, `artifacts/node/115/hl-node`, and full Git history.

```sh
python3 research/work-items/RE-001-i11362-label-disagree-audit-w2/audit_labels.py --check
python3 research/work-items/RE-001-i11362-label-disagree-audit-w2/audit_labels.py --self-test
python3 -m unittest tests/test_i11362_label_disagree_audit_w2_115.py
```

## Key findings

`label_review.py` previously checked only `COUNTED` serde derive strings and direct 2-element `.data.rel.ro` tables, leaving 268/274 windows with `nothing in the code names a type`. Adding 1-hop/2-hop callee `.data.rel.ro` variant tables and direct `.rodata` field-key scans resolves all `286` windows (`164,071` B) into concrete binary-backed categories:

| Verdict | Windows | Audit rule breakdown |
| --- | ---: | --- |
| `keep-fix-label` | 6 | Mislabeled shape-match decoders whose callee `.data.rel.ro` variant table proves an `action-wire` enum (`GovCategory` or `GovVoteOption`): keep `action-wire`, fix label |
| `move-fix-label` | 4 | Mislabeled shape-match decoders (`Chain`/`SignatureTrackerName`) whose callee `.data.rel.ro` variant table proves `BoleOperation`: move to `exchange`, fix label |
| `confirmed-type-owner` | 69 | `49` `.rodata` field-literal matches (`Template`, `RateCurve`, `RawMarginTable`, `Hip3SchemaInput`, `Hip3SubDeployerActionVariant`, `CancelByCloid`, `UnvalidatedAnnotation`, `Trigger`, `CValidatorProfile`, `TokenSpec`, `RegisterAssetRequest`/`2`, `Hip3DeployerFee`) + `20` callee variant-table matches (`Time`, `Hip3SubDeployerActionVariant`, `Hip3CrossMarginTradingMode`, `SignatureTrackerName`) |
| `keep-component` | 8 | `6` `orderbook` `OpenOrderTracker::UserData` serializers (ambiguous struct name vs `risk::UserData`) + `2` `label_subject()` prose caller-file false positives (`0x14ca350`, `0x4fbc8f0`) |
| `retag-drop-glue` | 1 | `0x2c83b40`: `drop_in_place` glue (`sysroot:core`) whose prose cited caller `node/src/consensus/state.rs` |
| `keep-review-pending` | 9 | `6` `GossipPriorityGasAuctionChange` (kept per RE-001 review rule) + `3` `EvmContract` (`assets` vs `evm` awaiting Slice 1 type settlement) |
| `keep-no-binary-type-proof` | 189 | `53` `derived ::cmp/::partial_cmp/::eq` + `136` bodies with no own derive string, field literal, or callee variant table; label alone cannot prove a move |

### All 10 mislabeled shape-match decoders proved via `.data.rel.ro` variant tables

| Outer ELF VA | Old label type | Callee & `.data.rel.ro` table | Observed variant strings | True type | Verdict |
| --- | --- | --- | --- | --- | --- |
| `0x241c5b0` | `SignatureTrackerName` | hop-2 `0x23c2ed0` @ `0x642f1a0` | `accelerated`, `constitutional`, `ecosystem`, `electoral` | `GovCategory` | `keep-fix-label` (`action-wire`) |
| `0x241ddb0` | `MarginMode` | hop-1 `0x1debd70` @ `0x642f0c0` | `yes`, `no`, `abstain` | `GovVoteOption` | `keep-fix-label` (`action-wire`) |
| `0x269baf0` | `SignatureTrackerName` | hop-2 `0x2691150` @ `0x6437378` | `borrow`, `supply`, `repay`, `withdraw` | `BoleOperation` | `move-fix-label` (`exchange`) |
| `0x3bd70a0` | `Chain` | hop-2 `0x3bd7710` @ `0x6476010` | `accelerated`, `constitutional`, `ecosystem`, `electoral` | `GovCategory` | `keep-fix-label` (`action-wire`) |
| `0x3c31740` | `SignatureTrackerName` | hop-2 `0x3bd7ba0` @ `0x6476010` | `accelerated`, `constitutional`, `ecosystem`, `electoral` | `GovCategory` | `keep-fix-label` (`action-wire`) |
| `0x3c33150` | `MarginMode` | hop-1 `0x3f7df40` @ `0x6475fe0` | `yes`, `no`, `abstain` | `GovVoteOption` | `keep-fix-label` (`action-wire`) |
| `0x3d43700` | `Chain` | hop-2 `0x3d43f10` @ `0x6479b90` | `borrow`, `supply`, `repay`, `withdraw` | `BoleOperation` | `move-fix-label` (`exchange`) |
| `0x3d43ae0` | `Chain` | hop-2 `0x3d43d70` @ `0x6479b90` | `borrow`, `supply`, `repay`, `withdraw` | `BoleOperation` | `move-fix-label` (`exchange`) |
| `0x4d69e90` | `Chain` | hop-2 `0x4d6a120` @ `0x649c1e8` | `accelerated`, `constitutional`, `ecosystem`, `electoral` | `GovCategory` | `keep-fix-label` (`action-wire`) |
| `0x57c2e00` | `Chain` | hop-2 `0x57c35c0` @ `0x64b0958` | `borrow`, `supply`, `repay`, `withdraw` | `BoleOperation` | `move-fix-label` (`exchange`) |

Notably, **0 of the 5 remaining `Deserialize for Chain` windows actually decode `Chain`** (`constants`): 2 decode `GovCategory` (`action-wire`) and 3 decode `BoleOperation` (`exchange`), directly closing the follow-up question in `RE-001-node115-chain-decoder-owners/README.md`.

## Files

| File | Content |
| --- | --- |
| `audit_labels.py` | Deterministic binary auditor, `--check` verifier, and 4-control `--self-test` |
| `label-disagree-audit.tsv` | Exact binary audit and verdict for all 286 `label and component disagree` windows |
| `summary.json` | Counts by verdict, audit rule, and full list of 10 proved mislabels |
| `offline.log` | Offline `--check` and `--self-test` log |
| `MANIFEST.sha256` | SHA-256 manifest of all packet files |

## Negative controls and verification

`audit_labels.py --self-test` enforces 4 fail-closed controls (duplicate VA, invalid verdict, unknown component, empty evidence). `tests/test_i11362_label_disagree_audit_w2_115.py` verifies `MANIFEST.sha256`, exact summary/TSV counts, all 4 negative controls, and directly decodes the `.data.rel.ro` `R_X86_64_RELATIVE` variant-name tables in `artifacts/node/115/hl-node` (`0x642f1a0`, `0x642f0c0`, `0x6437378`, `0x6476010`, `0x6475fe0`, `0x6479b90`, `0x649c1e8`, `0x64b0958`) to independently confirm all 10 mislabel findings.
