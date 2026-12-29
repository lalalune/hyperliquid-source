# RE-002 #11364 — Wave 5f Multi-Component First-Party Unwind Closure (8 Components)

Target: `artifacts/node/115/hl-node` (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only — never executed).
Base commit: `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline.
Scope: `Part of #11364`. `No gate change.`

## Summary

This sweep independently compiles and verifies **76 previously unregistered first-party `.eh_frame` / LSDA unwind records** across 8 components (`exchange`, `foundation`, `node-runtime`, `risk`, `orderbook`, `action-wire`, `l1-shared`, `abci`) from **37 committed source packets**, achieving **`66` `equal` + `10` `padding` verdicts** (`0` differing; **`5984` FDE bytes** and **`5581` LSDA bytes** across **`56` LSDA tables**). Strict first-party partition: zero dependency (`vendored-crates`/`rust-alloc`/`rust-core`/`rust-std`) records are included.

All records are auto-imported by `tools/unwind_registry.py` via `research/work-items/RE-002-i11364-unwind-sweep-w5f-closure/results.tsv`. Zero edits are made to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Per-Component & Global Unwind Delta (on `bdf0209e0`)

| Component | Registered FP FDEs | Before W5f (`bdf0209e0`) | Added by W5f | After W5f (`bdf0209e0` + W5f) | Covered by Open/Consolidated PRs (`#65099`/`#66583`/`#67430`/`#67438`[`w4f`+`W5..W5e`]/`#67726`/`#62988`) | Remaining Unclosed FP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `exchange` (`#3919`) | `1181` | `1025` | `+19` (`17` equal, `2` padding) | `1044/1181` | `56` | `81` |
| `foundation` (`#3906`) | `6515` | `6292` | `+17` (`12` equal, `5` padding) | `6309/6515` | `82` | `124` |
| `node-runtime` (`#3927`) | `872` | `755` | `+14` (`13` equal, `1` padding) | `769/872` | `35` | `68` |
| `risk` (`#3916`) | `918` | `830` | `+8` (`7` equal, `1` padding) | `838/918` | `20` | `60` |
| `orderbook` (`#3915`) | `1697` | `1412` | `+7` (`6` equal, `1` padding) | `1419/1697` | `130` | `148` |
| `action-wire` (`#3912`) | `6246` | `6148` | `+5` (`5` equal, `0` padding) | `6153/6246` | `14` | `79` |
| `l1-shared` (`#3914`) | `857` | `771` | `+5` (`5` equal, `0` padding) | `776/857` | `42` | `39` |
| `abci` (`#3909`) | `2360` | `2345` | `+1` (`1` equal, `0` padding) | `2346/2360` | `11` | `3` |
| **8-Component FP Subtotal** | **`20646`** | **`19578`** | **`+76` (`66` equal, `10` padding)** | **`19654/20646`** | **`390`** | **`602`** |

- **Global unwind ledger count (`tools/unwind_registry.py`)**: `131419` -> **`131495`** (`+76` records; registered byte-windows covered `131418/134571` -> **`131494/134571`**).
- **Disjointness**: `0` overlap with all `131419` committed ledger VAs on `bdf0209e0`, `0` overlap with all `468` open/consolidated FP unwind PR VAs (`#65099` [9], `#66583` [21], `#67430` [21], `#67438` [14 `w4f` + 24 `W5` + 74 `W5b` + 90 `W5c` + 118 `W5d` + 85 `W5e` = 405], `#67726` [8], `#62988` [4]), `0` overlap with `#61679`, and `0` overlap with dependency sweeps `W6-dep` + `W6-dep2` (`390` dependency VAs; `0` dependency records in `W5f`).

## Verified Unwind Records (`76` total: `66` `equal`, `10` `padding`)

| Start VA | Component | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | ---: | ---: | --- |
| `0x1505de0` | `foundation` | `equal` | `eca20d4f5681127d` | `72` | `0` | `RE-009-i3910-db-publish` |
| `0x1578650` | `node-runtime` | `equal` | `d26a0d7836844338` | `84` | `81` | `RE-008-node115-artifact-map-readers` |
| `0x1578dc0` | `node-runtime` | `equal` | `aa4c7e1d3f3c652d` | `84` | `73` | `RE-008-node115-artifact-map-readers` |
| `0x15794e0` | `node-runtime` | `equal` | `6462af422810bd0e` | `84` | `81` | `RE-008-node115-artifact-map-readers` |
| `0x157a6a0` | `node-runtime` | `equal` | `168f60ebcb30a470` | `84` | `117` | `RE-008-node115-artifact-map-readers` |
| `0x157bf20` | `node-runtime` | `equal` | `10364ede686feea5` | `84` | `161` | `RE-008-node115-artifact-map-readers` |
| `0x180fd00` | `l1-shared` | `equal` | `e4dc04e6e097b871` | `84` | `145` | `RE-001-agent-seq-180fd00` |
| `0x22e6ba0` | `exchange` | `equal` | `ffefcf51b25440b0` | `60` | `0` | `RE-002-node115-json-spot-order-records` |
| `0x2427cf0` | `orderbook` | `padding` | `4ea9052bbabb3a32` | `84` | `20` | `RE-006-i3915-trigger-row-copy` |
| `0x27ed200` | `foundation` | `equal` | `d5a8fd3bcb61bc98` | `84` | `57` | `RE-001-map-action-set-3799ac0` |
| `0x2a8a360` | `exchange` | `equal` | `7a9d59dd06f6189c` | `76` | `37` | `RE-010-node115-exchange-health-check` |
| `0x2c39080` | `exchange` | `equal` | `d7fe107b303bab53` | `84` | `65` | `RE-010-node115-abstraction-outcome` |
| `0x2c3a010` | `exchange` | `equal` | `0cb157c7edd1528d` | `84` | `93` | `RE-010-node115-abstraction-perp-order` |
| `0x2c3a5e0` | `exchange` | `equal` | `aa511b9cee9d9ffe` | `84` | `97` | `RE-010-node115-abstraction-spot-orders` |
| `0x2c3b470` | `exchange` | `equal` | `2d5b200786bfc61b` | `84` | `97` | `RE-010-node115-abstraction-spot-orders` |
| `0x2c3c2b0` | `exchange` | `equal` | `b0ff0564a433faf4` | `84` | `93` | `RE-010-node115-abstraction-perp-counted` |
| `0x2c440c0` | `risk` | `equal` | `e7eed347d1fa909c` | `84` | `81` | `RE-007-node115-margin-table-ids-action` |
| `0x2c6e7e0` | `exchange` | `equal` | `158e00152b96076d` | `76` | `0` | `RE-004-spot-freeze-and-links` |
| `0x2c74e40` | `exchange` | `equal` | `6ffa212e2b804232` | `84` | `41` | `RE-010-node115-lending-operation` |
| `0x2d9a9f0` | `foundation` | `padding` | `c832551d73ad555a` | `56` | `53` | `RE-001-node115-foundation-json-unique-key-state` |
| `0x2d9f270` | `foundation` | `equal` | `5e61e395cb01fe55` | `68` | `61` | `RE-001-map-row-variants-3cbae00` |
| `0x2f94e10` | `l1-shared` | `equal` | `2c5d462704b2d281` | `84` | `145` | `RE-001-agent-seq-180fd00` |
| `0x315a860` | `l1-shared` | `equal` | `31ec60415a05defe` | `84` | `417` | `RE-001-agent-seq-180fd00` |
| `0x332c430` | `exchange` | `equal` | `2c008ebc3ebbdb78` | `104` | `893` | `RE-010-node115-locus-msgpack-readers` |
| `0x3673b80` | `foundation` | `padding` | `7ddfc70c9ef3f570` | `84` | `17` | `RE-001-node115-p06-vote-split` |
| `0x3678140` | `abci` | `equal` | `46bb6cdf5dad512f` | `60` | `61` | `RE-001-node115-foundation-json-unique-key-state` |
| `0x3693030` | `exchange` | `padding` | `7041848db3b7667d` | `56` | `0` | `RE-010-node115-exchange-median-and-any` |
| `0x36943f0` | `exchange` | `equal` | `5d547451bd8b6e64` | `56` | `0` | `RE-010-node115-exchange-median-and-any` |
| `0x3786220` | `foundation` | `equal` | `d5a8fd3bcb61bc98` | `84` | `57` | `RE-001-map-action-set-3799ac0` |
| `0x3876d40` | `risk` | `equal` | `b84cb692132f65b8` | `84` | `21` | `RE-005-node115-order-row-pairs` |
| `0x3bef8c0` | `node-runtime` | `equal` | `fb37f8f18ae28a7d` | `80` | `0` | `RE-002-node115-json-record-writers` |
| `0x3bf0e80` | `exchange` | `equal` | `c9ab9a5d563a4e1e` | `68` | `0` | `RE-001-node115-p06-f64-outline` |
| `0x3bf1740` | `exchange` | `padding` | `434320832893c29c` | `84` | `81` | `RE-001-node115-p06-multisig-set` |
| `0x3bf9d10` | `risk` | `equal` | `476a1a91038a31f2` | `72` | `0` | `RE-007-node115-genesis-total` |
| `0x3bfa400` | `risk` | `equal` | `578ca757e4fddb26` | `80` | `0` | `RE-007-node115-genesis-checks` |
| `0x3bfd3c0` | `risk` | `padding` | `beff70eda3366bb7` | `84` | `61` | `RE-007-node115-genesis-distribution` |
| `0x3c06ca0` | `exchange` | `equal` | `3b9463473976080e` | `84` | `105` | `RE-001-node115-sub-deployer-list-change` |
| `0x3c24830` | `action-wire` | `equal` | `052d0e2e66901fe1` | `76` | `0` | `RE-002-node115-json-spot-order-records` |
| `0x3c98000` | `foundation` | `equal` | `b702bf9939b92136` | `84` | `89` | `RE-001-map-void-3c98000` |
| `0x3cb2940` | `foundation` | `equal` | `dce31d2d83592010` | `84` | `25` | `RE-001-map-wide-order-3cb2940` |
| `0x3cb81c0` | `foundation` | `equal` | `5e61e395cb01fe55` | `68` | `61` | `RE-001-map-row-variants-3cbae00` |
| `0x3cbb8d0` | `foundation` | `equal` | `0fdd6046eced66a8` | `84` | `53` | `RE-001-map-wide-order-3cb2940` |
| `0x3cc5650` | `foundation` | `padding` | `c832551d73ad555a` | `56` | `53` | `RE-001-node115-foundation-json-unique-key-state` |
| `0x3ce91a0` | `foundation` | `equal` | `0e5bf6b1104c78f2` | `84` | `26` | `RE-001-node115-sub-deployer-list-change` |
| `0x3f10c10` | `risk` | `equal` | `ee080f7b0ee1a188` | `84` | `33` | `RE-007-node115-balance-change-split` |
| `0x421ed60` | `exchange` | `equal` | `8b70fe68e1bba7c3` | `80` | `0` | `RE-002-node115-json-record-writers` |
| `0x422c960` | `foundation` | `padding` | `6fabd4049092bdc2` | `84` | `69` | `RE-001-node115-median-rate-bucket-run` |
| `0x44b7b70` | `action-wire` | `equal` | `651333d8d1380c16` | `60` | `0` | `RE-005-i3912-pretty-approvals` |
| `0x44c5780` | `action-wire` | `equal` | `651333d8d1380c16` | `60` | `0` | `RE-005-i3912-pretty-approvals` |
| `0x44c8950` | `action-wire` | `equal` | `bba00013ade4ec4b` | `60` | `0` | `RE-005-i3912-pretty-approvals` |
| `0x469eb80` | `exchange` | `equal` | `7194d53f1a92c7aa` | `84` | `69` | `RE-001-node115-sub-deployer-list-change` |
| `0x47e7620` | `l1-shared` | `equal` | `e4dc04e6e097b871` | `84` | `145` | `RE-001-agent-seq-180fd00` |
| `0x4a92560` | `l1-shared` | `equal` | `31ec60415a05defe` | `84` | `417` | `RE-001-agent-seq-180fd00` |
| `0x4db6240` | `foundation` | `padding` | `c832551d73ad555a` | `56` | `53` | `RE-001-node115-foundation-json-unique-key-state` |
| `0x4db71d0` | `foundation` | `equal` | `5e61e395cb01fe55` | `68` | `61` | `RE-001-map-row-variants-3cbae00` |
| `0x4e11020` | `action-wire` | `equal` | `ff4f574c8eed6874` | `76` | `0` | `RE-005-i3912-byte-element-4e11020` |
| `0x4e26290` | `node-runtime` | `equal` | `6462af422810bd0e` | `84` | `81` | `RE-008-node115-artifact-map-readers` |
| `0x4e26cc0` | `node-runtime` | `equal` | `70fae45b6fee92e5` | `84` | `133` | `RE-008-node115-artifact-map-readers` |
| `0x4e27560` | `node-runtime` | `equal` | `60bd94157c124bd2` | `84` | `81` | `RE-008-node115-artifact-map-readers` |
| `0x4e28680` | `node-runtime` | `equal` | `aa4c7e1d3f3c652d` | `84` | `73` | `RE-008-node115-artifact-map-readers` |
| `0x4e28be0` | `node-runtime` | `equal` | `77f572e1bfca0cf5` | `84` | `145` | `RE-008-node115-artifact-map-readers` |
| `0x4e296b0` | `node-runtime` | `equal` | `d26a0d7836844338` | `84` | `81` | `RE-008-node115-artifact-map-readers` |
| `0x4fbb630` | `node-runtime` | `padding` | `a58de6fe5472f205` | `84` | `73` | `RE-012-node115-delay-schedule-4fbb630` |
| `0x547a3f0` | `node-runtime` | `equal` | `fb37f8f18ae28a7d` | `80` | `0` | `RE-002-node115-json-record-writers` |
| `0x55a5f10` | `risk` | `equal` | `e7eed347d1fa909c` | `84` | `81` | `RE-007-node115-margin-table-ids-action` |
| `0x55a6750` | `risk` | `equal` | `e7eed347d1fa909c` | `84` | `81` | `RE-007-node115-margin-table-ids-action` |
| `0x55fefd0` | `exchange` | `equal` | `158e00152b96076d` | `76` | `0` | `RE-004-spot-freeze-and-links` |
| `0x55ff2f0` | `exchange` | `equal` | `158e00152b96076d` | `76` | `0` | `RE-004-spot-freeze-and-links` |
| `0x57cc7e0` | `orderbook` | `equal` | `0d33f5213c4b5ff7` | `80` | `0` | `RE-006-i3915-spot-order-amount` |
| `0x57cd2c0` | `orderbook` | `equal` | `0d33f5213c4b5ff7` | `80` | `0` | `RE-006-i3915-spot-order-amount` |
| `0x58edb20` | `orderbook` | `equal` | `2adc6dd82ff78999` | `84` | `51` | `RE-006-node115-book-links-relink` |
| `0x58ee320` | `orderbook` | `equal` | `2adc6dd82ff78999` | `84` | `51` | `RE-006-node115-book-links-relink` |
| `0x58f87f0` | `orderbook` | `equal` | `b63185ca46c9cafd` | `84` | `40` | `RE-006-node115-book-links-relink` |
| `0x58f8d30` | `orderbook` | `equal` | `b63185ca46c9cafd` | `84` | `40` | `RE-006-node115-book-links-relink` |
| `0x5990d60` | `foundation` | `equal` | `37cfdcb296fb8ff6` | `84` | `73` | `RE-001-node115-l1map-hash-signature-visitor` |
| `0x59986c0` | `foundation` | `equal` | `b746d44f19080966` | `84` | `32` | `RE-001-node115-l1map-hash-signature-visitor` |

### Method & Honest Limits
- Every unwind record was compiled 100% offline with `rustc 1.95.0 (59807616e 2026-04-14)` from its recorded committed source packet and matched against `artifacts/node/115/hl-node` via `tools/unwind_compare_115.py` requiring `same_code=True`, `relaxed=True`, and `cause in ("equal", "padding")`, then validated by `tools/unwind_registry.py` (`validate_unwind_record`).
- The `10` `padding` verdicts have byte-identical CIE, personality, LSDA, types, and trimmed CFA programs, differing only in trailing `DW_CFA_nop` alignment padding.
- Remaining unregistered FP unwinds across these components (`602` total after `bdf0209e0` + open/consolidated PRs + `W5f`) are left for follow-up sweeps.

## Verification

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w5f-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5f-closure/verify.py --check
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5f-closure/verify.py --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w5f_closure_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
make doctor
make verify
```
