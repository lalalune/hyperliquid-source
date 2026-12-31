# RE-002 #11364 — Wave 5d Multi-Component First-Party Unwind Closure (8 Components)

Target: `artifacts/node/115/hl-node` (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only — never executed).
Base commit: `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline.
Scope: `Part of #11364`. `No gate change.`

## Summary

This sweep independently compiles and verifies **118 previously unregistered first-party `.eh_frame` / LSDA unwind records** across 8 components (`orderbook`, `foundation`, `exchange`, `node-runtime`, `action-wire`, `l1-shared`, `action-dispatch`, `risk`) from **47 committed source packets**, achieving **`101` `equal` + `17` `padding` verdicts** (`0` differing; **`12452` FDE bytes** and **`8529` LSDA bytes** across **`64` LSDA tables**). Strict first-party partition: zero dependency (`vendored-crates`/`rust-alloc`/`rust-core`/`rust-std`) records are included.

All records are auto-imported by `tools/unwind_registry.py` via `research/work-items/RE-002-i11364-unwind-sweep-w5d-closure/results.tsv`. Zero edits are made to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Per-Component & Global Unwind Delta (on `bdf0209e0`)

| Component | Registered FP FDEs | Before W5d (`bdf0209e0`) | Added by W5d | After W5d (`bdf0209e0` + W5d) | Covered by Open/Staged PRs (`#65099`/`#66583`/`#67430`/`#67438`/`#67726`/`#62988`/`W5`/`W5b`/`W5c`) | Remaining Unclosed FP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `orderbook` (`#3915`) | `1697` | `1412` | `+37` (`33` equal, `4` padding) | `1449/1697` | `75` | `173` |
| `foundation` (`#3906`) | `6515` | `6292` | `+24` (`18` equal, `6` padding) | `6316/6515` | `38` | `161` |
| `exchange` (`#3919`) | `1181` | `1025` | `+23` (`18` equal, `5` padding) | `1048/1181` | `20` | `113` |
| `node-runtime` (`#3927`) | `872` | `755` | `+17` (`16` equal, `1` padding) | `772/872` | `5` | `95` |
| `action-wire` (`#3912`) | `6246` | `6148` | `+8` (`8` equal, `0` padding) | `6156/6246` | `0` | `90` |
| `l1-shared` (`#3914`) | `857` | `771` | `+6` (`6` equal, `0` padding) | `777/857` | `31` | `49` |
| `action-dispatch` (`#3924`) | `760` | `728` | `+2` (`1` equal, `1` padding) | `730/760` | `0` | `30` |
| `risk` (`#3916`) | `918` | `830` | `+1` (`1` equal, `0` padding) | `831/918` | `12` | `75` |
| **8-Component FP Subtotal** | **`19046`** | **`17961`** | **`+118` (`101` equal, `17` padding)** | **`18079/19046`** | **`181`** | **`786`** |

- **Global unwind ledger count (`tools/unwind_registry.py`)**: `131419` -> **`131537`** (`+118` records; registered byte-windows covered `131418/134571` -> **`131536/134571`**).
- **Disjointness**: `0` overlap with all `131419` committed ledger VAs on `bdf0209e0`, `0` overlap with all `73` VAs in open unwind PRs (`#65099` [9], `#66583` [21], `#67430` [21], `#67438` [14], `#67726` [8]), `0` overlap with `#62988` (`4` VAs), `0` overlap with `#61679`, `0` overlap with staged Wave 5 (`06b87fab0`, `24` VAs), `0` overlap with staged Wave 5b (`c4e0a03a6`, `74` VAs), and `0` overlap with staged Wave 5c (`7a0b2078a`, `90` VAs) — `265` total open/staged PR VAs strictly excluded.

## Verified Unwind Records (`118` total: `101` `equal`, `17` `padding`)

| Start VA | Component | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | ---: | ---: | --- |
| `0x15d86b0` | `foundation` | `padding` | `99372f8780adeca9` | `44` | `0` | `RE-001-i3929-small-listed-bodies` |
| `0x15da930` | `foundation` | `equal` | `555e579c6264a5d0` | `84` | `53` | `RE-001-i3906-delay-cleanup` |
| `0x15dcde0` | `foundation` | `equal` | `4e60949365e4465e` | `64` | `57` | `RE-001-i3906-traced-outer-drop` |
| `0x17deff0` | `orderbook` | `equal` | `564ec7f3a6fad27f` | `84` | `173` | `RE-006-node115-book-json-readers` |
| `0x17ef280` | `orderbook` | `equal` | `564ec7f3a6fad27f` | `84` | `173` | `RE-006-node115-book-json-readers` |
| `0x1850600` | `exchange` | `equal` | `c94ea548624f61b4` | `112` | `1169` | `RE-010-node115-exchange-map-readers` |
| `0x1adb670` | `orderbook` | `equal` | `bde5e956cb57d411` | `84` | `413` | `RE-006-node115-book-json-readers` |
| `0x1b68ce0` | `orderbook` | `equal` | `bde5e956cb57d411` | `84` | `413` | `RE-006-node115-book-json-readers` |
| `0x1ecbce0` | `orderbook` | `equal` | `8f90a128dc3a0815` | `84` | `225` | `RE-006-node115-book-json-readers` |
| `0x1f18c40` | `orderbook` | `equal` | `8156e4a5fa492678` | `84` | `485` | `RE-006-node115-book-json-readers` |
| `0x1f4b070` | `orderbook` | `equal` | `8f90a128dc3a0815` | `84` | `225` | `RE-006-node115-book-json-readers` |
| `0x1f71600` | `orderbook` | `equal` | `8156e4a5fa492678` | `84` | `485` | `RE-006-node115-book-json-readers` |
| `0x22e81c0` | `exchange` | `equal` | `a3278f1f4b300076` | `76` | `37` | `RE-010-node115-exchange-cursor-run-22e81c0` |
| `0x235a050` | `exchange` | `equal` | `56c0a7716b366d09` | `84` | `26` | `RE-010-node115-exchange-stake-cleanup` |
| `0x23e0a30` | `orderbook` | `equal` | `09e48cc76239fe4a` | `80` | `0` | `RE-006-i3915-book-user-iterator` |
| `0x23e3680` | `orderbook` | `equal` | `e324bf6446e20c5f` | `84` | `37` | `RE-006-i3915-cancelcalls` |
| `0x241e670` | `orderbook` | `equal` | `1e0f661647781901` | `68` | `0` | `RE-004-i3913-fees-right-locations` |
| `0x241f9e0` | `orderbook` | `equal` | `1e0f661647781901` | `68` | `0` | `RE-004-i3913-fees-right-locations` |
| `0x2421da0` | `foundation` | `equal` | `652a6fda5835353b` | `56` | `0` | `RE-001-i3914-exchange-vote-115` |
| `0x26a8e10` | `foundation` | `equal` | `5b26e3f7029fa444` | `132` | `109` | `RE-001-node115-book-drop-glue` |
| `0x26b6d70` | `foundation` | `equal` | `5b26e3f7029fa444` | `132` | `109` | `RE-001-node115-book-drop-glue` |
| `0x26d4570` | `foundation` | `equal` | `1b09048bd42d2eb6` | `84` | `20` | `RE-001-node115-ipv4-attempt-26d4570` |
| `0x2754e50` | `node-runtime` | `equal` | `aa22cd9687c377bd` | `64` | `0` | `RE-012-i3927-node-runtime-dec24-wave9` |
| `0x27568f0` | `exchange` | `padding` | `78b5d4e38e8ddedc` | `76` | `0` | `RE-010-i3919-exchange-locus-sinks` |
| `0x2761c40` | `exchange` | `padding` | `05c71951e7d83031` | `68` | `0` | `RE-010-i3919-exchange-reset-votes` |
| `0x2761cd0` | `exchange` | `equal` | `e62e4350007fd72f` | `84` | `37` | `RE-010-i3919-lending-attempt-callers` |
| `0x2761fe0` | `exchange` | `equal` | `f258e79e59939020` | `84` | `37` | `RE-010-i3919-lending-attempt-callers` |
| `0x27f7890` | `foundation` | `equal` | `533952248e9efded` | `84` | `61` | `RE-006-node115-book-json-readers` |
| `0x283b5b0` | `action-wire` | `equal` | `9ba8686b746e9a67` | `160` | `0` | `RE-010-i3912-user-outcome-match` |
| `0x285c7e0` | `action-dispatch` | `padding` | `913798d5cdc92abd` | `84` | `21` | `RE-010-i3924-ad23-subaccount` |
| `0x28ac490` | `l1-shared` | `equal` | `3d0cf507a49fd362` | `84` | `125` | `RE-009-node115-agy-abci-b1` |
| `0x28aced0` | `l1-shared` | `equal` | `3d0cf507a49fd362` | `84` | `125` | `RE-009-node115-agy-abci-b1` |
| `0x2a50930` | `node-runtime` | `equal` | `ee97e69341f4141b` | `84` | `109` | `RE-012-node115-agy-runtime-batch5` |
| `0x2a890d0` | `exchange` | `equal` | `f1f53884ae1b9882` | `96` | `0` | `RE-010-node115-exchange-backstop-withdraw-2a890d0` |
| `0x2aa1170` | `node-runtime` | `equal` | `a6172a9dd6b459ba` | `76` | `149` | `RE-012-i3927-suspended-startup` |
| `0x2aa59f0` | `node-runtime` | `equal` | `464f35848f17b932` | `64` | `161` | `RE-012-i3927-connection-work-drop` |
| `0x2aa7750` | `node-runtime` | `equal` | `464f35848f17b932` | `64` | `161` | `RE-012-i3927-connection-work-drop` |
| `0x2ac07c0` | `node-runtime` | `equal` | `00dcf3b0f9505ea0` | `68` | `26` | `RE-012-i3927-connection-work-drop` |
| `0x2bcbbf0` | `action-wire` | `equal` | `2fa044d0b4524df3` | `924` | `0` | `RE-010-i3912-action-serializer-match` |
| `0x2bce570` | `action-wire` | `equal` | `2fa044d0b4524df3` | `924` | `0` | `RE-010-i3912-action-serializer-match` |
| `0x2c21ec0` | `exchange` | `equal` | `bb5e85c0d52b2148` | `84` | `93` | `RE-010-i3919-question-events-inline` |
| `0x2c5d0f0` | `exchange` | `equal` | `8dfe27040b5ed958` | `76` | `45` | `RE-010-i3919-question-events-inline` |
| `0x2c80670` | `exchange` | `equal` | `cc7eef6905e079cb` | `100` | `0` | `RE-010-node115-exchange-bole-order` |
| `0x2c8d400` | `node-runtime` | `equal` | `a6172a9dd6b459ba` | `76` | `149` | `RE-012-i3927-suspended-startup` |
| `0x2d13840` | `orderbook` | `equal` | `63b0a4ff1c3a6f98` | `40` | `0` | `RE-001-node115-residual-retrace` |
| `0x2d13930` | `orderbook` | `equal` | `63b0a4ff1c3a6f98` | `40` | `0` | `RE-001-node115-residual-retrace` |
| `0x2d1ea60` | `orderbook` | `equal` | `3a15366778f01419` | `84` | `27` | `RE-006-i3915-internal-placed-insert` |
| `0x2d49a20` | `foundation` | `padding` | `ffdab760d89c0213` | `44` | `0` | `RE-001-node115-l1map-ref-debug-entries` |
| `0x2db0900` | `foundation` | `padding` | `3c77a0ecfe7b9354` | `68` | `37` | `RE-001-node115-vote-reset-2db0900` |
| `0x2dca280` | `orderbook` | `equal` | `f5b117d04073240a` | `84` | `26` | `RE-006-trigger-remove-2dca280` |
| `0x2dca860` | `orderbook` | `equal` | `f5b117d04073240a` | `84` | `26` | `RE-006-trigger-remove-2dca280` |
| `0x36b1600` | `action-wire` | `equal` | `8c705ac2e5e391b0` | `924` | `0` | `RE-010-i3912-action-serializer-match` |
| `0x36b3f80` | `action-wire` | `equal` | `8c705ac2e5e391b0` | `924` | `0` | `RE-010-i3912-action-serializer-match` |
| `0x36c5a80` | `action-wire` | `equal` | `a3484899ba4ed830` | `20` | `0` | `RE-010-node115-action-weight-dispatch` |
| `0x38b3270` | `orderbook` | `equal` | `63b0a4ff1c3a6f98` | `40` | `0` | `RE-001-node115-residual-retrace` |
| `0x38b3500` | `orderbook` | `equal` | `63b0a4ff1c3a6f98` | `40` | `0` | `RE-001-node115-residual-retrace` |
| `0x3be8990` | `l1-shared` | `equal` | `bd2cdb8c0ff40ee8` | `84` | `37` | `RE-001-agent-approve-3be8990` |
| `0x3cf7320` | `foundation` | `equal` | `71a06baa62f36d3c` | `100` | `33` | `RE-001-node115-foundation-latency-status` |
| `0x3d38680` | `action-wire` | `equal` | `3aac54a4ece68f12` | `32` | `0` | `RE-010-node115-action-weight-dispatch` |
| `0x3f0ed80` | `l1-shared` | `equal` | `52e9f566be1b06d0` | `80` | `0` | `RE-001-i3917-l1-tracker-signed-check` |
| `0x44dcd90` | `foundation` | `equal` | `76692fc3ad034a7f` | `60` | `0` | `RE-001-i3906-row-project-placement` |
| `0x4700820` | `foundation` | `equal` | `9a62cca129aca53c` | `84` | `73` | `RE-001-node115-alt-dec24-question-visitors` |
| `0x4701c90` | `foundation` | `equal` | `e9a2e7079b1f8aed` | `84` | `93` | `RE-001-node115-alt-dec24-question-visitors` |
| `0x470f750` | `foundation` | `equal` | `7d6b6d035f431366` | `84` | `89` | `RE-001-node115-alt-dec24-question-visitors` |
| `0x4824bc0` | `exchange` | `equal` | `11e4033dcc15edef` | `80` | `0` | `RE-001-node115-l1shared-low-pending-prune` |
| `0x4827e70` | `exchange` | `equal` | `c94ea548624f61b4` | `112` | `1169` | `RE-010-node115-exchange-map-readers` |
| `0x483a970` | `exchange` | `equal` | `a9b6ee3cbe189403` | `84` | `81` | `RE-001-node115-l1shared-low-pending-prune` |
| `0x4847190` | `exchange` | `equal` | `a020da60485ac0d5` | `84` | `56` | `RE-001-node115-l1shared-low-pending-prune` |
| `0x4848f70` | `risk` | `equal` | `84ceb86fedeaeb5e` | `84` | `53` | `RE-010-node115-exchange-map-readers` |
| `0x4d566f0` | `node-runtime` | `equal` | `e3980f233633e2f6` | `68` | `0` | `RE-012-node115-agy-runtime-batch5` |
| `0x4d56a00` | `node-runtime` | `equal` | `44fc1690dc5a0025` | `68` | `0` | `RE-012-node115-agy-runtime-batch5` |
| `0x4d99510` | `foundation` | `padding` | `ffdab760d89c0213` | `44` | `0` | `RE-001-node115-l1map-ref-debug-entries` |
| `0x4d9aa20` | `foundation` | `padding` | `ffdab760d89c0213` | `44` | `0` | `RE-001-node115-l1map-ref-debug-entries` |
| `0x4da6910` | `foundation` | `equal` | `652a6fda5835353b` | `56` | `0` | `RE-001-i3914-exchange-vote-115` |
| `0x4dc0ac0` | `foundation` | `padding` | `3c77a0ecfe7b9354` | `68` | `37` | `RE-001-node115-vote-reset-2db0900` |
| `0x4ddc860` | `foundation` | `equal` | `8faabef0d149ce80` | `84` | `41` | `RE-012-i3927-node-runtime-dec24-wave9` |
| `0x4ddcae0` | `orderbook` | `equal` | `288f0319dc2e6c1c` | `84` | `27` | `RE-006-trigger-remove-2dca280` |
| `0x4dde1c0` | `orderbook` | `equal` | `288f0319dc2e6c1c` | `84` | `27` | `RE-006-trigger-remove-2dca280` |
| `0x4dde9a0` | `orderbook` | `equal` | `d4ef5e357f856bb0` | `76` | `37` | `RE-006-level-remove-4dde9a0` |
| `0x4dded40` | `orderbook` | `equal` | `d4ef5e357f856bb0` | `76` | `37` | `RE-006-level-remove-4dde9a0` |
| `0x4ed9090` | `foundation` | `equal` | `b25211ee07891e46` | `84` | `69` | `RE-006-book-order-449a510` |
| `0x4edcf20` | `foundation` | `equal` | `0910f648a80b7441` | `84` | `69` | `RE-006-book-order-449a510` |
| `0x4fc2f30` | `node-runtime` | `padding` | `861c9ad4ca33f0fa` | `84` | `69` | `RE-012-node115-agy-runtime-batch4` |
| `0x510e650` | `foundation` | `equal` | `686cfaf18346ef31` | `84` | `177` | `RE-001-i3912-outcome-deploy-clone-units2` |
| `0x5184a30` | `exchange` | `padding` | `78b5d4e38e8ddedc` | `76` | `0` | `RE-010-i3919-exchange-locus-sinks` |
| `0x5187640` | `orderbook` | `equal` | `60d79292d984280f` | `84` | `38` | `RE-006-i3915-internal-placed-insert` |
| `0x5187ac0` | `orderbook` | `equal` | `60d79292d984280f` | `84` | `38` | `RE-006-i3915-internal-placed-insert` |
| `0x52076d0` | `foundation` | `equal` | `627058c5f6a7c8f3` | `84` | `185` | `RE-001-i3912-outcome-deploy-clone-units2` |
| `0x5343700` | `action-dispatch` | `equal` | `f690221412330e8c` | `84` | `28` | `RE-010-i3924-ad23-subaccount` |
| `0x5376540` | `l1-shared` | `equal` | `3d0cf507a49fd362` | `84` | `125` | `RE-009-node115-agy-abci-b1` |
| `0x5376f80` | `l1-shared` | `equal` | `3d0cf507a49fd362` | `84` | `125` | `RE-009-node115-agy-abci-b1` |
| `0x5490540` | `exchange` | `padding` | `05c71951e7d83031` | `68` | `0` | `RE-010-i3919-exchange-reset-votes` |
| `0x54905d0` | `exchange` | `padding` | `05c71951e7d83031` | `68` | `0` | `RE-010-i3919-exchange-reset-votes` |
| `0x559ff80` | `exchange` | `equal` | `f1f53884ae1b9882` | `96` | `0` | `RE-010-node115-exchange-backstop-withdraw-2a890d0` |
| `0x55a01a0` | `exchange` | `equal` | `f1f53884ae1b9882` | `96` | `0` | `RE-010-node115-exchange-backstop-withdraw-2a890d0` |
| `0x567c830` | `action-wire` | `equal` | `9ba8686b746e9a67` | `160` | `0` | `RE-010-i3912-user-outcome-match` |
| `0x58e74c0` | `orderbook` | `padding` | `fee959b122a13b0e` | `84` | `20` | `RE-006-i3915-book-self-check` |
| `0x58e8970` | `orderbook` | `padding` | `fee959b122a13b0e` | `84` | `20` | `RE-006-i3915-book-self-check` |
| `0x58ef290` | `orderbook` | `equal` | `09e48cc76239fe4a` | `80` | `0` | `RE-006-i3915-book-user-iterator` |
| `0x58ef4f0` | `orderbook` | `equal` | `09e48cc76239fe4a` | `80` | `0` | `RE-006-i3915-book-user-iterator` |
| `0x5940ce0` | `orderbook` | `equal` | `1e0f661647781901` | `68` | `0` | `RE-004-i3913-fees-right-locations` |
| `0x5941950` | `orderbook` | `equal` | `1e0f661647781901` | `68` | `0` | `RE-004-i3913-fees-right-locations` |
| `0x59ff1e0` | `orderbook` | `equal` | `63b0a4ff1c3a6f98` | `40` | `0` | `RE-001-node115-residual-retrace` |
| `0x59ff3a0` | `orderbook` | `equal` | `63b0a4ff1c3a6f98` | `40` | `0` | `RE-001-node115-residual-retrace` |
| `0x5a11970` | `orderbook` | `equal` | `11146ada26e7cd6b` | `64` | `0` | `RE-006-i3915-twap-secondary` |
| `0x5a11b80` | `orderbook` | `equal` | `11146ada26e7cd6b` | `64` | `0` | `RE-006-i3915-twap-secondary` |
| `0x5a1d230` | `orderbook` | `padding` | `c9131126260160f1` | `76` | `0` | `RE-006-i3915-twap-user-count` |
| `0x5a1d500` | `orderbook` | `padding` | `c9131126260160f1` | `76` | `0` | `RE-006-i3915-twap-user-count` |
| `0x5a31270` | `exchange` | `equal` | `cc7eef6905e079cb` | `100` | `0` | `RE-010-node115-exchange-bole-order` |
| `0x5aa9710` | `node-runtime` | `equal` | `8d6836ab88e08d26` | `52` | `0` | `RE-005-node115-m-serialization-a` |
| `0x5aa9850` | `node-runtime` | `equal` | `fe53afc772de49f5` | `60` | `0` | `RE-005-node115-m-serialization-a` |
| `0x5aaa630` | `node-runtime` | `equal` | `545a4f96f1758164` | `68` | `0` | `RE-005-node115-m-serialization-a` |
| `0x5aaa740` | `node-runtime` | `equal` | `8828ab488590f80a` | `48` | `0` | `RE-005-node115-m-serialization-a` |
| `0x5aaa810` | `node-runtime` | `equal` | `bfb719b4a8570c90` | `68` | `0` | `RE-005-node115-m-serialization-a` |
| `0x5aaab70` | `node-runtime` | `equal` | `8828ab488590f80a` | `48` | `0` | `RE-005-node115-m-serialization-a` |
| `0x5aaac40` | `node-runtime` | `equal` | `ec713f614892e2be` | `68` | `0` | `RE-005-node115-m-serialization-a` |
| `0x5b7a610` | `exchange` | `equal` | `56c0a7716b366d09` | `84` | `26` | `RE-010-node115-exchange-stake-cleanup` |
| `0x5b9c890` | `exchange` | `equal` | `56c0a7716b366d09` | `84` | `26` | `RE-010-node115-exchange-stake-cleanup` |

### Method & Honest Limits
- Every unwind record was compiled 100% offline with `rustc 1.95.0 (59807616e 2026-04-14)` from its recorded committed source packet and matched against `artifacts/node/115/hl-node` via `tools/unwind_compare_115.py` requiring `same_code=True`, `relaxed=True`, and `cause in ("equal", "padding")`, then validated by `tools/unwind_registry.py` (`validate_unwind_record`).
- The `17` `padding` verdicts have byte-identical CIE, personality, LSDA, types, and trimmed CFA programs, differing only in trailing `DW_CFA_nop` alignment padding.
- Remaining unregistered FP unwinds across these components (`786` total after `bdf0209e0` + open PRs + `W5` + `W5b` + `W5c` + `W5d`) are left for follow-up sweeps.

## Verification

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w5d-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5d-closure/verify.py --check
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w5d-closure/verify.py --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w5d_closure_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
make doctor
make verify
```
