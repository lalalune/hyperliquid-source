# RE-001-node115-five-expecting-texts: `Visitor::expecting` functions compiled with their real text

- Components: `foundation` (#3906), `assets` (#3908), `l1-shared` (#3914), `vaults` (#3925), `staking` (#3928). Part of each; none is finished by this.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- No gate is requested or changed. No byte count changes: every window was raw-equal before and is raw-equal now.

## Question

`Visitor::expecting` as serde derives it is a function of 25 bytes that writes one text, for example `struct Ownership`. Its code depends only
on the length of the text. The operand is filled with the destination read from #115, so a window compiled with the wrong text still counts
as raw-equal. Which windows of the five components had been compiled with another text, and are they equal with the right one?

## Result

| Windows | foundation | assets | l1-shared | vaults | staking |
| --- | ---: | ---: | ---: | ---: | ---: |
| examined | 74 | 104 | 55 | 33 | 103 |
| compiled before as a run of `x`, replaced | 0 | 36 | 19 | 9 | 0 |
| compiled before with another type's text, replaced | 3 | 0 | 0 | 0 | 0 |
| real text compiled before, confirmed, row unchanged | 71 | 68 | 36 | 24 | 103 |

369 windows of this form were examined, 67 rows get a new source. 64 rested on
RE-001-node115-first-party-debug-wave1-census, whose harness has only runs of `x` of the right length; 3 rested on a function that
writes `struct AlertConfig` where #115 has `struct ErrDurGuard`. For all 369 the compiled code, the length and the text equal #115.
The 302 other windows had a source with the right text already; the new build confirms it and their rows stay as they are.

| Destination of the replaced rows | foundation | assets | l1-shared | vaults | staking |
| --- | ---: | ---: | ---: | ---: | ---: |
| derived: the deserializer names the type, one copy of the text | 2 | 5 | 13 | 2 | 0 |
| derived from the text: its only copy in `.rodata` | 0 | 18 | 4 | 6 | 0 |
| read from #115: one of several copies of the text | 1 | 13 | 2 | 1 | 0 |

A *derived* destination was found without the operand of the window. A destination *read from #115* was taken from the operand and only
checked to hold the text: that it is this copy and not another one is not shown. Type names: 25 of the replaced windows are named by
their own deserializer in #115 (the witness of RE-007-alt-visitor-description-witness); for 42 the name comes from the label of the row,
which is a reading of #115 and no independent proof. For 0x4d9c3d0 the witness finds `struct UserState`: the function at 0x47d4cd0 reads that record
and has the visitor of its Ownership field inlined. The window itself writes `struct Ownership`; it is counted as a window without a witness.

| component | text | windows |
| --- | --- | --- |
| foundation | `struct ErrDurGuard` | 0x2d4a160, 0x38dbb20, 0x4d9c550 |
| assets | `tuple struct AssetWire` | 0x2420800, 0x46ddef0, 0x50d9040 |
| assets | `tuple struct Perp` | 0x2420840, 0x38db940, 0x53d59d0 |
| assets | `tuple struct PerpCoin` | 0x25eb4f0, 0x4229260, 0x4d9c7e0 |
| assets | `tuple struct TokenName` | 0x25eb570, 0x4229330, 0x4d9c430 |
| assets | `tuple struct Token` | 0x25eb760, 0x42297d0, 0x4d9c490 |
| assets | `struct TokenGenesis` | 0x27734f0, 0x3c4d250, 0x4d9c2b0 |
| assets | `tuple struct Boms` | 0x2773c30, 0x46de1f0, 0x5616cf0 |
| assets | `tuple struct TokenId` | 0x292d550, 0x3c4d610, 0x5a2f470 |
| assets | `enum QuoteTokenStatus` | 0x292dab0, 0x3c4d650, 0x5a2f030 |
| assets | `struct RegisterAssetRequest` | 0x292db70, 0x468d130, 0x53d66f0 |
| assets | `struct RegisterAssetRequest2` | 0x292de30, 0x46de170, 0x53d6190 |
| assets | `tuple struct Spot` | 0x2d4a2c0, 0x452a180, 0x4d9c150 |
| l1-shared | `struct MultiSigTracker` | 0x27738f0, 0x3c4cf90 |
| l1-shared | `struct Context` | 0x2773990, 0x4229910 |
| l1-shared | `struct MultiSigSigners` | 0x2773df0, 0x3c4cfb0 |
| l1-shared | `tuple struct SystemNonce` | 0x2773f90, 0x4228f30 |
| l1-shared | `struct UserAndNonce` | 0x292ce10 |
| l1-shared | `struct AgentTracker` | 0x292d510, 0x3c4d270 |
| l1-shared | `struct ExtraAgent` | 0x292dcd0, 0x3c4d090 |
| l1-shared | `struct MainAgent` | 0x292de90, 0x3c4d730 |
| l1-shared | `tuple struct Nonce` | 0x2c7d210 |
| l1-shared | `tuple struct Decibps` | 0x2c7d290, 0x4228ed0 |
| l1-shared | `struct MultiSigVecData` | 0x3c4d070 |
| vaults | `tuple struct Share` | 0x26a1b50, 0x36cd390, 0x4e39840 |
| vaults | `struct Ownership` | 0x292d370, 0x44dca30, 0x4d9c3d0 |
| vaults | `struct variant VaultRelationship::Parent` | 0x292d690, 0x44dcc10, 0x4d9c170 |

## What is stored

- [expecting.rs](expecting.rs): one function per text, no dependencies. `expecting.o.xz` is its object (rustc 1.95.0, `-Copt-level=3
  -Coverflow-checks=yes -Clto=thin`, x86_64-unknown-linux-gnu).
- [texts.tsv](texts.tsv): window, size, text, component, row, the source before and the text it had.
- [comparison.json](comparison.json) and `placed.bin`: one record per window with symbol, destination and how it was found; the placed bodies.
- The old rows are kept whole as `prior_candidate`. A row that changes its owner later keeps this source.

## Reproduce

```sh
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-name expecting -Copt-level=3 -Coverflow-checks=yes -Clto=thin --emit=obj expecting.rs -o expecting.o
python3 -B research/work-items/RE-001-node115-five-expecting-texts/repair.py --check
python3 -m unittest tests/test_five_expecting_texts_115.py
```

[offline.log](offline.log) is the output of `--check`. Controls that must be refused: a run of `x`, another real text of the same length, a
flipped byte outside the operand, a window moved by 16 bytes, a deserializer that names another type.

## Limits

- Matching code, length and text does not prove which component owns a function.
- Only functions of this one form (25 bytes, one text) were examined. Other wrong or unknown operand contents of the five components are
  listed in [RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md).
