# RE-001 #3906: structs read from a byte string (`visit_seq` over `u8`)

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The captured node was only read, never executed.

When `rmp-serde` meets a byte string where a struct is expected, serde hands the bytes to the derived
visitor as a sequence of `u8`. Each struct of the node state therefore has one more
`Visitor::visit_seq`, with the error type of `rmp-serde`. Which of the uncompared functions are these,
and for which structs?

## Result

[replay.py](replay.py) matches 80 complete FDEs, 56,752 bytes, with 20 compiled bodies. All 51,388 bytes outside
relocation fields agree; 51,594 bytes are equal without filling any field.

**This packet registers no window.** Every one of the 80 extents was registered first by the central harness
rematches: 49 by [harness-rematch-01](../RE-002-node115-harness-rematch-01/) and the other 31 by [harness-rematch-03](../RE-002-node115-harness-rematch-03/),
which landed while this packet was waiting to land ([list](registered-elsewhere.txt)). What it adds is the name that
#115 states for each of them, and the harness that
[RE-001-node115-foundation-bytes-visit-seq-cgu](../RE-001-node115-foundation-bytes-visit-seq-cgu/) extends. That packet
registers 5 more functions of the same family.

All 80:

| Struct | FDEs | | Struct | FDEs |
| --- | ---: | --- | --- | ---: |
| `BackstopLiquidatorTokenParams` | 3 | | `PriorityGasPaid` | 3 |
| `CValidatorProfile` | 3 | | `Proposal` | 1 |
| `CValidatorStakes` | 2 | | `RateCurve` | 3 |
| `FeeSchedule` | 3 | | `RawSignatureTracker` | 30 |
| `GasAuction` | 2 | | `ReferrerState` | 2 |
| `HardforkHashTracker` | 6 | | `Relationships` | 3 |
| `LatestValue` | 3 | | `UserTokenState` | 3 |
| `LocusMisc` | 3 | | `ValueState` | 2 |
| `PerpAssetInfo` | 2 | | `VipFees` | 3 |
| `Position` | 3 | |  |  |

How a function gets its name:

* 57 functions refer to the text `struct NAME with N elements` themselves. The compiled function must refer to the same text.
* 23 belong to structs whose fields all have defaults. They state no name. Their callers do, through the
  `expecting` text of the visitor. `0x182a150`, `0x2faff20` and `0x4803630` have the code of
  `RateCurve`, and their callers read `PriorityGasPaid`.

## What was learned

* The shared inner record of the vote and signature trackers is called `RawSignatureTracker` in #115.
  Earlier packets used the invented name `VoteTrackerInner`. 30 FDEs state the real name.
* Strings, panic locations and switch tables are compared by content ([matcher](../RE-002-node115-elf-rmp-struct-readers/replay.py)).

## Limits

* 9 of the 466 functions that the windows refer to do not have the body of the compiled
  function. All are drop functions of maps: `BTreeMap::drop` and `drop_in_place` of an `L1Map`. 71 windows have no
  such reference. [records.json](records.json) lists every one (`"equal": false`).
* `instances` lists the type parameters that compile to the same code. They are not told apart.
* 131 other functions of the same address ranges were tried and do not match. `starts.txt` lists all 211 candidates.
* LSDAs are not compared. The types are the ones of [the state decoder harness](../RE-008-alt-spot-evm-outcome/),
  with the renamed tracker. No gate change.

## Reproduce

```bash
p=research/work-items/RE-001-node115-foundation-bytes-visit-seq
for d in a b; do bash $p/build.sh work/k/$d; done
python3 -B $p/replay.py work/k/a work/k/b
python3 -B -m unittest -v tests/test_foundation_bytes_visit_seq_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) is the raw output, without compiler warnings. Two builds in different directories gave the same models.
