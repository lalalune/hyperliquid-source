# RE-001 #115: byte-string visit_seq functions that need other codegen unit counts

Issue #3906, lane foundation-p01. Follows [RE-001-node115-foundation-bytes-visit-seq](../RE-001-node115-foundation-bytes-visit-seq/),
which builds with 16 codegen units. Some functions of the same family only come out with the same code when the
crate is split differently, because that decides what LLVM inlines. Here the harness is built twice, with 2 and with
12 codegen units, and the functions of both builds are pooled.

## Result

**5 new windows, 2,678 bytes. 2,366 bytes outside relocation fields agree, 2,379 are equal without filling any field.**

| Start | Bytes | Struct | Build that has it | Component |
| --- | ---: | --- | --- | --- |
| `0x183c0a0` | 500 | `ReserveAccumulator` | 12 codegen units | exchange |
| `0x2fc1d00` | 500 | `ReserveAccumulator` | 12 codegen units | exchange |
| `0x1867760` | 220 | `OracleUpdates` | 2 codegen units | risk |
| `0x1869b60` | 729 | `HashHardQuorum<AbciDigest>` | 12 codegen units | consensus |
| `0x1869e40` | 729 | `HashHardQuorum<AbciDigest>` | 12 codegen units | consensus |

The replay over the same 211 starting addresses matches 87 functions, 61,094 bytes. 82 of them already have a window
from other packets, mostly the central harness rematches ([list](registered-elsewhere.txt)). They get no second window.

All five functions refer to the text `struct NAME with N elements` themselves, and the compiled function refers to the same text.
`HashHardQuorum` calls `<BTreeMap<H160, Signature> as Drop>::drop`. In #115 that function has other code than the compiled one,
so only the call is checked there, not the body. Every other function called by the five has the compiled body or is outside
the binary.

## Harness changes against the first packet

* `ReserveAccumulator` has the fields `spot` (`exch::Spot`) and `order_ntl` (the spot notional). 
* `Standing` is called `L1VoteStakes`, `EpochVote` is called `ActionTracker`; #115 states these names.
* `TwapState` takes its notional type from the market (spot or perp).

## Reproduce

```
bash build.sh WORK/u2 2
bash build.sh WORK/u12 12
python3 -B replay.py --write WORK/u2 WORK/u12
python3 -B replay.py
python3 -B register.py
python3 -B -m unittest tests/test_foundation_bytes_visit_seq_cgu_115.py
```

[offline.log](offline.log) has the full output. Toolchain: rustc 1.95.0, release profile of the harness (opt-level 3,
thin LTO, overflow checks), `-Csymbol-mangling-version=v0`, nothing linked.

## Not done

* The same harness gets more functions of this family close, but not equal: `ValueState` 688 bytes (16 copies),
  `EpochTracker` at `0x183a3b0` and `0x183a8b0`, `TwapTracker`, `Level`, `TokenGenesis`, `FundingTracker`,
  `SettledOutcomeHistory`, `Aqav2TokenInfo`, `TokenInfo`. In each the types fit, and a different function is inlined or kept apart.
