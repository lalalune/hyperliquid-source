# RE-001 · drop glue of the borrow/lend pool `BolePool` (#3906)

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The harness is the `harness/state` library of `RE-008-alt-state-type-decoders` (serde_json build, feature `json`)
with one change in `l/src/fam.rs`: two by-value walks, of `BTreeMap<BoleToken, Reserve>` and
`BTreeMap<BoleToken, LegMap<UserTokenLegState>>`.

## Observations

| Function | Bytes | Raw-equal | Symbol |
|---|---:|---:|---|
| 0x189f080 | 619 | 546 | `drop_in_place::<BolePool>` |
| 0x1c54dc0 | 187 | 180 | `drop_in_place::<Option<Option<(User, BoleUserState)>>>` |
| 0x1dac6e0 | 619 | 546 | `drop_in_place::<BolePool>` |
| 0x2ab1850 | 619 | 541 | `drop_in_place::<BolePool>` |
| 0x2c97580 | 619 | 541 | `drop_in_place::<BolePool>` |
| 0x2df7960 | 619 | 541 | `drop_in_place::<BolePool>` |
| 0x3026f50 | 619 | 543 | `drop_in_place::<BolePool>` |
| 0x34a4140 | 187 | 180 | `drop_in_place::<Option<Option<(User, BoleUserState)>>>` |
| 0x3d0a590 | 619 | 545 | `drop_in_place::<BolePool>` |
| 0x3f39ab0 | 619 | 544 | `drop_in_place::<BolePool>` |
| 0x4873230 | 619 | 546 | `drop_in_place::<BolePool>` |
| 0x4c2a480 | 187 | 180 | `drop_in_place::<Option<Option<(User, BoleUserState)>>>` |
| 0x4df49e0 | 619 | 546 | `drop_in_place::<BolePool>` |
| 0x5632700 | 619 | 557 | `drop_in_place::<BolePool>` |
| 0x5a4bc10 | 619 | 554 | `drop_in_place::<BolePool>` |

* In two independent clean builds (`offline.log`) every byte outside the recorded relocation fields is equal for
  all 15 functions, 7,989 bytes in complete unwind ranges. The relocation fields are not filled in; the raw-equal
  column is what the unlinked object happens to share with the target.
* Each 619-byte copy is called from a 1,379-byte drop that also drops `SpotClearinghouse` at +0x80 and the pool at
  +0x670, the `blp` offset of `Locus` (e.g. 0x18a9570 calls 0x189f080 on `rbx+0x670`), and from the `Locus` and
  `BolePool` readers (0x1ac8460, 0x1b1c130). The drop order is `r.u` (`L1Map<BoleToken, Reserve>`, 0xb8-byte rows
  without drop glue), `b.er` (`SeqMap<BoleToken, BackstopLiquidatorTokenParams>`, 0x30-byte buckets), then `u`
  (`L1Map<User, BoleUserState>`, 0x50-byte rows).
* The function owners table lists the 619-byte functions as `sysroot:core` copies of 0x3d0a590 and the 187-byte
  ones as `sysroot:alloc`; they are registered as `foundation` with dependency `rust-core` (compiler drop glue).

## Inference

* Field types of `BolePool` other than the three that own heap memory are not tested by these windows: drop glue
  only sees `r.u`, `b.er` and `u` and the layout of their rows.

## Negative control

Without the two walks (`offline.log`, last section) `drop_in_place::<BolePool>` is 386 bytes: it calls
`BTreeMap::drop` and `VecDeque::drop` out of line, and none of the 15 targets match.

## Replay

    python3 research/work-items/RE-001-node115-bole-pool-drops/replay.py --build BUILD
    python3 research/work-items/RE-001-node115-bole-pool-drops/replay.py --verify --rebuild BUILD
