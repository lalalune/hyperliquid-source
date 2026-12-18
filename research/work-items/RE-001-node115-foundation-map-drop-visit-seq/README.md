# RE-001 #115: byte-string visit_seq functions that inline map drops

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Derived `Visitor::visit_seq` over a byte string (`SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`), as in
[RE-001-node115-foundation-value-state-visit-seq](../RE-001-node115-foundation-value-state-visit-seq/). There the
`ValueState` copies only matched once `btree::map::IntoIter::dying_next` had more callers than `BTreeMap::drop`. This packet does
the same for five more map types and gets four more structs.

## Result

**12 new windows, 17,690 bytes. 16,330 bytes outside relocation fields agree, 16,413 are equal without filling any field.**

| Struct | Copies | Bytes each | Type parameters that compile to this code | Component |
| --- | ---: | ---: | --- | --- |
| `Level` | 4 | 1,612 | `<PerpMarket>`, `<SpotMarket>` (not told apart) | orderbook |
| `EpochTracker` | 3 | 1,280 | `<CValidatorStakes>` | staking |
| `TokenGenesis` | 3 | 1,034 | | assets |
| `HashSignatureTracker` | 2 | 2,150 | `<AbciDigest>`, `<L1Hash>` (not told apart) | consensus |

All 12 refer to the text `struct NAME with N elements` themselves. [replay.py](replay.py) runs over the same 211 starting
addresses as the [first packet](../RE-001-node115-foundation-bytes-visit-seq/) and matches 112 functions, 87,850 bytes. 100 of
them already have a window from other packets, including the earlier packets of this lane ([list](registered-elsewhere.txt)),
and get no second window.

## Harness change

Against the ValueState packet, `exercise_all` also turns `L1Map<Token, Wei>`, `L1Map<PriorityKey, BookOrderKey>`,
`L1Map<u64, HeightTime>`, `L1Map<CValidator, Stake>` and a `BTreeSet<CValidator>` into rows. Each gets a `dying_next` with
more than one caller, so its `BTreeMap::drop` is small enough to be inlined where the struct reader drops a map that it
already read. In #115 these drops are inlined the same way. The added calls stand in for the code of the node that consumes
these maps. They are not a reconstruction of that code.

## Limits

* The `dying_next` functions and some `drop_in_place` functions called by the windows do not have the body of the compiled
  ones. Only the calls are checked ([records.json](records.json), `"equal": false`).
* `EpochTracker<CValidatorStakes>` at `0x183a8b0` (1,442 bytes) still differs and is not registered.
* Market type parameters are not told apart. The code is the same.

## Reproduce

```
bash build.sh WORK/a 16
bash build.sh WORK/b 16
python3 -B replay.py --write WORK/a WORK/b
python3 -B replay.py
python3 -B register.py
python3 -B -m unittest tests/test_foundation_map_drop_visit_seq_115.py
```

[offline.log](offline.log) has the full output. Two builds in different directories gave the same models.
