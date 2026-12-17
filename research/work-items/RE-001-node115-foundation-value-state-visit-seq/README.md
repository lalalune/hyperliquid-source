# RE-001 #115: `ValueState` read from a byte string

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

`ValueState<A, B, S>` holds the two vote maps of one value in the signature trackers. Its derived
`Visitor::visit_seq` over a byte string (`SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`) has 18 copies in #115.
Two (563 bytes, `<CValidator, CValidator, ()>`) were already registered. The other 16 are 688 bytes long.

## Result

**16 new windows, 11,008 bytes. 9,920 bytes outside relocation fields agree, 9,992 are equal without filling any field.**

| Copies | Bytes each | Type parameters that compile to this code |
| ---: | ---: | --- |
| 6 | 688 | `<Validator, NoVoter, Signature>` |
| 10 | 688 | `<H160, NoVoter, Time>`, `<Validator, CValidator, ()>`, `<Validator, NoVoter, ()>` (not told apart) |

All 16 refer to the text `struct ValueState with 2 elements` themselves. They are attributed to consensus, like the other
tracker records. [replay.py](replay.py) runs over the same 211 starting addresses as the
[first packet](../RE-001-node115-foundation-bytes-visit-seq/) and matches 83 functions, 57,771 bytes. 67 of them already have a
window from other packets ([list](registered-elsewhere.txt)) and get no second window.

## What made the difference

The 688-byte copies inline `<BTreeMap as Drop>::drop` for the first map on the error path, and call
`btree::map::IntoIter::dying_next` from there. In #115 that `dying_next` has 54 and 63 callers. In the harness of
[RE-001-node115-foundation-bytes-visit-seq-cgu](../RE-001-node115-foundation-bytes-visit-seq-cgu/) its only caller was
`BTreeMap::drop`, so LLVM put `dying_next` into the drop instead and kept the drop out of line (562 or 563 bytes).

This harness adds one owner of rows to the map type, `L1Map::into_rows` (a ring is turned into a `Vec`, a tree is consumed
with `into_iter`), and calls it for `L1Map<Validator, ()>`, `<Validator, Signature>`, `<H160, Time>` and
`<CValidator, Signature>`. That is the only change against that harness. The node has its own code that consumes these maps.
This is a stand-in for it, not a reconstruction of it.

## Limits

* The `dying_next` that each window calls does not have the body of the compiled one; only the call is checked
  ([records.json](records.json), `"equal": false`).
* Three type parameter sets give the same code for 10 copies. Which copy belongs to which is not settled.
* `overlaps.py` prints one pair that predates this packet (`dep-rust-core-drop-glue` and `storage-a-tracker-owner` at
  `0x2c904b0`, already on origin/main at 1f0f5564ca). None of the windows here is involved.

## Reproduce

```
bash build.sh WORK/a 16
bash build.sh WORK/b 16
python3 -B replay.py --write WORK/a WORK/b
python3 -B replay.py
python3 -B register.py
python3 -B -m unittest tests/test_foundation_value_state_visit_seq_115.py
```

[offline.log](offline.log) has the full output. Two builds in different directories gave the same models.
