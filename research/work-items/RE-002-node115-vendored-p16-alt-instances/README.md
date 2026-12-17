# Part 16 serde_json instances rebuilt from the recovered trading-state types

This packet rebuilds 11 functions (9,911 bytes) from part 16 of the vendored-crates list for node 115.
Each one has the same length as its complete #115 unwind range and the same bytes outside relocations.
That holds for this build. All 11 are serde_json generic code instantiated over first-party types,
so they are registered under `foundation` with the dependency tag `vendored-crates` and earn no first-party credit.

| #115 | bytes | function |
|---|---:|---|
| 0x3f4e580, 0x3f54f90 | 1,010 each | `SeqAccess::next_element_seed` for `(Oid, UntriggeredOrder<_>)` |
| 0x3f60f20, 0x3f6ae40 | 997 each | `SeqAccess::next_element_seed` for `(Oid, TriggerOrder<_>)` |
| 0x3fbc830, 0x3fbdea0, 0x3fc6b20, 0x3fcf980 | 868 each | `deserialize_seq` with the `VecDeque` visitor |
| 0x3fc2f60 | 875 | `deserialize_seq` with the `SeqMap<User, UserData>` pairs visitor |
| 0x3fc3510 | 776 | `deserialize_seq` with the pairs visitor for `SeqMap<BoleToken, WideTokenParams>` |
| 0x3fd0ce0 | 774 | `deserialize_seq` with the pairs visitor for `SeqMap<Perp, PerpData>` |

The type arguments named here are the ones in the harness. The #115 code at 0x3fbc830, 0x3fc6b20 and
0x3fcf980 is the same as the code at 0x3fbdea0, so these bytes alone do not show the element type in #115.

## Method

* `harness/` is a copy of `RE-010-alt-trading-state-json-decoders/harness` with three changes:
  * `book.rs`: `OrderCore` gets one more word, `#[serde(skip)] extra: u64`. In the #115 pair readers,
    the order copies are 8 bytes larger than the recovered type. Without that word the four pair
    readers come out 0.90 similar, and with it they are byte-equal. What the word holds in #115 is not known.
  * `p16.rs`: a `SettledOutcomeHistory` record (`sots`, `sotq`, `sqts` as `SeqMap`s, `sqp`, `sqpq` as
    `VecDeque<u64>`), read through `use_it`. The struct reader for this record (0x4032e70, 10,706 bytes)
    still does not match (0.88 similar). Before this record was added, the `VecDeque<u64>` readers and the
    `SeqMap<User, UserData>` reader were not byte-equal; with it they are. This packet does not explain why.
    `p16.rs` also adds `WideTokenParams`, which is `BackstopLiquidatorTokenParams` plus 48 bytes of skipped words.
    The #115 map at 0x3fc3510 frees 96-byte entries, but the recovered type gives 48. Widening the recovered type
    in place made the `(BoleToken, BackstopLiquidatorTokenParams)` pair reader 0x3f72040 worse (0.90 to 0.76),
    so this map value is modelled as a separate type. What the extra bytes hold is not known.
  * `book.rs`: `PerpData` gets 20 more skipped words. The #115 map at 0x3fd0ce0 frees 232-byte entries,
    but the recovered type gives 72. What those words hold is not known.
* `census.py` is a copy of the comparison, operand check and attribution from RE-010. `select.py` keeps
  only the addresses in `functions.txt`, which is the part 16 list. One candidate was already registered
  by the `RE-002-node115-vendored-p16-json-readers` packet and is not counted again.

## Reproduce

```
bash build.sh $TMPDIR/pk-alt
python3 select.py --write $TMPDIR/pk-alt/release/deps
python3 select.py --verify --rebuild $TMPDIR/pk-alt/release/deps
python3 select.py --register
```

A build takes about 90 seconds. `offline.log` is the raw log of the first three steps. Without `--rebuild`,
`--verify` rechecks the saved bodies against #115 and checks that flipping one unmasked byte makes the comparison fail.

## Open

These near misses from the same harness are not included and are left for later:
* the CValidatorAction struct-variant readers (0x3f9da00, 0x3f9f670, 0x3fa3970, 0x3f98550);
* the `SeqMap<User, _>` pair readers 0x3fc5570, 0x3fc9530 and 0x3fc6000, with 120-, 112- and 256-byte entries in #115.
  The `UserCloidTracker` instance is 0.97 similar with 160-byte entries. Value types of the right size
  (one map plus skipped words) came out at 0.82 at best, so these readers are left open;
* the readers shaped like `Vec<RegisterTemplateArgs>`, which use five other strides;
* `(User, Vote)` at 0x3f61720.

For the `Register` struct-variant reader 0x3f9da00 (0.973), three variants made no difference: no `deny_unknown_fields`,
`initial_wei: u64`, and `initial_wei` placed before `unjailed`. What remains differs in the landing pads and in one error slot.
