# RE-002 #11389 · One (User, BookUserState) row of the order book, 0x1dc08c0 and 0x1dd3330 (partial)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing captured is run.

## Result

Two complete FDEs of 1,285 B each, `[0x1dc08c0, 0x1dc0dc5)` (`PerpMarket`) and `[0x1dd3330, 0x1dd3835)`
(`SpotMarket`), are serde_json 1.0.154 `SeqAccess<StrRead>::next_element_seed` for one `(User, BookUserState<M>)`
row. The build here reproduces their size, control flow and all 18 call targets, but **not every byte**: in both,
exactly one byte outside the relocation fields differs (+0x423, `lea rdi, [rsp+0x48]` here against
`lea rdi, [rsp+0x30]` in #115). 1,169 bytes lie outside relocations, 1,168 equal; 1,173 of 1,285 raw-equal before
placement ([offline.log](offline.log), two identical builds). Registered as `orderbook`, dependency
`vendored-crates`, in `research/byte-windows/vendored-p05-book-users.json`, labelled
`unmatched same-extent candidate`. This is a near miss, not a match.

## Method

The harness of [RE-011-i3917-bridge2-json-reader](../RE-011-i3917-bridge2-json-reader/README.md) is copied
to the same depth and built with its `units12` profile, with one file changed (`harness/l/src/book.rs`):

1. `UserStateSerde<M>` has `r: VecDeque<Oid>` and `U: Option<L1Map<Oid, UntriggeredOrder<M>>>`.
2. `BookUserState<M>` is `{ b: BTreeSet<BookOrderKey>, r: VecDeque<Oid>, u: L1Map<Oid, UntriggeredOrder<M>> }`
   with `serde(from = "UserStateSerde<M>")`; the `From` impl collects the trigger orders into the untriggered map.

[replay.py](replay.py) uses the matcher of RE-002-node115-elf-json-struct-readers. Because that matcher accepts only
bodies equal outside relocations, it is run on a copy of the body whose one differing byte is taken from #115, only to
resolve the call and data fields; the differing byte is required to be exactly +0x423 and is written to
`records.json` (`mismatch_outside`). `bodies.bin` holds the compiled bytes unchanged.

## Observations

- Callees resolved (Perp / Spot): the `UserStateSerde` readers 0x1ea4410 / 0x1f3ff10 (registered by
  RE-002-node115-vendored-p05-user-state-json), `From<UserStateSerde>` 0x2399bb0 / 0x2399cf0, `User` reader
  0x1e3e180, end_seq 0x1d77cf0, `Result<(User, BookUserState)>` drop 0x1da1ce0 / 0x1da1d40, error-path drop
  0x1d944c0 / 0x1d94590.
- The differing byte is the argument of that error-path drop. Here it is `drop_in_place<BookUserState<M>>` on the
  value at offset 0x18 of the row (the `(User, BookUserState)` glue is inlined). In #115, 0x1d944c0 is called with the
  row itself: it drops fields at +0x18 (VecDeque), +0x38 (L1Map) and +0x58 (BTreeSet), so it is the row glue with
  the `BookUserState` glue inlined into it. Its only direct callers in #115 are 0x1dc08c0 and a tail jump from 0x1da1ce0.
- The registry has ten 209-byte bodies of that shape (Perp/Spot pairs at 0x187b3e0, 0x1d944c0, 0x22fadc0, 0x3002e80,
  0x3d828b0); no out-of-line `BookUserState` glue was found.
- Controls in offline.log: without the `BookUserState` drivers of `run()`, and with only the `Option` drivers, the
  function is 1,226 B (the `BookUserState::deserialize` call is no longer inlined); with only the plain drivers it
  is 1,285 B with the same one differing byte.

## Inferences

- In #115 the unit holding these functions has no direct user of `drop_in_place<BookUserState<M>>` other than the row
  glue, so it is inlined there. In this harness the drivers (`from_trait::<BookUserState>`) and the `visit_map` of
  L1Map (`next_value_seed::<BookUserState>`) are such users in the same unit. In #115 the `visit_map` of this map
  (0x279c540) calls a row glue copy (0x22fae90) instead. Not established: which source shape gives that.

## Assumptions and limits

The harness types beyond `BookUserState` and `UserStateSerde` are the RE-011 stand-ins. Relocation operands are read
from #115 and checked; nothing is linked. Only the two functions above are registered; other functions of this
build get no credit here. LSDAs are not compared. No gate change.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-vendored-p05-book-users
for d in work/p05-bu-a work/p05-bu-b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/replay.py" work/p05-bu-a work/p05-bu-b
python3 -B "$p/register.py"
bash "$p/build.sh" work/p05-bu-none none && python3 -B "$p/replay.py" --size work/p05-bu-none
python3 -B -m unittest -v tests/test_vendored_p05_book_users_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
