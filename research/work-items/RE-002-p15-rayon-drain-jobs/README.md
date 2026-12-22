# RE-002 #11389 · rayon bridge jobs over a drain producer in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component foundation, dependency `vendored-crates` (owner table: `crate:rayon_core` for all three).

## What this adds

This packet is the harness of `RE-002-node115-rayon-bridge-jobs` with one more parallel
iterator (`src/iters.rs`, `drains`): a `Vec<(&User, &Row<3>)>` moved into
`into_par_iter().filter_map(..).collect::<Vec<Tagged>>()`. Everything else is unchanged;
`census.py` differs only in its window prefix, shard and source-kind text, and the
crossbeam-deque 0.8.5 sources are read from the sibling packet.

Why this instance: the #115 bridge helper `0x3ec10b0` takes the producer as a slice
(pointer in r9, length on the stack) whose 16-byte items are passed by value to the
folder `0x3876b80` (two registers per item), plus a one-word consumer. The `run_inline`
caller `0x35c5dd0` therefore stores the two stack words with one `movups` into a reserved
call frame. The sibling harness only had `Range` and `&T` producers; its closest bodies
pushed the stack words (383 B against 385 B for `0x35c5dd0`) or had three scheduling
differences (`0x35ca720`). A drain producer of pairs gives the target shape.

## Result

`census.py --write` on two clean four-build runs (`build.sh`, codegen units 16, 4, 1, 64)
selects identical records. Each stored body is a complete compiled function equal to a
complete `.eh_frame` function of the target outside its four-byte relocation fields:

| Start | Bytes | Function | CGUs | Raw-equal | Callees equal to this build |
|---|---:|---|---:|---:|---:|
| `0x35c5dd0` | 385 | `_ZN10rayon_core3job25StackJob$LT$L$C$F$C$R$GT$10run_inline` | 64 | 339 | 1 of 10 |
| `0x35ca720` | 1253 | `_ZN10rayon_core4join12join_context28_$u7b$$u7b$closure$u7d$$u7d$` | 16 | 1148 | 9 of 19 |
| `0x371ba30` | 750 | `_ZN83_$LT$rayon_core..job..StackJob$LT$L$C$F$C$R$GT$$u20$as$u20$rayon_core..job..Job$GT$7execute` | 16 | 679 | 4 of 13 |

Totals from `census.json`: 3 functions, 2388 bytes, 2166 raw-equal bytes,
9 data fields checked by content (8 panic locations), 42 calls,
14 of them to a function equal to the one this build calls; 13 callees
without type parameters each lead to one address. The other call destinations are recorded, not proved.
All three windows were unregistered before this packet, and `overlaps.py` prints nothing.

## Limits

- Type arguments are layout-equivalent stand-ins (`User`, `Row<3>`, `Tagged`); the real
  item and row types of the #115 caller are not identified here.
- The first-party pieces of the same pipeline are not matched: helper `0x3ec10b0` (657 B,
  ours 662 B) and folder `0x3876b80` (441 B), which call the real filter closure `0x369d2c0`.

## Reproduce

```
bash research/work-items/RE-002-p15-rayon-drain-jobs/build.sh $TMPDIR/rdj; bash research/work-items/RE-002-p15-rayon-drain-jobs/build.sh $TMPDIR/rdjB
python3 research/work-items/RE-002-p15-rayon-drain-jobs/census.py --write $TMPDIR/rdj $TMPDIR/rdjB
python3 research/work-items/RE-002-p15-rayon-drain-jobs/census.py
python3 tools/run_tests.py --only tests/test_rayon_drain_jobs_p15_115.py
```

The commands and their output are in `offline.log`.
