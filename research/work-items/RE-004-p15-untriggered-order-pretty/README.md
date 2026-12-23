# RE-004 · pretty-JSON UntriggeredOrder writers 0x38d0970 and 0x38d1250 (p15, #11389)

Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only. Component `orderbook`
(the owner of the book types in [RE-004-i3908-p02g-order-core-pretty](../RE-004-i3908-p02g-order-core-pretty/README.md));
found on the vendored-crates p15 part list, where it was allocated by address.

## Result

Two complete `.text` FDEs of 2,263 bytes each (4,526 bytes), newly registered. Both equal the rebuild in every
byte outside relocation fields (`offline.log`). The census of `check.py` compares the compiled body with every
node FDE of the same size and finds exactly these two. Relocation fields stay masked.

| ELF VA | Only caller | Parent |
| --- | --- | --- |
| 0x38d0970 | call at 0x4628f7d | pair-store `collect_seq` 0x4628bc0 (`node115-i3929-psj-4628bc0`) |
| 0x38d1250 | call at 0x46197bd | pair-store `collect_seq` 0x4619400 (`node115-i3929-psj-4619400`) |

## Observations (target)

- Pretty-JSON writer of an externally tagged enum. Arm `s` writes its value with the TriggerOrder writer
  0x449ca10. Arm `t` writes a map with keys `a`, `b`, `c` and `r` in place: `c` calls the OrderCore writer
  0x449b660 and `r` the Retracement writer 0x38cb230 (RE-009-i3923-orderbook-retracement-json-115 lists
  0x38d0970 and 0x38d1250 among the callers of that writer).
- In other regions the node calls TrailingStopOrder out of line (0x5a1f310, 0x5a1fda0 from the
  UntriggeredOrder writers 0x5918650, 0x5918c50). In the crate behind 0x38d0970 it is inlined.

## Source and the one change

`check.py` copies the trading-state harness of RE-004-i3908-p02g-order-core-pretty, points its relative paths at
the checkout and removes two lines from `l/src/book.rs`:

```
    all::<TrailingStopOrder<PerpMarket>>();
    all::<TrailingStopOrder<SpotMarket>>();
```

TrailingStopOrder is then serialized only inside `UntriggeredOrder` (`t` arm), so LLVM inlines it. Everything
else is the committed harness, built with its own release profile. The unchanged harness gives
UntriggeredOrder instances of 225 to 1,529 bytes and none of 2,263 (negative control in `offline.log`).

```sh
python3 -B research/work-items/RE-004-p15-untriggered-order-pretty/check.py --out $TMPDIR/uop
python3 tools/run_tests.py --only tests/test_p15_untriggered_order_pretty_115.py
```

## Limits

- `UntriggeredOrder`, `TrailingStopOrder`, `TriggerOrder` and the market types are the names of the earlier
  model. The match shows the code shape, not the names.
- The compiled PerpMarket and SpotMarket instances give the same body, so the windows do not say which
  market each serves.
- No gate changes.
