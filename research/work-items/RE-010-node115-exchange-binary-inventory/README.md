# RE-010 #3919: function list of exchange, decided from the binary

- Component: `exchange` (part of #3919). No gate changes, no window moves and nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. The binary is read as data and never run.
- Question: which functions make up exchange if the list is not taken from the registry, and what does the identity bar still miss for them?
- Rules: [ownership rules](../RE-001-node115-ownership-rules/rules.md) (R1 to R7, T1 to T4). The scan of the 135,313 functions and the reference reader
  are those of the [l1-shared inventory](../RE-001-node115-l1-shared-binary-inventory/README.md); the operand audit is that of the
  [five components](../RE-001-node115-five-operand-audit/README.md).
- Registry state: main `d1706b722a` of 2026-12-26. Other work lands windows; the state columns change then.

## Result

| Listed for exchange | Functions | Bytes |
| --- | ---: | ---: |
| **All** | **1,176** | **2,783,780** |
| strong evidence in the body | 398 | 1,446,527 |
| probable evidence | 275 | 765,380 |
| weak: registered under exchange, the body shows no owner (`held`) | 503 | 571,873 |
| | | |
| raw-equal | 1,088 | 2,135,371 |
| equal outside relocation fields | 30 | 101,269 |
| registered, but not equal | 3 | 1,163 |
| no window | 55 | 545,977 |

The registration alone is why 503 functions are on the list. They are kept so that nothing drops out unseen, and counted apart.

**Not counted:** 237 functions (757,248 B) without a window have only a lead to exchange (callers, place, order), which rules R5 and R6 do not accept
([undecided.tsv](undecided.tsv); another 24 only use an owned function). The [earlier list](../RE-010-i3919-exchange-owned-inventory/README.md) counts 1,337 functions
because its rules 12, 13 and 16 accept callers. The gate cannot be reviewed before these are settled: either this list grows or they get another owner.

Two of them, `0x3694d30` (403 B) and `0x3695200` (680 B), are not new work: their windows are in `RE-009-node115-i3923-pair-a/windows.json`, which was listed in
the registry at `6260c1abdc` and is not listed any more at `03ec867da0` or later. They are open here because the registry does not hold them.

## The identity bar

| Point | Measured | Open |
| --- | ---: | --- |
| Functions | 1,176 | 58 without a match, 547,140 B ([open.tsv](open.tsv)); the largest is `0x3efb050`, 77,663 B |
| Relocation fields that a matching window leaves open ([fields.tsv](fields.tsv)) | 1,750 | in 30 functions. Every destination can be read from #115; 11 reach data without a window |
| Fields that reach code, with the compiled symbol on record ([callees.tsv](callees.tsv)) | 24,972 | 15,777 without one, in 663 functions: nothing on main says which function our object called |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 4,972 | 193 without a window, 1 unequal; 1,748 equal only outside relocation fields |
| Functions only taken by address | 23 | 1 without a window |
| `.rodata` addresses ([data.tsv](data.tsv)) | 2,591 | 409 outside every registered data window |
| `.data.rel.ro` addresses ([data.tsv](data.tsv)) | 586 | 18 outside every registered data window |
| `.data` addresses ([data.tsv](data.tsv)) | 13 | 2 outside every registered data window |
| Unwind record and exception table ([unwind.tsv](unwind.tsv)) | 1,176 | 166 without a verdict (58 of them have no match either), 7 differ in padding |
| Content of data operands ([operands.tsv.xz](operands.tsv.xz)) | 11,967 | 5,690 not recorded in 683 windows, 131 never compiled, 310 with another path or line ([operands-open.tsv](operands-open.tsv)) |
| Windows that carry the body of another window ([reuse.tsv](reuse.tsv)) | 134 | 47 where a text or callee disagrees or nothing but the shape speaks for it |
| Calls and jumps through a register or table | 1,741 | no static target; not resolved |

No recorded operand content differs from #115 beyond a path or line. `Not recorded` is open, not a pass: no packet kept what the compiled object held there.
`Never compiled` are the 131 visitor bodies whose harness has a placeholder of the same length in place of the type name.
A packet filled the relocation fields of 1,060 windows with destinations read from #115; raw-equal therefore does not prove the operands. That is what the two operand rows measure.

## Owner changes that the evidence asks for

This packet makes none; [moves.tsv](moves.tsv) has rule, strength and evidence of each. Weak rows never ask for one.

| Main -> evidence | Functions | Bytes |
| --- | ---: | ---: |
| abci -> exchange | 3 | 4,321 |
| action-wire -> exchange | 16 | 2,969 |
| assets -> exchange | 15 | 40,858 |
| consensus -> exchange | 6 | 19,494 |
| dex-registry -> exchange | 3 | 5,737 |
| exchange -> action-wire | 61 | 112,441 |
| exchange -> assets | 7 | 2,793 |
| exchange -> dex-registry | 6 | 3,285 |
| exchange -> fees | 3 | 75 |
| exchange -> foundation | 13 | 14,207 |
| exchange -> foundation/rust-core | 66 | 17,251 |
| exchange -> foundation/vendored-crates | 4 | 1,094 |
| exchange -> orderbook | 17 | 70,656 |
| exchange -> risk | 10 | 52,839 |
| exchange/vendored-crates -> exchange | 1 | 2,427 |
| foundation -> exchange | 18 | 42,716 |
| foundation/vendored-crates -> exchange | 19 | 80,717 |
| node-runtime -> exchange | 25 | 32,287 |
| orderbook -> exchange | 3 | 75 |
| risk -> exchange | 2 | 1,440 |
| staking -> exchange | 13 | 3,740 |

## How a function is decided

`exchange_inventory.py` takes the first that applies: the answer of the shared rules; types named in the derive text (R1); own first-party Locations, without the
lines that travel by inlining (R5a); rules of the earlier list that rest on the body; the whole field set of one type; the name of a type passed on; else `held` or `undecided`.
Field sets come from functions whose derive text names one type; five sets are written by hand, with their source beside them. [registered-near.tsv](registered-near.tsv) keeps the
owners outside the list that the decision needs, so `--check` does not read the registry.

## Observed, inferred, open

- Observed: extents, call edges, texts, Locations, references, verdicts of committed comparisons.
- Inferred: ownership. `probable` rows can move when a type gets another owner. A field set can be shared by two types; then the row says so.
- Not measured: whether every filled field sits on an operand of its relocation type (the relocation engine was not run for this list), targets of indirect calls, runtime behaviour.

## Reproduce

```sh
cd research/work-items/RE-010-node115-exchange-binary-inventory
python3 -B exchange_inventory.py --write && python3 -B audit.py --write && python3 -B bar.py --write   # read the registry of the checkout
python3 -B exchange_inventory.py --check && python3 -B bar.py --check && python3 -B audit.py --check
python3 -B exchange_inventory.py --live    # what the registry changed since
cd ../../.. && python3 -B tools/run_tests.py --only tests/test_exchange_binary_inventory_115.py
```

Output of the checks: [offline.log](offline.log). New code is MIT.
