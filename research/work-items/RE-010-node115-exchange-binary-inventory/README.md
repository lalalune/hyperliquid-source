# RE-010 #3919: function list of exchange, decided from the binary

- Component: `exchange` (part of #3919). No gate changes, no window moves and nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. The binary is read as data and never run.
- Question: which functions make up exchange if the list is not taken from the registry, and what does the identity bar still miss for them?
- Rules: [ownership rules](../RE-001-node115-ownership-rules/rules.md) (R1 to R7, T1 to T4). The scan of the 135,313 functions and the reference reader
  are those of the [l1-shared inventory](../RE-001-node115-l1-shared-binary-inventory/README.md); the operand audit is that of the
  [five components](../RE-001-node115-five-operand-audit/README.md).
- Registry state: main `e9282f2257` of 2026-12-26. Other work lands windows; the state columns change then.
- Reviewed once by a second reader on 2026-12-26; what that changed is under [Review](#review).

## Result

| Listed for exchange | Functions | Bytes |
| --- | ---: | ---: |
| **All** | **1,412** | **3,403,392** |
| strong evidence in the body | 433 | 1,472,558 |
| probable evidence | 484 | 1,357,369 |
| weak: registered under exchange, the body shows no owner (`held`) | 495 | 573,465 |
| | | |
| raw-equal | 1,216 | 2,268,321 |
| equal outside relocation fields | 45 | 119,002 |
| registered, but not equal | 0 | 0 |
| no window; one of them, `0x55c86c0`, has a registered body of another length | 151 | 1,016,069 |

The registration alone is why 495 functions are on the list. They are kept so that nothing drops out unseen, and counted apart.

**Not counted:** 178 functions (464,019 B) without a window have only a lead to exchange (callers, place, order), which rules R5 and R6 do not accept
([undecided.tsv](undecided.tsv); another 35 only use an owned function). The [earlier list](../RE-010-i3919-exchange-owned-inventory/README.md) counts 1,337 functions
because its rules 12, 13 and 16 accept callers. The gate cannot be reviewed before these are settled: either this list grows or they get another owner.

Two of them, `0x3694d30` (403 B) and `0x3695200` (680 B), are not new work: their windows are in `RE-009-node115-i3923-pair-a/windows.json`, which was listed in
the registry at `6260c1abdc` and is not listed any more at `03ec867da0` or later. They are open here because the registry does not hold them.

## The identity bar

| Point | Measured | Open |
| --- | ---: | --- |
| Functions | 1,412 | 151 without a match, 1,016,069 B ([open.tsv](open.tsv)); the largest is `0x3efb050`, 77,663 B |
| Relocation fields that a matching window leaves open ([fields.tsv](fields.tsv)) | 1,972 | in 45 functions. Every destination can be read from #115; 21 reach code or data without a window |
| Fields that reach code, with the compiled symbol on record ([callees.tsv](callees.tsv)) | 26,959 | 17,170 without one, in 761 functions: nothing on main says which function our object called |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 5,806 | 259 without a window, 0 unequal; 1,939 equal only outside relocation fields |
| Functions only taken by address | 27 | 2 without a window |
| `.rodata` addresses ([data.tsv](data.tsv)) | 2,936 | 604 outside every registered data window |
| `.data.rel.ro` addresses ([data.tsv](data.tsv)) | 632 | 21 outside every registered data window |
| `.data` addresses ([data.tsv](data.tsv)) | 16 | 5 outside every registered data window |
| Unwind record and exception table ([unwind.tsv](unwind.tsv)) | 1,412 | 281 without a verdict (151 of them have no match either), 11 differ in padding |
| Content of data operands ([operands.tsv.xz](operands.tsv.xz)) | 12,778 | 6,234 not recorded in 780 windows, 131 never compiled, 347 with another path or line ([operands-open.tsv](operands-open.tsv)) |
| Windows that carry the body of another window ([reuse.tsv](reuse.tsv)) | 153 | 54 where a text or callee disagrees or nothing but the shape speaks for it |
| Calls and jumps through a register or table | 2,157 | no static target; not resolved |

No recorded operand content differs from #115 beyond a path or line. `Not recorded` is open, not a pass: no packet kept what the compiled object held there.
`Never compiled` are the 131 visitor bodies whose harness has a placeholder of the same length in place of the type name.
A packet filled the relocation fields of 1,184 windows with destinations read from #115; raw-equal therefore does not prove the operands. That is what the two operand rows measure.

## Review

The first version of this list (`72b59d444c`) had 1,176 functions. A second program that shares no code with this packet reads the rows from the shards of the
commit, compares each body with the ELF and decodes the operands again. It gives the same function states for both versions, and for this one the same number of open relocation fields,
the same call targets without a window and the same data addresses outside a window.
Reading 50 listed functions and 46 neighbours, and comparing with the lists of the other components, showed three mistakes in who is counted:

- **Too narrow.** Field names of an exchange type counted only for functions registered under exchange or not at all. Rule R1 says that the owner on main does not matter. 74 writers and
  readers of `Annotation`, `Hint`, `GasAuction`, `ReserveLegState`, `GossipPriorityGasAuction`, `PriorityRateDelayParams`, `PriorityTracker`, `Template`, `UserAbstraction`, `ExchangeMisc`,
  `SettledOutcomeHistory`, `OutcomeTracker`, `BolePool` and `Exchange` stand under other components and are listed now, and six more that pass the name `Share` or write the two fields of `UserTokenLegState`.
  The assets list had already handed 16 of these 80 to exchange, so nobody counted them. The orderbook list still holds 10 of them as weak.
- **Receivers.** The assets list follows the state `Exchange` through the call graph and tests each argument in the binary (its `state.tsv`). Rule R4 gives 164 functions whose receiver is that state
  to exchange, probable: 97 of them have no window, 67 are registered under another component. Before, most of them were undecided here or on no list. Left out: three that action-dispatch counts
  (`0x2bed270` `0x54e2920` `0x54e3030`) and four that the ownership rules decided one by one (`0x54a53c0` `0x54a6000` `0x2c61630` `0x2c61b30`).
- **Counted twice.** 14 functions held here only by their registration are counted, with evidence, by the lists of assets (6), orderbook (7) and action-dispatch (1). They are out.

[review.tsv](review.tsv) has these single answers, the functions that hold names of an exchange type inside another outer type, and 17 functions without a window that
other lists hand to exchange on a lead; those are undecided here. The foundation list hands over 71 more registered functions because every way up the call graph meets an exchange type first. That is caller evidence (R6),
so they are not counted here, and at present no list counts them.

## Owner changes that the evidence asks for

This packet makes none; [moves.tsv](moves.tsv) has rule, strength and evidence of each. Weak rows never ask for one.

| Main -> evidence | Functions | Bytes |
| --- | ---: | ---: |
| abci -> exchange | 8 | 11,451 |
| action-wire -> exchange | 20 | 6,173 |
| assets -> exchange | 100 | 108,788 |
| consensus -> exchange | 6 | 19,494 |
| dex-registry -> exchange | 34 | 46,527 |
| exchange -> action-dispatch | 1 | 745 |
| exchange -> action-wire | 61 | 112,441 |
| exchange -> assets | 13 | 4,233 |
| exchange -> dex-registry | 6 | 3,285 |
| exchange -> fees | 3 | 75 |
| exchange -> foundation | 13 | 14,207 |
| exchange -> foundation/rust-core | 66 | 17,251 |
| exchange -> foundation/vendored-crates | 4 | 1,094 |
| exchange -> orderbook | 24 | 71,631 |
| exchange -> risk | 10 | 52,839 |
| exchange/vendored-crates -> exchange | 1 | 2,427 |
| foundation -> exchange | 18 | 42,716 |
| foundation/vendored-crates -> exchange | 25 | 92,519 |
| node-runtime -> exchange | 26 | 32,713 |
| orderbook -> exchange | 13 | 7,727 |
| risk -> exchange | 7 | 8,654 |
| staking -> exchange | 13 | 3,740 |

## How a function is decided

`exchange_inventory.py` takes the first that applies: [review.tsv](review.tsv), except its weak rows; the answer of the shared rules; types named in the derive text (R1); own first-party Locations, without the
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
