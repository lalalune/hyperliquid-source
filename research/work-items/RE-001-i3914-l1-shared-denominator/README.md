# RE-001 #3914: l1-shared function inventory against the owner table (partial)

- Component: l1-shared (issue 3914)
- Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim status: inventory and work list. It does not close the denominator and does not set total_function_windows.

## Method

build.py joins two inputs by function start address:

1. the live registry (tools/byte_progress.load_registry, offset-aligned node115 windows), and
2. RE-001-node115-function-owners/owners.tsv.gz, which gives every .eh_frame function an owner and the rule that decided it.

A function is in the inventory if the owner table names component:l1-shared or a live window registers it under l1-shared.
Each row gets one state. The owner table is a snapshot; moves made after it was built (see its moved-windows.tsv) show up
here as conflicts until it is regenerated. inventory.tsv and summary.json are the output at the commit in offline.log;
rerunning build.py on a later registry gives different numbers by design.

## Result

| State | Functions | Bytes |
| --- | ---: | ---: |
| proved-compared: owner proved l1-shared, window registered | 217 | 501,205 |
| proved-uncompared: owner proved l1-shared, no window | 37 | 214,871 |
| lead-compared: owner is a lead, window registered | 317 | 206,455 |
| lead-uncompared: owner is a lead, no window | 45 | 28,338 |
| owned-here-registered-elsewhere | 13 | 21,064 |
| registered-here-owned-elsewhere | 46 | 26,502 |
| registered-with-dependency-tag (not first-party credit) | 38 | 27,918 |

First-party bounds: lower 257 functions (719,001 B, owner proved);
upper 629 functions (971,933 B, proved plus leads);
open leads 372 functions (252,932 B).

Open leads by owner-table rule:

| Rule | Functions | Bytes |
| --- | ---: | ---: |
| registered-claim | 310 | 199,390 |
| callers-first-party | 34 | 17,432 |
| inventory | 11 | 12,022 |
| masked-twin | 4 | 2,964 |
| inlined-location | 1 | 1,811 |
| type-unsettled | 2 | 1,174 |

registered-claim means the only owner evidence is the registration itself; the owner table does not accept it as proof.
These 310 windows need a type, string, Location or caller argument before the denominator can be closed.

## What this does not show

- It does not prove the inventory is complete: functions the owner table gives to unknown (no rule) are outside it.
- The conflict rows are a review list, not verdicts. Each needs its own evidence before a move.

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-denominator/build.py --write
python3 tools/run_tests.py --only tests/test_l1_shared_i3914_denominator_115.py
```
