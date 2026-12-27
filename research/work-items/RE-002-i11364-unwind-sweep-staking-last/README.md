# RE-002 #11364 / #3928: the last two unwind verdicts of the staking list, and four data objects

- Component: `staking` (part of #3928). No gate changes and no function is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: the [staking list](../RE-001-node115-staking-binary-inventory/README.md) had two functions without an unwind verdict and ten data addresses without a window.
  Both functions are matched since. What do the compiled objects of the matches give?

## Unwind records

| Function | Result | Compiled by |
| --- | --- | --- |
| `0x469fe90` | equal | [RE-001-node115-staking-link-confirm](../RE-001-node115-staking-link-confirm/README.md) |
| `0x3691520` | padding | [RE-001-node115-staking-l1-vote](../RE-001-node115-staking-l1-vote/README.md) |
| `0x25d9810`, `0x3c322c0` | equal | [RE-008-node115-agy-staking-batch1](../RE-008-node115-agy-staking-batch1/README.md), built a second time |

`padding`: our frame program has four zero bytes more at its end, because the function is the last one of its object and LLVM fills up that record to eight bytes
([why](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)). Range, program, CIE, personality, exception table and types are equal.

The two rows of the batch are here because the staking list cited a ledger for them that is not in this repository. A third such row, `0x1f9ad20`, is not built here: its verdict is that of
[RE-002-i11364-unwind-sweep-staking-list](../RE-002-i11364-unwind-sweep-staking-list/README.md), computed from the record bytes that its match packet keeps.

## Data objects

| Address | Bytes | What it is | Read by |
| --- | ---: | --- | --- |
| `0x4591c0` | 8 | constant 2/3 | `0x3691520` |
| `0x4592f0` | 8 | constant 604,800 (seconds of a week) | `0x3691520` |
| `0x79dcf8` | 104 | table that LLVM made of a `match` over 13 variants, 0.05 or 0.2 each | `0x3691520` |
| `0x5ed154` | 16 | jump table of four cells for the variants of the proposal category | `0x245b570` |

All 136 bytes are equal and get a data window. The object of `0x245b570` comes from the third harness: it compiles the same 247 bytes as the packet that registered the function.

**Six of the ten addresses stay without a window.** All six are texts. The harnesses that match the code spell them, and they were spelled from the node, so equal bytes show nothing more than the
spelling. They are not registered here. The first two texts were registered later, with that limit stated, in
[RE-001-i3928-staking-last-texts](../RE-001-i3928-staking-last-texts/README.md):

| Address | Text | Read by | State |
| --- | --- | --- | --- |
| `0x79d37c` | `l1_vote_tracker` | `0x3691520` | all 15 bytes equal in the object |
| `0x7db46e`, `0x7db47e`, `0x7db48b` | "Trading user must request before staking user", read in three pieces | `0x469fe90` | all 45 bytes equal in the object |
| `0x5d3f42`, `0x5d3f45` | `vas`, `qsf` | `0x1f9ad20` | object not built here; the match needs a replay of the LLVM backend |

## Method

[build.py](build.py) builds the three harnesses with the options of their packets (rustc 1.95.0, target x86_64-unknown-linux-gnu, offline). It takes the function that equals the node outside its
relocation fields, keeps its FDE, CIE and exception table as bytes ([compiled.jsonl](compiled.jsonl)), and follows its operands into the read-only sections of the object
([records.json](records.json), [data.bin](data.bin)). The node gives only the address of an object. Jump-table cells are placed as a linker does. [verify.py](verify.py) needs no build.

Limits: equal records and constants do not prove the source text. The numbers in the source of the vote (2/3, one week, 0.05, 0.2) were understood from the node's code.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log), with two builds in different folders; changed records are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only. No harness program and no node code was run.

```
python3 -B research/work-items/RE-002-i11364-unwind-sweep-staking-last/build.py
python3 -B research/work-items/RE-002-i11364-unwind-sweep-staking-last/verify.py
python3 tools/run_tests.py --only tests/test_unwind_sweep_staking_last_115.py
```
