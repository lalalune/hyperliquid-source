# RE-002 #11364 / #3928: unwind verdicts for nine functions of the staking list

- Component: `staking` (part of #3928). No gate changes and no function is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: the [staking list](../RE-001-node115-staking-binary-inventory/README.md) counts 834 functions. Eleven had no unwind verdict in a shared ledger.
  Do the compiled records of their matched bodies equal the node?

## Result

| Function | Result | Where the compiled record comes from |
| --- | --- | --- |
| `0x1f9ad20` | equal | FDE, CIE and exception table that [RE-002-node115-serde-l1-vote-stakes](../RE-002-node115-serde-l1-vote-stakes/README.md) keeps of its object |
| `0x25d9350` | equal | parsed frame that [RE-009-node115-abci-rmp-pairs](../RE-009-node115-abci-rmp-pairs/README.md) keeps of its object; no exception table |
| `0x25d9810`, `0x3c322c0` | equal | built again from the harness of [RE-008-node115-agy-staking-batch1](../RE-008-node115-agy-staking-batch1/README.md) |
| `0x51a9130` | equal | built again from [RE-005-i3912-registration-profile](../RE-005-i3912-registration-profile/README.md) |
| `0x2770770` | equal | copy that is matched with the compiled body of `0x51a9130` |
| `0x275c7a0`, `0x3690580` | equal | copies that are matched with the compiled body of `0x518c2b0`, whose record [the staking capture](../RE-002-i11364-staking-unwind-115/README.md) keeps |
| `0x55f3d50` | padding | copy of `0x2c68bb0`; the object has four end-of-object bytes that the node does not have |

[results.tsv](results.tsv) is read by `tools/unwind_registry.py`. Two functions stay without a verdict, because no source matches them yet: `0x3691520` and `0x469fe90`.

**Padding.** With `0x55f3d50`, 27 functions of the list have the result `padding`. In all 27 the four bytes stand on the side of the compiled object and not in the node, and everything else in
the record is equal: the harness compiles the function as the last one of its object, and LLVM pads that record to eight bytes
([why](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)). It says where a function sits in a harness object. It is not a difference of the function.

## Method

[verify.py](verify.py) builds each record again from the bytes named in [sources.tsv](sources.tsv) and compares its hash with that of the node: range, frame program, CIE, personality, exception table
and type entries. [compiled.jsonl](compiled.jsonl) keeps the three records that were built here with the recipes of
[RE-001-i3928-staking-list-data](../RE-001-i3928-staking-list-data/README.md) (rustc 1.95.0, target x86_64-unknown-linux-gnu). For a copy the script requires the exact-copy record, an equal body outside
the relocation fields and the hash of the compiled body; the record is that of the origin, since both rows rest on one compiled function.

Limits: an equal record does not prove the source text. For the copies of `0x518c2b0` and `0x2c68bb0` the origin's compiled record is kept as a 16-digit hash and not as bytes.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log); changed frame programs and hashes are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only.

```
python3 -B research/work-items/RE-002-i11364-unwind-sweep-staking-list/verify.py
python3 tools/run_tests.py --only tests/test_unwind_sweep_staking_list_115.py
```
