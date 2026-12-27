# RE-001 #3928: two texts that matched functions of staking read

- Component: `staking` (part of #3928). No gate changes and no function is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: six addresses that the [staking list](../RE-001-node115-staking-binary-inventory/README.md) reads had no data window. Which of them can get one from the objects of the matches?

## Result

| Object | Bytes | Text | Read by | Literal in |
| --- | ---: | --- | --- | --- |
| `0x79d37c` | 15 | `l1_vote_tracker` | `0x3691520` | [tracker.rs](../RE-001-node115-staking-l1-vote/harness/src/tracker.rs) of the match |
| `0x7db46e` | 45 | `Trading user must request before staking user` | `0x469fe90`, in three pieces (`0x7db46e`, `0x7db47e`, `0x7db48b`) | [tracker.rs](../RE-001-node115-staking-link-confirm/harness/tracker.rs) of the match |

Both objects are equal to the node and get a window. They settle four of the six addresses.

**The wording was read from #115 and not predicted.** Our source has the two texts as ordinary literals, and it has them because they stand in the node. So the windows show that the compiler places these
literals where the matched code reads them and with this length. They are no independent evidence for the words. By the ruling of the coordinator of 2026-12-26 such a text may be registered, as in
[RE-001-i3928-staking-list-data](../RE-001-i3928-staking-list-data/README.md); bytes copied from the node or a table of spelled offsets may not.

**Two addresses stay open:** `0x5d3f42` `vas` and `0x5d3f45` `qsf`, read by `0x1f9ad20`. [Its match](../RE-002-node115-serde-l1-vote-stakes/README.md) needs the whole decoder profile of the state types
and a second run of the LLVM backend, with LLVM's C headers. That is no small build, and it was not made here. That packet records that both compiled texts equal the node, but it does not keep the objects.

## Method

[build.py](build.py) builds the two harnesses with the options of their packets (rustc 1.95.0, target x86_64-unknown-linux-gnu, offline), takes the function that equals the node outside its relocation
fields, and follows its operand to the object: the relocation names the compiled section, the operand of the node gives the address. Nothing is searched by content.
[records.json](records.json) and [data.bin](data.bin) hold the result. [verify.py](verify.py) needs no build.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log); changed records and shortened texts are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only. No harness program and no node code was run.

```
python3 -B research/work-items/RE-001-i3928-staking-last-texts/build.py
python3 -B research/work-items/RE-001-i3928-staking-last-texts/verify.py
python3 tools/run_tests.py --only tests/test_staking_last_texts_115.py
```
