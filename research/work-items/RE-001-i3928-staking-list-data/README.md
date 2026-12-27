# RE-001 #3928: data objects that the functions of the staking list read

- Component: `staking` (part of #3928). No gate changes and no function is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: the functions of the [staking list](../RE-001-node115-staking-binary-inventory/README.md) refer to 1,726 data addresses (1,354 in `.rodata`, 364 in `.data.rel.ro`, 8 in `.data`).
  47 of them, all in `.rodata`, had no window. Which of them do the harnesses that matched the code give?

## Result

22 objects with 1,136 bytes are equal to the node and get a window ([records.json](records.json), bytes in [data.bin](data.bin)). They settle 37 of the 47 addresses.

| Objects | Count | Bytes | From |
| --- | ---: | ---: | --- |
| jump tables of the readers of Staking (2) and of CValidatorProfile (5) | 7 | 892 | staking-buffered-profile, staking-epoch-json, second-band |
| field names (`epoch_states`, `active_epoch`, `cur_epoch_state`, `cur_epoch`, `start_time`, `vas`, `qsf`) | 12 | 122 | staking-epoch-json, second-band, json-newtype-maps |
| the three error texts of a link request (`0x469fa60`) | 3 | 122 | action-dispatch logic matches, crate `ad_val_ref` |

**Left, 10 addresses:**

| Address | Read by | Why |
| --- | --- | --- |
| `0x4591c0` `0x4592f0` `0x79d37c` `0x79dcf8` | `0x3691520` | the function has no source yet |
| `0x7db46e` `0x7db47e` `0x7db48b` | `0x469fe90` | the function has no source yet |
| `0x5d3f42` `0x5d3f45` | `0x1f9ad20` | `vas` and `qsf` again. The match needs a replay of the LLVM backend with a changed module, which was not built here. The same texts at `0x7c3a9b` and `0x7c3a9e` are compared |
| `0x5ed154` | `0x245b570` | jump table of four entries. No object of the build here has it. [Its packet](../RE-010-i3912-direct-action-serializers/README.md) states that the table agrees |

The builds for `0x51a9130` and for the open writers were made for [the unwind verdicts](../RE-002-i11364-unwind-sweep-staking-list/README.md) and give no data window.

## Method

[recipes.tsv](recipes.tsv) names the committed harnesses with their own options; [recipes.py](recipes.py) builds them for x86-64 Linux with rustc 1.95.0 and compares every data object with the node.
No harness was written for the data. [register.py](register.py) applies the rules of [RE-002-node115-data-objects-rerun](../RE-002-node115-data-objects-rerun/README.md): the compiled bytes are equal,
matched code reaches the object, and no window holds a byte of it. Only objects that a listed function reads are kept. The owner of an object is the owner that the code reading it has on main at landing; the owner moves
of the staking list are separate.
On a macOS host [gsed.py](gsed.py) stands in for GNU sed; the allocator's C library is not built and none of its objects is used.

Limits: equal bytes do not prove the source text. A window here says that the bytes are those of a compiled object, not that every operand of the reading function is settled.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log); six kinds of changed input are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only. No harness program and no node code was run.

```
python3 -B research/work-items/RE-001-i3928-staking-list-data/verify.py
python3 tools/run_tests.py --only tests/test_staking_list_data_115.py
```

A new selection needs the builds: `recipes.py --build`, `recipes.py --capture`, `register.py --shards`.
