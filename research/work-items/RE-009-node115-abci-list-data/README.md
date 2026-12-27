# RE-009 #3923: data objects that the functions of the abci list read

- Component: `abci` (part of #3923). No gate changes and no function is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: the functions of the [abci list](../RE-009-node115-abci-binary-inventory/README.md) refer to 2,781 data addresses; on main at `9fcde3dbc9` 216 of them
  had no data window (193 in `.rodata`, 22 in `.data.rel.ro`, 1 in `.data`). Which of them do the builds that matched the code give?

## Result

98 objects with 2,513 bytes are equal to the node and get a window ([records.json](records.json), bytes in [data.bin](data.bin), counts in [results.json](results.json)).
They settle 99 of the 216 addresses.

[left.tsv](left.tsv) lists the other **117** with their first reader:

| Why | Addresses | |
| --- | ---: | --- |
| built, no equal object | 64 | 49 are field names of the two large serializers of `Locus` (`0x2c6bee0`, `0x5480950`); 11 are vtables or pointer tables of the state root; 4 are texts |
| not built | 37 | the packet of the matched reader was not built here |
| no equal code | 16 | read by `0x2d23610`, `0x2d25620` and `0x452aab0`, which have no matching source |

"Built, no equal object" says that the kept objects of that packet hold no object that passes the rules. It does not say why.

## Method

The builds are those of the [unwind packet](../RE-002-i11364-unwind-sweep-abci-list/README.md), with the same host tools and the same stand-in crates, and the ten of [recipes.tsv](recipes.tsv);
[builds.txt](builds.txt) lists all. No harness was written for the data. [capture.py](capture.py) compares every data object of these builds with the node.
[register.py](register.py) applies the rules of [RE-002-node115-data-objects-rerun](../RE-002-node115-data-objects-rerun/README.md): the compiled bytes are equal, pointer slots point
where the node's do, matched code reaches the object, and no window holds a byte of it. Only objects that a listed function reads are kept.
The owner of an object is the owner that the code reading it has on main.

The selection ran in a clean tree of `origin/main` at `9fcde3dbc9`, so no uncommitted window took part in it.

Limits: equal bytes do not prove the source text. Many objects are short names, and a window says that the bytes are those of a compiled object, not that every operand of the
reading function is settled.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log); six kinds of changed input are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only. No harness program and no node code was run.

```
python3 -B research/work-items/RE-009-node115-abci-list-data/verify.py
python3 tools/run_tests.py --only tests/test_abci_list_data_115.py
```

A new selection needs the builds: `capture.py --build`, `capture.py`, `register.py --shards`.
