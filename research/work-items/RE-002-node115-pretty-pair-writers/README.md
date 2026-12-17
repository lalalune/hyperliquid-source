# RE-002 #11389 · serde_json pretty writers for map rows written as pairs

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Owner: `vendored-crates` (`foundation`).

**Question.** Which source gives the `Serializer::collect_seq` copies that call the pretty-printing `serialize_element`?

**Result.** 12 complete functions, 10,608 bytes, 9,833 of them raw-equal, from three compiled bodies:

| Function | Length | Copies in the node |
| --- | ---: | --- |
| `collect_seq` | 800 | `0x252d310` `0x256fa00` `0x4607450` `0x46323c0` `0x5019160` `0x502c530` |
| `collect_seq` | 832 | `0x2558880` `0x463cab0` `0x500e8b0` |
| `Compound<W, F>::serialize_element` | 1,104 | `0x2608420` `0x4713db0` `0x510dea0` |

[harness](harness) writes the rows of the repository's `L1Map` with serde_json 1.0.152 and `PrettyFormatter`, in six spellings of the same loop.
The map iterator step is kept out of line. Only the build with 8 codegen units gives these bodies. The build with 16 units gives none of them.

## What is and is not proven

- All bytes outside relocation fields are equal. Every panic location has the line and column of the node's copy, `z_vendor/serde_json/src/ser.rs`.
  The harness uses the crates.io copy, so these 39 references count as "same function", not as equal.
- Of 204 references, 126 refer to the same thing and 39 are open: the map iterator step, the element writer, the key writer and some GOT slots.
- The key and value types of the node's maps are not identified. The labels do not name them.
- Exception tables are not compared. No gate changes.

## Replay

```sh
p=research/work-items/RE-002-node115-pretty-pair-writers
python3 $p/census.py                                       # rechecks every stored record
python3 -m unittest tests/test_pretty_pair_writers_115.py -v
python3 research/work-items/RE-002-node115-harness-rematch-01/rematch/sweep.py work/pretty 8 RE-002-node115-pretty-pair-writers/harness
python3 $p/census.py --select 'work/pretty/*.pkl'          # selects again from a new build
```

Output: [offline.log](offline.log). `rematch/match.py` and `rematch/pick.py` of
[batch 01](../RE-002-node115-harness-rematch-01/README.md) now treat a vendored copy of a crate as the same source file. Next step: name the maps from
the callers of the nine `collect_seq` copies.
