# RE-002 #11389 · Committed harnesses compared with all of node #115 `.text`, batch 06

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`.

**Question.** Harnesses committed since [batch 05](../RE-002-node115-harness-rematch-05/README.md) were each compared only with the
functions they were written for. Which uncompared functions do they, and older harnesses at other codegen-unit counts, already reproduce?

**Result.** 80 complete functions, 98,753 bytes, 91,681 of them raw-equal, all uncompared before. They come from
70 distinct bodies, of which 66 are new here; the others are read from the packet that already stores them.
[sweep.tsv](sweep.tsv) lists 1,271 builds (205 with a build error), with the selected windows of each.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `vendored-crates` | 41 | 73,345 | 68,283 |
| `rust-core` | 21 | 10,856 | 9,887 |
| `rust-alloc` | 7 | 7,969 | 7,552 |
| `foundation` (first-party) | 6 | 4,049 | 3,649 |
| `evm` (first-party) | 3 | 1,728 | 1,543 |
| `node-runtime` (first-party) | 1 | 481 | 457 |
| `evm-rpc` (first-party) | 1 | 325 | 310 |

Largest different functions:

- `0x1e7a3e0`, 18,263 bytes: `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_struct`
- `0x48d0280`, 8,702 bytes: `rmp_serde::decode::Deserializer<R, C>::any_inner, type not identified`
- `0x1ea4410`, 7,401 bytes: `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_struct, type not identified`
- `0x4cd28c0`, 3,380 bytes: `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned, K, V, alloc::collections::btree::node::marker::LeafOrInternal>>::bulk_push`
- `0x1e8a960`, 2,433 bytes: `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_struct`
- `0x4a10ae0`, 2,108 bytes: `rmp_serde::decode::Deserializer<R, C>::any_inner, type not identified`
- `0x4e300a0`, 1,769 bytes: `<serde_json::value::de::<impl serde_core::de::Deserialize for serde_json::value::Value>::deserialize::ValueVisitor as serde_core::de::Visitor>::visit_map`
- `0x4e9c940`, 1,637 bytes: `core::slice::sort::stable::quicksort::quicksort`

Method, scripts and reference rules are those of [batch 01](../RE-002-node115-harness-rematch-01/README.md). The builds shared one
cargo target directory per worker, which changes no compiler option.

## What a label claims

Of 1,902 references, 1,257 refer to the same thing in the node, 281 to another instance of the same function, 36 to
something else, and 328 are not settled. Each record keeps them in `references` with the node address.

- Equal code does not fix a type argument. Drop glue names its type only if every reference agrees, otherwise the label says
  "type not identified" and the owner is `rust-core`.
- Harness types are stand-ins. "stand-in for node type X" means that the node passes the text "struct X with N elements" where the harness
  passes its own name. "type name not confirmed" means that no such text was found.
- First-party functions go to the component that already holds windows of that type or of that harness packet.
- "references unconfirmed" means that the function has no settled reference other than allocator and unwinding calls.
- Exception tables are not compared. No gate changes.

Not registered, by reason: claimed by another task (57), fewer than 24 literal bytes (5), harness function without a settled reference (6), not generic and a reference names something else (4), owner of the harness function unknown (4).

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-06
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
python3 research/work-items/RE-002-node115-harness-rematch-01/rematch/sweep.py work/rematch UNITS HARNESS...   # rows of sweep.tsv
python3 $p/census.py --select 'work/rematch/*.pkl'      # selects from new builds; registered functions are skipped
```

Output: [offline.log](offline.log). Next step: the open references, and the functions listed above as not registered.
