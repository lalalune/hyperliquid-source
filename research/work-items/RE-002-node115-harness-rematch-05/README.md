# RE-002 #11389 · Committed harnesses compared with all of node #115 `.text`, batch 05

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`.

**Question.** Earlier censuses scanned addresses below `0x3c04e80` or dropped drop glue, sysroot and harness symbols. Which uncompared
functions do the existing harnesses already reproduce when nothing is filtered?

**Result.** 469 complete functions, 233,676 bytes, 214,946 of them raw-equal. 414 were uncompared. 55 replace a partly equal
candidate, which stays as `prior_candidate`. They come from 226 distinct bodies, of which 218 are new here; the others are read from the
packet that already stores them. [sweep.tsv](sweep.tsv) lists 314 builds (11 with a build error), with the selected windows of each.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `vendored-crates` | 93 | 104,393 | 96,833 |
| `rust-core` | 273 | 67,535 | 61,410 |
| `rust-alloc` | 62 | 36,568 | 33,796 |
| `foundation` (first-party) | 17 | 10,566 | 9,686 |
| `orderbook` (first-party) | 8 | 4,566 | 4,234 |
| `node-runtime` (first-party) | 8 | 3,222 | 2,872 |
| `dex-registry` (first-party) | 1 | 2,197 | 2,019 |
| `exchange` (first-party) | 3 | 2,160 | 1,901 |
| `evm` (first-party) | 2 | 1,300 | 1,160 |
| `action-wire` (first-party) | 1 | 1,061 | 939 |
| `transport` (first-party) | 1 | 108 | 96 |

Largest different functions:

- `0x1b28c80`, 7,014 bytes: `rmp_serde::decode::Deserializer<R, C>::any_inner, type not identified`
- `0x3960480`, 5,179 bytes: `<serde::private::de::content::ContentDeserializer<E> as serde_core::de::Deserializer>::deserialize_any`
- `0x1f073b0`, 2,708 bytes: `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_struct`
- `0x17bab00`, 2,436 bytes: `<&mut rmp_serde::decode::Deserializer<R, C> as serde_core::de::Deserializer>::deserialize_option`
- `0x18f56d0`, 2,365 bytes: `rmp_serde::decode::Deserializer<R, C>::any_inner`
- `0x2fec920`, 2,197 bytes: `<<alt_state_decode::dex::_::<impl serde_core::de::Deserialize for alt_state_decode::dex::MainOrHip3>::deserialize::__Visitor as serde_core::de::Visitor>::visit_enum::__Visitor as serde_core::de::Visitor>::visit_seq`
- `0x5255470`, 1,908 bytes: `core::ptr::drop_in_place<alloc::collections::btree::map::IntoIter<i64, (core::result::Result<alloc::collections::vec_deque::VecDeque<[u64; 2]>, alloc::collections::btree::map::BTreeMap<u64, u32>>, core::result::Result<alloc::collections::vec_deque::VecDeque<[u64; 5]>, alloc::collections::btree::map::BTreeMap<[u64; 4], u32>>, [u64; 12])>>`
- `0x47cf1a0`, 1,722 bytes: `<&mut rmp_serde::decode::Deserializer<R, C> as serde_core::de::Deserializer>::deserialize_newtype_struct`

Method, scripts and reference rules are those of [batch 01](../RE-002-node115-harness-rematch-01/README.md).

## What a label claims

Of 5,019 references, 3,872 refer to the same thing in the node, 594 to another instance of the same function, 86 to
something else, and 467 are not settled. Each record keeps them in `references` with the node address.

- Equal code does not fix a type argument. Drop glue names its type only if every reference agrees, otherwise the label says
  "type not identified" and the owner is `rust-core`.
- Harness types are stand-ins. "stand-in for node type X" means that the node passes the text "struct X with N elements" where the harness
  passes its own name. "type name not confirmed" means that no such text was found.
- First-party functions go to the component that already holds windows of that type or of that harness packet.
- "references unconfirmed" means that the function has no settled reference other than allocator and unwinding calls.
- Exception tables are not compared. No gate changes.

Not registered, by reason: claimed by another task (4), fewer than 24 literal bytes (27), harness function without a settled reference (15), not generic and a reference names something else (4), owner of the harness function unknown (23), short concrete function with an open reference (3).

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-05
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
python3 research/work-items/RE-002-node115-harness-rematch-01/rematch/sweep.py work/rematch UNITS HARNESS...   # rows of sweep.tsv
python3 $p/census.py --select 'work/rematch/*.pkl'      # selects from new builds; registered functions are skipped
```

Output: [offline.log](offline.log). Next step: the open references, and the functions listed above as not registered.
