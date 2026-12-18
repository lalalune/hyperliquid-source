# RE-002 #11389 · Committed harnesses compared with all of node #115 `.text`, batch 04

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`.

**Question.** Earlier censuses scanned addresses below `0x3c04e80` or dropped drop glue, sysroot and harness symbols. Which uncompared
functions do the existing harnesses already reproduce when nothing is filtered?

**Result.** 21 complete functions, 2,840 bytes, 2,537 of them raw-equal. 18 were uncompared. 3 replace a partly equal
candidate, which stays as `prior_candidate`. They come from 11 distinct bodies, of which 11 are new here; the others are read from the
packet that already stores them. [sweep.tsv](sweep.tsv) lists 16 builds (0 with a build error), with the selected windows of each.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `rust-core` | 16 | 1,880 | 1,662 |
| `vendored-crates` | 4 | 720 | 683 |
| `rust-alloc` | 1 | 240 | 192 |

Largest different functions:

- `0x2eca910`, 537 bytes: `serde_core::ser::impls::<impl serde_core::ser::Serialize for alloc::vec::Vec<T>>::serialize`
- `0x51b0710`, 362 bytes: `core::ptr::drop_in_place, type not identified`
- `0x26dfbe0`, 240 bytes: `alloc::collections::btree::map::entry::OccupiedEntry<K, V, A>::remove_kv`
- `0x15892f0`, 212 bytes: `core::ptr::drop_in_place<core::result::Result<alloc::vec::Vec<hl_i3929_sq_lib::D8<2_usize>>, serde_json::error::Error>>`
- `0x24b0830`, 79 bytes: `core::ptr::drop_in_place<vote_maps::action::UnvalidatedMap<vote_maps::action::Unvalidated<vote_maps::action::PerpCoin>, vote_maps::action::UnvalidatedReferenceOracleConfigChange>>`
- `0x2a03b10`, 61 bytes: `<hashbrown::raw::RawTable<T, A> as core::ops::drop::Drop>::drop, references unconfirmed`
- `0x2abee30`, 57 bytes: `core::ptr::drop_in_place<core::result::Result<(), h2::error::Error>>`
- `0x46dd7b0`, 55 bytes: `<&T as core::fmt::Display>::fmt`

Method, scripts and reference rules are those of [batch 01](../RE-002-node115-harness-rematch-01/README.md).

## What a label claims

Of 88 references, 66 refer to the same thing in the node, 5 to another instance of the same function, 0 to
something else, and 17 are not settled. Each record keeps them in `references` with the node address.

- Equal code does not fix a type argument. Drop glue names its type only if every reference agrees, otherwise the label says
  "type not identified" and the owner is `rust-core`.
- Harness types are stand-ins. "stand-in for node type X" means that the node passes the text "struct X with N elements" where the harness
  passes its own name. "type name not confirmed" means that no such text was found.
- First-party functions go to the component that already holds windows of that type or of that harness packet.
- "references unconfirmed" means that the function has no settled reference other than allocator and unwinding calls.
- Exception tables are not compared. No gate changes.

Not registered, by reason: claimed by another task (5), fewer than 24 literal bytes (25), harness function without a settled reference (3), not generic and a reference names something else (3), owner of the harness function unknown (3), short concrete function with an open reference (3).

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-04
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
python3 research/work-items/RE-002-node115-harness-rematch-01/rematch/sweep.py work/rematch UNITS HARNESS...   # rows of sweep.tsv
python3 $p/census.py --select 'work/rematch/*.pkl'      # selects from new builds; registered functions are skipped
```

Output: [offline.log](offline.log). Next step: the open references, and the functions listed above as not registered.
