# RE-002 #11389 · Committed harnesses compared with all of node #115 `.text`, batch 02

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`.

**Question.** Earlier censuses scanned addresses below `0x3c04e80` or dropped drop glue, sysroot and harness symbols. Which uncompared
functions do the existing harnesses already reproduce when nothing is filtered?

**Result.** 113 complete functions, 92,030 bytes, 85,693 of them raw-equal. 107 were uncompared. 6 replace a partly equal
candidate, which stays as `prior_candidate`. They come from 38 distinct bodies, of which 35 are new here; the others are read from the
packet that already stores them. [sweep.tsv](sweep.tsv) lists 5 builds (1 with a build error), with the selected windows of each.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `vendored-crates` | 95 | 77,517 | 72,175 |
| `rust-alloc` | 3 | 6,861 | 6,495 |
| `foundation` (first-party) | 9 | 6,550 | 6,040 |
| `action-wire` (first-party) | 2 | 926 | 835 |
| `rust-core` | 4 | 176 | 148 |

Largest different functions:

- `0x3538600`, 2,287 bytes: `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned, K, V, alloc::collections::btree::node::marker::LeafOrInternal>>::bulk_push, type not identified`
- `0x3586b60`, 2,287 bytes: `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned, K, V, alloc::collections::btree::node::marker::LeafOrInternal>>::bulk_push`
- `0x2835170`, 1,113 bytes: `<&mut serde_json::ser::Serializer<W, F> as serde_core::ser::Serializer>::serialize_newtype_variant, type not identified`
- `0x466f3b0`, 1,006 bytes: `serde_core::ser::impls::<impl serde_core::ser::Serialize for core::net::ip_addr::Ipv4Addr>::serialize`
- `0x2270910`, 979 bytes: `<&mut rmp_serde::encode::Serializer<W, C> as serde_core::ser::Serializer>::serialize_newtype_struct, type not identified`
- `0x25204b0`, 856 bytes: `serde_core::ser::Serializer::collect_seq, type not identified`
- `0x21f90a0`, 844 bytes: `<&mut rmp_serde::encode::Serializer<W, C> as serde_core::ser::Serializer>::collect_seq, type not identified`
- `0x27c6260`, 830 bytes: `<node115_alt_trading_action_deserialize::decode::<impl serde_core::de::Deserialize for node115_alt_trading_action_deserialize::types::L1Map<K, V>>::deserialize::Rows<K, V> as serde_core::de::Visitor>::visit_map, type name not confirmed`

Method, scripts and reference rules are those of [batch 01](../RE-002-node115-harness-rematch-01/README.md).

## What a label claims

Of 1,712 references, 1,248 refer to the same thing in the node, 101 to another instance of the same function, 162 to
something else, and 201 are not settled. Each record keeps them in `references` with the node address.

- Equal code does not fix a type argument. Drop glue names its type only if every reference agrees, otherwise the label says
  "type not identified" and the owner is `rust-core`.
- Harness types are stand-ins. "stand-in for node type X" means that the node passes the text "struct X with N elements" where the harness
  passes its own name. "type name not confirmed" means that no such text was found.
- First-party functions go to the component that already holds windows of that type or of that harness packet.
- "references unconfirmed" means that the function has no settled reference other than allocator and unwinding calls.
- Exception tables are not compared. No gate changes.

Not registered, by reason: claimed by another task (2), fewer than 24 literal bytes (40), not generic and a reference names something else (64), owner of the harness function unknown (3), short concrete function with an open reference (6).

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-02
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
python3 research/work-items/RE-002-node115-harness-rematch-01/rematch/sweep.py work/rematch UNITS HARNESS...   # rows of sweep.tsv
python3 $p/census.py --select 'work/rematch/*.pkl'      # selects from new builds; registered functions are skipped
```

Output: [offline.log](offline.log). Next step: the open references, and the functions listed above as not registered.
