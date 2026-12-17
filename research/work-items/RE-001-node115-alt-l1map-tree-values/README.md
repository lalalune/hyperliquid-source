# RE-001 node #115: `L1Map` construction when the value owns a `BTreeMap`

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 24 functions of one probe library equal 176 complete `.eh_frame` FDEs (76,933 bytes) with no registered
window at discovery. Every byte outside a relocation field and every exception table is equal. The bodies are
relocation-qualified: the 1,326 operand fields are resolved, not placed.

| Family | Windows | Bytes | Role |
| --- | ---: | ---: | --- |
| `from_unique_rows` | 20 | 13,214 | first-party constructor |
| `drop`, `drop_in_place` | 145 | 54,797 | destructors of row vectors, deques and iterators |
| `bulk_push` | 2 | 4,878 | sorted tree build |
| `from_iter` | 9 | 4,044 | tree from sorted rows |

The constructor is unchanged from the [bulk packet](../RE-001-node115-alt-l1map-bulk/README.md). It matches 14 windows
whose value is a tree alone or a tree and one word, under 20-byte, 8-byte and 1-byte keys, for example `0x2da1e80`
(742 bytes, six windows). The other six, at `0x2d9e9d0`, have the key `(u64, 20 bytes)`.

## What decides the match

Both conditions are needed. They explain why earlier probes with the same types did not match.

1. **The tree iterator has a second user.** In the node, 131 direct calls reach `IntoIter::dying_next` at `0x2443a40`.
   With one user, rustc inlines it, and the tree destructor becomes too large to inline into the constructor. `consume`
   in the source is the second user.
2. **The tree destructor is in another codegen unit than the row types.** Then the normal path inlines it and the
   unwind path calls it. The number of units moves this boundary in a small crate:

| `codegen-units` | Windows | Bytes |
| ---: | ---: | ---: |
| 4 | 69 | 31,645 |
| 6 | 8 | 1,768 |
| 7 | 35 | 15,352 |
| 8 | 3 | 5,067 |
| **9** | **176** | **76,933** |
| 10 to 16 | 20 | 13,091 |

The probe uses nine because the comparison with the node selected it. This says nothing about the node's own setting.

## Checks

The comparison is the one of the [ops packet](../RE-001-node115-alt-l1map-ops/README.md). It rejects two equal 282-byte
bodies, `0x21dbdf0` and `0x57ad170`, because one source symbol would go to two places. They are not recorded.

## Unknowns

- Types are layout stand-ins. The tree's key and value types are not visible in these bodies, because only
  `dying_next` depends on them. A match fixes the row size, the offset of the tree and what is destroyed.
- The vector, deque and iterator destructors do not prove that their callers build an `L1Map`.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-l1map-tree-values/rebuild.py --build /tmp/l1map-tree-values
python3 -B research/work-items/RE-001-node115-alt-l1map-tree-values/rebuild.py
python3 -B -m unittest tests.test_node115_alt_l1map_tree_values
```

The build is offline from vendored crates. The first command compiles the library with Rust 1.95.0 and fails if a stored
body changes. Nothing is executed.
