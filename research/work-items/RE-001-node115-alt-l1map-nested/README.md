# RE-001 node #115: `L1Map` construction for values that own another map, a string or a vector

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 28 functions of one probe library equal 70 complete `.eh_frame` FDEs (28,411 bytes) with no registered
window at discovery. Every byte outside a relocation field and every exception table is equal. The bodies are
relocation-qualified: the 586 operand fields are resolved, not placed.

| Family | Windows | Bytes | Role |
| --- | ---: | ---: | --- |
| `bulk_push` | 3 | 8,133 | sorted tree build |
| `drop`, `drop_in_place` | 54 | 13,163 | destructors of row vectors, deques and iterators |
| `from_unique_rows` | 9 | 5,015 | first-party constructor |
| `next` | 4 | 2,100 | removal of repeated keys during a tree build |

The constructor is unchanged from the [bulk packet](../RE-001-node115-alt-l1map-bulk/README.md).

**Finding.** Six constructors build a map whose value is itself an `L1Map` with wide plain rows. The inner row size is
visible where the constructor frees the inner deque:

| Constructor | Inner row | Plain words after the inner map |
| --- | ---: | ---: |
| `0x4dbab50` | 48 bytes | 0 |
| `0x4db8f80` | 48 bytes | 1 |
| `0x3cb2f70`, `0x3cbc610` | 96 bytes | 0 |
| `0x3cb4e00`, `0x3cc3210` | 112 bytes | 0 |

All six have a 20-byte outer key.

## Checks

The comparison is the one of the [ops packet](../RE-001-node115-alt-l1map-ops/README.md). `0x5167fd0` has equal bytes
but another exception table, so it is not recorded.

## Unknowns

- Types are layout stand-ins. The inner row size is fixed, but not how it divides into key and value.
- The vector, deque and iterator destructors do not prove that their callers build an `L1Map`.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-l1map-nested/rebuild.py --build /tmp/l1map-nested
python3 -B research/work-items/RE-001-node115-alt-l1map-nested/rebuild.py
python3 -B -m unittest tests.test_node115_alt_l1map_nested
```

The build is offline from vendored crates. The first command compiles the library with Rust 1.95.0 and fails if a stored
body changes. Nothing is executed.
