# RE-001 node #115: `L1Map` code for more row layouts

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library with 100 map instantiations emits 123 functions that equal 268 complete `.eh_frame`
FDEs (128,586 bytes) with no registered window at discovery. Every byte outside a relocation field and every exception
table is equal. The bodies are relocation-qualified: the 2,987 operand fields are resolved, not placed.

| Family | Windows | Bytes | Role |
| --- | ---: | ---: | --- |
| `from_iter` | 135 | 63,561 | tree build and tree to rows |
| `from_unique_rows` | 55 | 26,317 | first-party constructor |
| `bulk_push` | 7 | 15,957 | sorted tree build |
| `drop`, `drop_in_place` | 66 | 15,310 | destructors |
| `insert_recursing` | 1 | 3,511 | tree insert with splits |
| `remove_leaf_kv` | 1 | 2,962 | tree removal with rebalancing |
| `driftsort_main` | 3 | 968 | stable sort entry |

The source adds nothing to `L1Map`: the constructor is that of the
[bulk packet](../RE-001-node115-alt-l1map-bulk/README.md) and the other methods are those of the
[rows packet](../RE-001-node115-alt-l1map-rows/README.md). New here are the layouts and the library build. The 55
constructors come from 17 functions, and every one of their row types owns heap data: strings, maps or vectors, next to
up to 20 words of plain data.

## Checks

The comparison is the one of the [ops packet](../RE-001-node115-alt-l1map-ops/README.md): calls go to FDE starts or to
the import the source names, one source symbol goes to one place inside a body, and private constants are compared by
content or by panic location. `0x3882c30` has equal bytes but another exception table, so it is not recorded.
Functions shorter than 150 bytes are not searched; the build also equals 38 such free windows (4,444 bytes).

## Unknowns

- Types are layout stand-ins. Many row types share one body; the records name one that compiles to it. A match fixes
  the row size and what is destroyed, not the type or its name.
- Equal library code does not prove that its caller is an `L1Map`.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-l1map-library/rebuild.py --build /tmp/l1map-library
python3 -B research/work-items/RE-001-node115-alt-l1map-library/rebuild.py
python3 -B -m unittest tests.test_node115_alt_l1map_library
```

All crates come from vendored copies under `src`, so the build works offline with an empty `CARGO_HOME`. The first
command compiles the library with Rust 1.95.0 and fails if a stored body changes. `--build DIR --write --discover`
repeats the search over FDEs that other packets do not register. Nothing is executed.
