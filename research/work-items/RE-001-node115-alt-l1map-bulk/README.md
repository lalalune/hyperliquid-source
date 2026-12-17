# RE-001 node #115: `L1Map` construction from unordered rows

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library with 43 row layouts emits 45 functions that equal 216 complete `.eh_frame` FDEs
(97,979 bytes) with no registered window at discovery. 160 of them (72,708 bytes) are the first-party constructor.
Every byte outside a relocation field and every exception table is equal. The bodies are relocation-qualified: the
1,951 operand fields are resolved, not placed.

| Family | Windows | Bytes | Role |
| --- | ---: | ---: | --- |
| `from_unique_rows` | 160 | 72,708 | first-party constructor |
| `from_iter` | 43 | 17,514 | tree build |
| `sort`, `quicksort` | 3 | 5,125 | stable sort before the tree build |
| `drop`, `drop_in_place` | 6 | 1,652 | row destructors |
| `shrink_to` | 4 | 980 | ring shrink |

## Findings

The constructor sorts the rows by key, returns `None` when two neighbours have equal keys, then builds the ring (up to
64 rows) or the tree. [map-bulk](../RE-001-node115-foundation-map-bulk/README.md) established this for integer keys.
This packet adds 20-byte, 32-byte and string keys. Two details of the source matter for them:

1. **The duplicate scan is `rows.array_windows().any(|[a, b]| a.0 == b.0)`.** Seventeen ways to write the scan were
   compiled, among them `windows(2)`, index loops, `zip` and `position`. Only this one equals both the 20-byte-key body
   `0x2d9ab60` and the string-key body `0x3cb5220`. An equivalent form that compiles to the same code is possible.
2. **The map code was compiled in a library crate.** The node calls the long sort through the GOT, although the sort
   is in the same binary. rustc 1.95.0 exports `#[inline(never)]` generic functions from library crates. An executable
   probe emits a direct call that is one byte shorter, so all its constructors differ.

The ring is made with `rows.into()` and `shrink_to_fit` and then moved whole into the map.

## Checks

The comparison is the one of the [ops packet](../RE-001-node115-alt-l1map-ops/README.md): calls go to FDE starts or to
the import the source names, one source symbol goes to one place inside a body, and private constants are compared by
content or by panic location. Functions shorter than 150 bytes are not searched.

## Unknowns

- Types are layout stand-ins. One body can fit several key/value types; the records name one that compiles to it.
- The names `from_unique_rows`, `has_duplicate_keys` and `from_sorted_rows` are ours.
- Constructors for other row layouts remain open, about 118 KB between `0x2d9a000` and `0x4dbe400`.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-l1map-bulk/rebuild.py --build /tmp/l1map-bulk
python3 -B research/work-items/RE-001-node115-alt-l1map-bulk/rebuild.py
python3 -B -m unittest tests.test_node115_alt_l1map_bulk
```

All crates come from vendored copies under `src`, so the build works offline with an empty `CARGO_HOME`. The first
command compiles the library with Rust 1.95.0 and fails if a stored body changes. `--build DIR --write
--discover` repeats the search over FDEs that other packets do not register. Nothing is executed.
