# RE-001 node #115: library code behind `L1Map` rows, and the in-place insert

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe crate with 88 row layouts emits 114 functions that equal 222 complete `.eh_frame` FDEs
(134,593 bytes). This packet registers 221 of them (133,840 bytes). The 222nd, `0x3db0ea0` (753 bytes), was
registered first by [RE-008-node115-l1map-entry-global-layouts](../RE-008-node115-l1map-entry-global-layouts/README.md)
and stays in `records.json` only as corroboration; the family table below counts all 222. Every byte outside a
relocation field and every exception table is equal. The bodies are relocation-qualified: the 2,012 operand fields are
resolved, not placed.

| Family | Windows | Bytes | Role for `L1Map` |
| --- | ---: | ---: | --- |
| `from_iter` | 93 | 61,098 | ring to tree and tree to ring conversions |
| `binary_search_by` | 37 | 17,346 | compact row search, with the `entry` comparison closure |
| `bulk_push` | 7 | 16,366 | sorted tree build |
| `insert_recursing` | 3 | 11,716 | tree insert with splits |
| `drop_in_place`, `drop` | 45 | 9,980 | row and iterator destructors |
| `next` | 13 | 5,558 | duplicate-removing iterator of the tree build |
| `smallsort`, `driftsort` | 17 | 5,185 | stable sort before the tree build |
| `insert_in_place` | 4 | 4,678 | first-party, see below |
| `entry` | 2 | 1,851 | first-party `L1Map::entry` |
| `wrap_copy` | 1 | 815 | ring insertion |

## First-party finding

`L1Map` has two insert forms. The [insert packet](../RE-001-node115-alt-l1map-insert/README.md) matches the form
whose occupied arm uses the consuming borrow (`entry.rs:64:17`). In `0x2daf2e0`, `0x2daf740`, `0x4dbe1e0` and
`0x4dbedd0` the occupied arm has its own bounds check at `entry.rs:60:13`. Replacing the value through `get_mut`
reproduces all four (`insert_in_place` in `src/l1_map.rs`). The node's name for that method is unknown.

## Checks

- Direct and GOT calls go to FDE starts or to the import the source names. Inside one body a source symbol never
  goes to two places. `0x3709ea0` has equal bytes but fails this rule, so it is not recorded.
- Private constants are compared too: messages by content, panic locations by file, line and column. The 55
  standard-library locations are those of Rust 1.95.0. The probe's own `l1_map.rs` lines differ from the node's, so
  for that file the node must name `entry.rs` line 60 or 64.
- Functions shorter than 150 bytes, and functions where relocation fields are half of the body or more, are not searched.

## Unknowns

- Types are layout stand-ins. One body can fit several key/value types; the records name one that compiles to it.
- A library function equal to a window does not prove that its caller is an `L1Map`. The 215 standard-library
  windows are therefore labelled `for a probe row layout [stand-in types; caller not shown to be L1Map]`. Only functions whose name carries
  an `L1Map` type or closure are tied to it by name, and that name comes from the probe, not from the node.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-l1map-rows/rebuild.py --build /tmp/l1map-rows
python3 -B research/work-items/RE-001-node115-alt-l1map-rows/rebuild.py
python3 -B -m unittest tests.test_node115_alt_l1map_rows
```

The first command compiles the probe with Rust 1.95.0 for `x86_64-unknown-linux-gnu` and fails if a stored body
changes. It needs a Linux x86-64 host (or a cross linker for that target); on other hosts cargo cannot link the probe.
The script imports `Object`, `resolve` and `Target` from the insert packet's `rebuild.py`, which this manifest pins.
[offline.log](offline.log) holds two builds (rustc -vV, `--build` output, sha256 of the probe objects, equal in
both builds) and the stored replay. `--build DIR --write
--discover` repeats the search over FDEs that other packets do not register. Nothing is executed.
