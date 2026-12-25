# RE-001 #3906: drop of a vector of rows 0x2327610 (500 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Window: `0x2327610..0x2327804`, a complete `.eh_frame` FDE. Component: foundation.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, v0 mangling, ThinLTO, 3 codegen units; no outside crates.

## Result

| Window | Bytes | Raw equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x2327610` | 500/500 | 474 | 7 (28 B) | 0 |

The function is `Vec<Row>::drop`. The body is unlinked; the destination of every field was read from #115 and is not placed. Text operands
are compared; fields marked `unchecked_data` in `records.json` are only read.

## Read from #115

- A row has 0x38 bytes: a vector of 0x30-byte entries at `0x00` and a B-tree set of strings at `0x20`. The 8 bytes at `0x18` need no drop.
- An entry owns one string at `0x00`; its other 0x18 bytes need no drop.
- For each row the set is dropped first, through the shared iterator step `0x24495b0`, then the entries. When a drop panics, the function
  calls the drop glue of the entries (`0x230d290`) and of the remaining rows (`0x230f200`).

## Finding

The source of the types alone does not give these bytes. The glue of a row is inlined on the normal path but called on the panic path, and
the iterator step stays a call. In our builds this needs `alloc::vec` and `alloc::raw_vec` in one codegen unit, and `btree::map`,
`btree::navigate` and `btree::node` in another. The functions after `drop_boxed` in `rows/src/lib.rs` only bring about this grouping.
With other unit counts, or without the vector code (`neg_no_vector_code`), the function has 116 B. The names of units in #115 are unknown.

## Not established

The names and the owner of the row type, and the types of the bytes that need no drop. A string and any other byte vector give the same bytes. The called functions are not compared. No gate changes.

## Reproduce

    p=research/work-items/RE-001-node115-row-vector-drop
    python3 -B $p/verify.py --self-test --rebuild        (about one minute)
    python3 -B tools/run_tests.py --only tests/test_row_vector_drop_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks the direct call destinations. `--rebuild` makes two builds,
each under an empty `CARGO_HOME`, and requires identical output and two failing source controls. `offline.log` is one run.
