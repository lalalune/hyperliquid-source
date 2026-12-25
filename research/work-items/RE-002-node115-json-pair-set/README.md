# RE-002 #3906: set of (u8, u64) pairs read from JSON 0x3fc1c70 (1,706 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Window: `0x3fc1c70..0x3fc231a`, a complete `.eh_frame` FDE. Component: foundation.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, v0 mangling, ThinLTO, 4 codegen units; serde_core 1.0.229
  and serde_json 1.0.154 from `src/node-runtime/vendor`.

## Result

| Window | Bytes | Raw equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x3fc1c70` | 1706/1706 | 1505 | 51 (204 B) | 0 |

The function is `serde_json::Deserializer<StrRead>::deserialize_seq` for `BTreeSet<(u8, u64)>`. It checks the recursion depth, reads an array
of two-element arrays and inserts each pair. The body is unlinked; the destination of every field was read from #115 and is not placed.
`verify.py` names 17 different called functions and requires one #115 address for each. Text operands are compared; fields marked
`unchecked_data` in `records.json` are only read.

## Finding

The types and the library versions alone do not give these bytes. In our builds they need all of the following:

- `btree::map` and `btree::navigate` in one codegen unit, apart from `btree::node`, `btree::map::entry` and `serde_json::de`. The drop of the
  set then has 120 IR instructions, over the limit of 100 for a ThinLTO import, and the result keeps a second stack slot.
- No type in the program that nests this set in another tree (`neg_nested`). Its drop would be imported and merge the two slots.
- A second place beside the JSON reader that drops an `io::Error` (`neg_one_error_drop`), and other values read from the same document.

These are properties of the small harness that fit the bytes. They do not show how #115 was split into units.

## Not established

The owner of the value and the caller. A map or set with other names but this layout gives the same bytes. No gate changes.

## Reproduce

    p=research/work-items/RE-002-node115-json-pair-set
    python3 -B $p/verify.py --self-test --rebuild        (about two minutes, about 100 MB in the temporary folder)
    python3 -B tools/run_tests.py --only tests/test_json_pair_set_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks the direct call destinations. `--rebuild` makes two builds,
each under an empty `CARGO_HOME`, and requires identical output and two failing source controls. `offline.log` is one run.
