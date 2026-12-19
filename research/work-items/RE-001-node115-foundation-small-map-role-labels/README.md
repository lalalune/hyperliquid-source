# RE-001: compiled role in the labels of the SmallMap JSON windows

- Component: `foundation`. Issue: #3906.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: label correction only. No extent, body, component, dependency, credit or gate changes.

The 423 windows `node115-fp-elf-json-small-map-*` in `research/byte-windows/fp-foundation.json` all had the label
"JSON reader of the 64-entry pair map (<start>)", the title of
[RE-002-node115-elf-json-small-map](../RE-002-node115-elf-json-small-map/README.md). For 181 of them the code is not a
reader: it is drop glue of `Result<SmallMap, Error>`, a visitor method or a map builder. That packet's
`records.json` names the compiled role of every matched FDE. [verify.py](verify.py) checks that each window has a
record with the same extent and writes the label "JSON reader of the 64-entry pair map (<role>, <start>)", the form the
wave 2 to 4 SmallMap packets already use.

| Role (from records.json) | Windows | Bytes |
| --- | ---: | ---: |
| `SmallMap::deserialize` | 242 | 429,346 |
| `drop Result<SmallMap>` | 92 | 26,164 |
| `MapVisitor::visit_seq` | 73 | 34,575 |
| `MapVisitor::visit_map` | 11 | 8,391 |
| `MapVisitor::fmt` (the `expecting` method; prints `a map or a sequence of tuples`) | 2 | 50 |
| `build` | 2 | 940 |
| `BTreeMap::from_iter` | 1 | 376 |
| total | 423 | 499,842 |

Five same-destination duplicates (`node115-fdup-2dde200`, `-2de13e0`, `-2de5250`, `-2de7f80`, `-2dea2f0`) quoted the old
label of their original; they now quote the new one.

Not decided here: the 92 drop windows stay untagged in foundation. Whether drop glue of a first-party type is
counted as first-party or as `rust-core` is an open owner-table policy question (see
RE-001-node115-function-owners).

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-small-map-role-labels/verify.py           # review.tsv, summary.json
python3 research/work-items/RE-001-node115-foundation-small-map-role-labels/verify.py --apply   # rewrite labels (idempotent)
python3 tools/run_tests.py --only tests/test_foundation_small_map_role_labels_115.py
```

Raw log: [offline.log](offline.log).
