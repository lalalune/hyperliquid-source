# RE-004 #3908 · Oracle prices for a sorted map

Component `assets` (lead), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collector `0x2357a10`, which had no
comparison window? RE-007-node115-oracle-decimal matched its filter `0x2774760` and left the collector
with two different stack slots.

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x2357a10..0x2357cfd` | `iter.into_iter().collect()` in `Map::from_iter` | 749 | 691 | 60 | 0 of 689 |

The 40-byte exception table is also equal.

## Findings

- The body is `Vec::from_iter` over the assets of a dex with a filter. An asset is the id of the dex at `+0x50`
  times 10,000 plus the row index, both steps checked. A row is the asset and a 16-byte decimal.
- The filter `0x2774760` is called out of line. Rows without a price are left out.
- The stack layout depends on where the iterator steps are inlined. In the node's layout the first item
  shares a slot with the result of the later filter calls. That needs a build in which the first step is
  not merged into the collector before the ThinLTO link. If it is merged earlier, the copies of the
  first item become one stack object that lives until the end, and 129 bytes differ.

## Harness

`price_rows.rs` holds the caller, `callee.rs` is another crate with the dex, the oracle and the decimal.
The program is linked with ThinLTO. The crate has 7 codegen units and no LLVM options. The unit count was
searched: 3, 6 and 8 to 11 units give the 129 different bytes, other counts another length. This is a property
of the small rebuild and says nothing about the unit layout of the node.

- `fill` and `other` are no node code. They decide which generic functions share a unit, and `other` keeps the
  element size from becoming a constant of the vector growth function.
- `decimal_from_f64` is a stand-in, so the filter of this build has 294 bytes and not the node's 559.
  The caller stands for `0x2cfd3b0`. `jem.rs` is a stand-in for the allocator crate.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover the scaling, prices that do not convert, no rows, more than 64 rows and a
  missing oracle row.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-oracle-price-rows/verify.py
python3 -B tools/run_tests.py --only tests/test_oracle_price_rows_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. Callees and
  panic locations are not compared.
- Names and field meanings are inferred. Equal code does not prove the original source text.
- The owner is a lead: the owner table has no decision for this function. No gate changes.
