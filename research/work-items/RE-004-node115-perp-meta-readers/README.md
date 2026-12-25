# RE-004 #3908: two PerpMeta readers, node #115

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are static ELF VAs. The node was read, never
run. No gate change is requested.

## Result

Two complete unwind extents equal the compiler output of authored Rust outside relocation fields:

| Start | Function | Bytes | Raw-equal | Relocations | Differing bytes outside them |
|---|---|---:|---:|---:|---:|
| `0x2f88180` | derived `PerpMeta` visitor, `visit_seq` over MessagePack bytes | 1,485 | 1,339 | 38 | 0 |
| `0x4021c60` | derived `PerpMeta` JSON reader (`deserialize_struct` with the visitor inlined) | 7,638 | 7,080 | 147 | 0 |

Component assets: both name `struct PerpMeta with 5 elements` in their operands, and the JSON reader also loads the field
names `universe`, `pdi`, `marginTableIdToMarginTable`, `collateralToken` and `collateralTokenName`.

The relocation fields are the compiler's. They are not filled in from the node.

## Harness

[build.sh](build.sh) copies the harness of
[RE-010-i3919-exchange-state-readers](../RE-010-i3919-exchange-state-readers/) and applies [harness.patch](harness.patch):

- The value type of the margin table map is a `MarginTable` that is read through `MarginTableSerde` (`#[serde(from)]`).
  Its map rows are 72 bytes with the key; the node drops such rows when a later field fails. The conversion function is
  a stand-in: it is called out of line, and only the size and the drop of the result matter for these two bodies.
- The feature `walk-pm` gives the margin table map and its inner tier map one more by-value consumer. That decides whether
  LLVM inlines `BTreeMap::drop` into the readers. The node has at least two code copies of each reader; in the copy at
  these addresses the drop is inlined. This is a build device, not a claim about the node's source.
- `TokenInfo` fields lose `serde(default)` where the node's `TokenInfo` readers report a missing field. These two bodies
  do not use `TokenInfo`.

One build: Rust 1.95.0, ThinLTO, overflow checks, 16 codegen units, features
`rmp,json,second,book,exchange,sizes,walk-hi,walk-pm`. The post-ThinLTO object functions are compared; nothing is linked
or executed.

## Comparison

[replay.py](replay.py) uses the shared [census checker](../RE-008-alt-state-decoders/census.py): equal extent length, equal
bytes outside four-byte relocation fields, and an operand check for every field (jump tables arm by arm, constants by
value, function references at function starts, relocated data in relocated sections). Control: changing one unmasked byte
of each saved body must fail. A second, separate build reproduces both bodies ([offline.log](offline.log)).

```sh
bash research/work-items/RE-004-node115-perp-meta-readers/build.sh check
python3 -B research/work-items/RE-004-node115-perp-meta-readers/replay.py --verify \
  work/perp-meta-readers/check/t/x86_64-unknown-linux-gnu/release/deps
python3 -B tools/run_tests.py --only tests/test_perp_meta_readers_115.py
```

## Limits

A referenced callee is only checked to be a function start; equality here says nothing about the callees. Unwind records
and exception tables are not compared. The sibling copies `0x1effb60` (JSON) and `0x47dad40` (MessagePack) are not claimed.
