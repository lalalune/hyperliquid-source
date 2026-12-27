# RE-001 #3906 · Four lazy table images

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `b15cf8d1ca67baebc34c4c682b148d87bc66cc22`. Static ELF comparison only.

Which initialization functions occupy the four lazy table slots before
the first use? The [probe](table.rs) retains four LazyLock objects with
parking_lot 0.12.3 and rustc-hash 2.1.0. It uses the independent lock
identity, location and witness types from node115-base.

| Use | .data address | Size | Initial callback | Callback bytes | Listed data addresses |
| --- | --- | ---: | --- | ---: | ---: |
| [RandomState map](../RE-001-i3917-foundation-lazy-lock-map-init/) | 0x64f00b0 | 64 | 0x154d2a0 | 101 | 7 |
| [Lock names](../RE-001-node115-foundation-lock-names/) | 0x64f0130 | 48 | 0x154d220 | 33 | 6 |
| [Order witnesses](../RE-001-node115-foundation-lock-edges/) | 0x64f0160 | 48 | 0x154d220 | 33 | 6 |
| [Diagnostic occurrences](../RE-001-node115-foundation-occurrences/) | 0x64f01e0 | 48 | 0x1570bd0 | 29 | 3 |

Each boundary comes from a complete STT_OBJECT with a single
R_X86_64_64 pointer at offset zero. The target has one R_X86_64_RELATIVE
entry in that extent. A final Once word of 3 follows the union.
All 208 file bytes compare equal, including the four zero pointer slots.
The [replay](replay.py) checks the actual addends separately. In particular,
names and order share one initializer, while the equally sized occurrences
cell uses a different function. The [inventory](../RE-001-node115-foundation-binary-inventory/data.tsv)
has 22 addresses inside these four ranges.

The three callback bodies match after placing both PC32 loads of the empty
RawTable, each backed by a pointer to the 16 empty controls at 0x450150.
Two different target constants supply this table, 0x63fdc98 and 0x63fec90.
The RandomState path also needs the two initial-exec to local-exec TLS
relaxations at offset 10 and 82 (TPOFF -0x450) and the slow-path call to
0x15d2e70. The [records](records.json) retain source symbols, unplaced
bytes, operand records and placed hashes. No callback receives new code
credit. The [shard](../../data-windows/foundation-lazy-tables.json) covers
only file-backed initial storage. These bytes do not identify the original
key and value types of the randomized map or any populated runtime state.

An earlier library-only probe with one codegen unit produced a 117-byte
randomized initializer with a TLS resolver call. Its callback comparison
failed on extent. The retained executable build uses the earlier randomized
map probe's insertion and read, 16 codegen units and ThinLTO. Two fresh
builds reproduced the same records. The driver is never executed.

## Offline reproduction

Use Rust 1.95.0 with cached locked dependencies, Python and pyelftools.
From the repository root, with two empty target directories, run

```sh
p=research/work-items/RE-001-i3906-foundation-lazy-tables
for d in work/tables-c work/tables-d; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/replay.py" --build "$d"
done
python3 -B tools/run_tests.py --only tests/test_foundation_lazy_tables_115.py
```

[Offline results](offline.log) include the [controls](../../../tests/test_foundation_lazy_tables_115.py)
for wrong state, truncated objects, callback swaps, byte flips and missing
or shifted operands. The default replay without a build uses the committed
records. New code is MIT. Dependencies retain their upstream licenses.
