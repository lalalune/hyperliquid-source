# RE-002 #11390 · Collect borrowed BTreeMap entries at 0x234bec0

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Addresses are ELF VAs.

The [alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
identifies two callers and raw hash prefix `3de4783086`. The [driver](check.py)
decodes the calls at `0x2425939` and `0x2425de9` from functions starting
at `0x2425870` and `0x2425d20`. Both reach `[0x234bec0, 0x234c1d2)`.

## Layout evidence

The [probe](probe.rs) passes a standard BTreeMap iterator to a
[generic collector](collector.rs). It reads the remaining count at
offset 64, requests 16 bytes per pair, writes two references per item,
then sets vector length. The concrete iterator guarantees the number
of writes. The unsafe generic function documents this precondition.

A node stores eleven values of 88 bytes starting at offset 8. Keys
start at 976 and have a 20-byte stride. A control with 56-byte values
keeps the function extent, relocation offsets and unwind records. Its
stride at `+0xbc` changes, and 25 field displacements decrease by
`11 × (88 − 56) = 352`. This accounts for all 51 differing fixed bytes.
The byte array key and word array value represent layouts only.

Two PC32 relocations point to source locations. The driver follows each
object reference to its 24-byte record and 95-byte path. It checks the
corresponding node records, their dynamic path relocations to `0x43a956`
and the path itself. Both refer to `alloc/src/collections/btree/navigate.rs`.

| Field offset | Bound record | Line | Column |
|---|---|---:|---:|
| +714 | 0x642fbc0 | 534 | 47 |
| +729 | 0x642e318 | 161 | 36 |

## Allocator and unwind evidence

The driver adapts a temporary copy of the
[existing allocator model](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs).
It models the malloc result as a machine word and converts it to a
pointer in the shim. This is a compile-only ABI experiment. No object is
linked against a real allocator and the original declaration is unknown.

Using the unchanged pointer-returning shim instead produces 784 bytes.
The compiler saves r13 and tests the return register before restoring
the iterator and output pointers. The word-returning version restores
both pointers before the test and uses a stack slot for alignment.
Its CFA program matches the node FDE at `0x10fa968`. The CIE, personality
and all four LSDA entries at `0x211774` also agree. The two unwrap sites
have different landing offsets, 784 and 755 respectively.

## Static comparison

| Stage | Equal bytes |
|---|---:|
| Raw Rust object | 750 / 786 |
| Outside nine four-byte RELA fields | 750 / 750 |
| [Placed collector](placed.bin), no mask | 786 / 786 |

The driver checks six GOTPCREL fields, two PC32 fields and one PLT32
field by symbol role, offset, kind and addend. Only those fields are
written, using destination plus addend minus field VA. The addresses
in [offline.log](offline.log) are observed bindings. Placement makes no
claim to predict link addresses. [records.json](records.json) includes
raw function bodies, relocations, location records, hashes and unwinds
for the collector and both controls.

## Replay from the repository root

Use the pinned node image, Python 3.14 and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu. The driver builds the shim and collector as
rlibs and emits application objects with ThinLTO. Flags include edition
2021, opt-level 3, overflow checks, v0 symbols and five codegen units.
The driver compares two independent builds and compiles both controls.
Neither the probe nor the node is executed.

```sh
p=research/work-items/RE-002-i11390-tree-refs-234bec0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_tree_refs_234bec0_115.py
python3 tools/byte_window_overlaps.py
```

The Python tests replay the recorded objects without Rust, check the
shard, reject both controls, mutate each byte and binding, swap source
locations and damage relocation and unwind data.
