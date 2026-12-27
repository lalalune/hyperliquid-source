# RE-002 #11390 · Vec collector of tagged rows at 0x2345780

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Addresses are ELF VAs.

The [alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
lists one caller at `0x2bf2ed0`. The driver decodes its call at `0x2bf77ab`
to the start of `[0x2345780, 0x23459b9)`. The generated Rust object has
the inventory's hash prefix `7c8bb65e65` before any address binding.

## First insertion

The [collector](collector.rs) asks for an item before allocating. A
discriminant of 2 at offset 24 of the returned row yields an empty Vec.
Otherwise the first allocation is 128 bytes for four 32-byte items. The
[layout model](probe.rs) uses a two-variant tag and seven trailing bytes.
The first insertion copies 24 bytes followed by those seven bytes, then
stores the tag at `0x234583a`. The overlapping four-byte writes to offsets
25 and 28 together cover exactly the tail. The extension loop consumes
the remaining items from 88 bytes of iterator and capture state.

All three control builds retain the same extent, relocation table and
unwind data. Both a single whole-row copy and moving the tag store ahead
of the tail copy produce the same alternate body. Fifteen literal bytes
differ within `+0xaa..+0xbd` inclusive. Changing initial capacity to five
instead changes three literal bytes at `+0x82`, `+0xc3` and `+0x209`,
where allocation size, initial capacity and failure size are encoded.

These observations constrain layout and store order. The exact field
types, interpretation of the trailing bytes, iterator implementation and
predicate are unknown. The helper at `0x294e1d0` has its own
[registration](../../byte-windows/fp-risk.json). The probe's find_map is
an ABI model for both calls. Only the observed destination and 749-byte
extent of this helper are checked. The extra collection of key references
in the crate stabilizes alignment padding in the unwind record.

## Byte comparison

[records.json](records.json) includes raw objects, source hashes, the
controls, relocations and unwind records. The node FDE at `0x10f9eec`
spans the complete Rust function. CIE, CFA program, personality and all
three LSDA entries at `0x2111cc` agree.

| Stage | Equal bytes |
|---|---:|
| Raw object | 543 / 569 |
| Outside seven four-byte RELA fields | 541 / 541 |
| [Placed function](placed.bin), unmasked | 569 / 569 |

The [driver](check.py) checks each relocation by symbol role, offset,
type and addend. It writes destination plus addend minus field VA only
into those fields. Four PLT32 fields use observed destinations and three
GOTPCREL fields use observed slots whose contents are also checked.
[offline.log](offline.log) lists the bindings. Placement makes no claim
to predict final link addresses. The 142-byte reserve helper at
`0x231e050` agrees in the same build outside its own relocations, with
equal unwind data. Only the collector is registered here.

## Replay from the repository root

Use the pinned image, Python 3.14 and Rust 1.95.0 with the
x86_64-unknown-linux-gnu target. The driver compiles the
[allocator shim](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
and generic collector as rlibs, then emits application objects. Flags
include edition 2021, opt-level 3, overflow checks, v0 symbols, five
codegen units, ThinLTO, import limit 60 and inline threshold 190.
The driver compares two independent builds and rebuilds all controls.
Neither the node nor the probe is executed.

```sh
p=research/work-items/RE-002-i11390-tagged-rows-2345780
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_tagged_rows_2345780_115.py
python3 tools/byte_window_overlaps.py
```

The tests reuse the recorded objects without Rust. They check the shard,
perturb every code byte and binding, damage relocation and unwind data
and require all three control builds to fail comparison.
