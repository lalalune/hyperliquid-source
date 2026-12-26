# RE-002 #11390 · Filtered row collector at 0x2350ba0

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Addresses are ELF VAs.

The [alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
records one caller and two call sites. Both direct calls in the
[reader](../RE-012-node115-user-query-reads/README.md) at `0x2a4a0a4`
and `0x2a4a2f9` reach `0x2350ba0..0x2350ee4` (exclusive end).
The [collector](collector.rs) and [layout model](probe.rs) produce the
inventory's hash prefix `6657e3f294` before placing any address.

## How the two loops constrain the layout

The first loop takes borrowed pairs from one of the ring or tree paths.
The ring passes pointers 24 bytes apart and advances by 208 bytes. The
tree calls the [registered iterator](../../byte-windows/dep-rust-alloc-01.json)
at `0x2390bf0`. Both paths reach a callback at `0x29debe0`. No accepted
item yields an empty vector. The first accepted item starts a buffer of
160 bytes for four 40-byte outputs. An 88-byte copy moves the iterator and
its two captured references to the extension loop. That loop uses the
same stride and calls the same two helpers. Growth goes to `0x231e050`.

A 20-byte key and 184-byte value fit both the ring and callback layouts.
Shrinking the value to 176 bytes preserves the 836-byte extent and all
unwind data. Exactly two fixed bytes differ. The strides at offsets
`+0x70` and `+0x1f8` now read 200 instead of 208. The second control raises
LLVM's inlining threshold from 190 to 225, producing a 1,356-byte body.

This is a layout-equivalent model of Vec collection with a separate
first insertion and extension. It uses a generic rlib so the two phases
have the required stack layout. The generic code, type names, predicate
and build options are reproducer choices. The predicate supplies the ABI
of the [registered callback](../../byte-windows/fp-dex-registry.json).
Its business logic is outside the comparison.

## Static comparison

[records.json](records.json) contains both raw Rust bodies, both controls,
RELA entries, source hashes and normalized unwind records. The node FDE
at `0x10fb09c` covers the entire compiler function. CIE, CFA program,
personality and all four LSDA call-site records at `0x211bc8` agree.

| Stage | Equal bytes |
|---|---:|
| Raw Rust object | 804 / 836 |
| Outside nine 4-byte RELA fields | 800 / 800 |
| [Placed collector](placed.bin), no mask | 836 / 836 |
| Reserve helper outside its own fields | 130 / 130 |

The same build independently reproduces the 142-byte reserve helper
outside its relocations with matching unwind data. It earns no new
coverage. The tree iterator and callback are bound by observed address
and FDE extent only. The probe's own implementations of those callees
are excluded from the claim. The three GOT slots are checked against
their contents. All six PLT32 and three GOTPCREL fields use the observed
destinations in [offline.log](offline.log). Only these object fields
are replaced, each by destination plus addend minus field VA. Placement
does not predict final link addresses or prove a complete executable.

## Replay from repository root

Use the pinned image, Python 3.14 and Rust 1.95.0 with the
x86_64-unknown-linux-gnu target. The [driver](check.py) compiles the
[existing allocator model](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
and collector as rlibs, then emits objects with edition 2021, opt-level
3, overflow checks, v0 symbols, four codegen units, ThinLTO, import
limit 60 and inline threshold 190. It repeats the complete build and
rebuilds both controls. Neither the node nor the probe runs.

```sh
p=research/work-items/RE-002-i11390-filter-rows-2350ba0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_filter_rows_2350ba0_115.py
python3 tools/byte_window_overlaps.py
```

The Python tests reuse the recorded objects without invoking Rust. They
perturb each code byte and each binding, corrupt relocation metadata
and unwind data, reject both controls and compare the shard to the replay.
