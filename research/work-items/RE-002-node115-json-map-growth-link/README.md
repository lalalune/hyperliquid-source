# RE-002 · JSON map growth and IndexMap source markers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These are two existing Wave 5 FDEs. The [ordered serde_json probe](../RE-002-node115-json-ordered-value-link/)
produces both [compiler bodies](source-code.bin) with hashbrown 0.15.2
and IndexMap 2.7.1. A second probe changes only IndexMap to 2.10.0.
Existing Rust and crate licenses remain in effect.

| ELF start | Method | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c59c40 | RawTable reserve_rehash | 1,812 | 1,953 | 45 |
| 0x5c5e3b0 | IndexMapCore insert_full | 1,538 | 1,648 | 35 |
| Total | | 3,350 | 3,601 | 80 |

The [linked bytes](linked-code.bin) match without masks or linker
trials. Both release probes agree on the complete compiler sections
and every relocation offset, kind and addend. Use the primary
probe's symbol bindings for the alternate comparison.
The [report](linked-comparison.json) retains both sets of markers.

## Independent placement

* Exclude both measurements. The unique ValueVisitor::visit_map
  supplies two calls to insert_full. Its preceding bucket and Value
  drops match the compiler bodies, and the former calls the latter.
  The unique IndexMap::hash locates two cleanup methods and the
  table drop in order. The reserve routine follows the table drop
  and precedes a full with_capacity_in match.
* The Value deserializer's grow_one slot identifies the second
  100-byte Vec helper. The first 100-byte method and finish_grow
  surround it. Check the shared finish_grow edge and unique GOT
  entries. The 25-byte overflow helpers have a repeated input.
  The multiply helper immediately follows add. Use the unique
  bounds-check method. Read all three libc slots directly from
  GLOB_DAT entries for bcmp, memmove and memset. Confirm memset
  from with_capacity_in as well. No witness receives credit.
* The capacity method locates a run of 18 source Locations. The
  pretty serialize_entry method identifies the last of five
  consecutive serde_json Locations. An eleven-record run follows.
  Compare the entire 34-record sequence with the referenced files,
  lines and columns. The 2.7.1 build gives map/core.rs lines 347
  and 530 where the node gives 344 and 527. The 2.10.0 probe
  matches all 34 line and column pairs, including those two.
  This narrows version evidence. The vendored path prefixes and
  lengths still differ and the original graph remains unknown.
* A unique aligned group of 16 bytes of 0x80 supplies both SIMD
  references. Resolve 34 PC32, 34 GOTPCREL and 12 PLT32 fields.
  Eight-byte shifts produce 83 differences. All 1,420 alternative
  assignments fail with 2,897 differences. A one-bit corruption
  at every source offset fails or changes the result. Both one-byte
  body shifts fail. Check 140 LSDA bytes and both unwind programs.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone
5.0.7 and an offline Cargo cache containing the ordered source set
and IndexMap 2.10.0. Its crate SHA-256 is
`fe4cd85333e22411419a0bcae1297d25e58c9443848b11dc6a86fefe8c78a661`.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-growth-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$out"
deps=x86_64-unknown-linux-gnu/release/deps
python3 -B "$p/rebuild.py" --objects "$out/$deps" --alternate-objects "$out/v210/$deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two clean pairs of build
roots. No captured executable or probe was run. Other specializations,
helpers, data and complete dependency identity remain open.
